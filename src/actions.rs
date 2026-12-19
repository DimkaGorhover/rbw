use crate::prelude::*;

pub async fn register(
    email: &str,
    apikey: crate::locked::ApiKey,
) -> Result<()> {
    let (client, config) = api_client()?;

    client
        .register(email, &crate::config::device_id(&config).await?, &apikey)
        .await?;

    Ok(())
}

pub async fn prelogin(
    email: &str,
) -> Result<(crate::api::KdfType, u32, Option<u32>, Option<u32>)> {
    let (client, _) = api_client()?;
    client.prelogin(email).await
}

pub async fn webauthn_assertion_options() -> Result<(
    crate::api::Redacted<serde_json::Value>,
    crate::api::Redacted<String>,
)> {
    let (client, _) = api_client()?;
    client.webauthn_assertion_options().await
}

pub async fn login_webauthn(
    token: &str,
    device_response: &str,
    credential_id: &str,
) -> Result<crate::api::WebauthnLogin> {
    let (client, config) = api_client()?;
    client
        .login_webauthn(
            &crate::config::device_id(&config).await?,
            token,
            device_response,
            credential_id,
        )
        .await
}

pub async fn login(
    email: &str,
    password: crate::locked::Password,
    two_factor_token: Option<&str>,
    two_factor_provider: Option<crate::api::TwoFactorProviderType>,
) -> Result<(
    String,
    String,
    crate::api::KdfType,
    u32,
    Option<u32>,
    Option<u32>,
    String,
)> {
    let (client, config) = api_client()?;
    let (kdf, iterations, memory, parallelism) =
        client.prelogin(email).await?;

    let identity = crate::identity::Identity::new(
        email,
        &password,
        kdf,
        iterations,
        memory,
        parallelism,
    )?;
    let (access_token, refresh_token, protected_key) = client
        .login(
            email,
            config.sso_id.as_deref(),
            &crate::config::device_id(&config).await?,
            &identity.master_password_hash,
            two_factor_token,
            two_factor_provider,
        )
        .await?;

    Ok((
        access_token,
        refresh_token,
        kdf,
        iterations,
        memory,
        parallelism,
        protected_key,
    ))
}

pub async fn send_two_factor_email(
    email: &str,
    sso_email_2fa_session_token: &str,
) -> Result<()> {
    let (client, config) = api_client()?;
    client
        .send_email_login(
            email,
            &crate::config::device_id(&config).await?,
            sso_email_2fa_session_token,
        )
        .await
}

pub fn unlock<S: std::hash::BuildHasher>(
    email: &str,
    password: &crate::locked::Password,
    kdf: crate::api::KdfType,
    iterations: u32,
    memory: Option<u32>,
    parallelism: Option<u32>,
    protected_key: &str,
    protected_private_key: &str,
    protected_org_keys: &std::collections::HashMap<String, String, S>,
) -> Result<(
    crate::locked::Keys,
    std::collections::HashMap<String, crate::locked::Keys>,
)> {
    let identity = crate::identity::Identity::new(
        email,
        password,
        kdf,
        iterations,
        memory,
        parallelism,
    )?;

    let protected_key =
        crate::cipherstring::CipherString::new(protected_key)?;
    let key = match protected_key.decrypt_locked_symmetric(&identity.keys) {
        Ok(master_keys) => crate::locked::Keys::new(master_keys)?,
        Err(Error::InvalidMac) => {
            return Err(Error::IncorrectPassword {
                message: "Password is incorrect. Try again.".to_string(),
            })
        }
        Err(e) => return Err(e),
    };

    unlock_with_user_key(key, protected_private_key, protected_org_keys)
}

pub fn unlock_with_user_key<S: std::hash::BuildHasher>(
    key: crate::locked::Keys,
    protected_private_key: &str,
    protected_org_keys: &std::collections::HashMap<String, String, S>,
) -> Result<(
    crate::locked::Keys,
    std::collections::HashMap<String, crate::locked::Keys>,
)> {
    let protected_private_key =
        crate::cipherstring::CipherString::new(protected_private_key)?;
    let private_key = crate::locked::PrivateKey::new(
        protected_private_key.decrypt_locked_symmetric(&key)?,
    );

    let mut org_keys = std::collections::HashMap::new();
    for (org_id, protected_org_key) in protected_org_keys {
        // One bad org key must not block unlock of the rest of the vault.
        let org_key =
            crate::cipherstring::CipherString::new(protected_org_key)
                .and_then(|k| k.decrypt_locked_asymmetric(&private_key))
                .and_then(crate::locked::Keys::new);
        match org_key {
            Ok(org_key) => {
                org_keys.insert(org_id.clone(), org_key);
            }
            Err(e) => log::warn!("skipping organization {org_id}: {e}"),
        }
    }

    Ok((key, org_keys))
}

pub fn prf_unlock<S: std::hash::BuildHasher>(
    prf: &crate::locked::Vec,
    option: &crate::db::PrfOption,
    protected_private_key: &str,
    protected_org_keys: &std::collections::HashMap<String, String, S>,
) -> Result<(
    crate::locked::Keys,
    std::collections::HashMap<String, crate::locked::Keys>,
)> {
    // an all-zero output means the authenticator did not evaluate PRF
    if prf.data().len() != 32 || prf.data().iter().all(|&b| b == 0) {
        return Err(Error::InvalidPrfOutput);
    }

    let mut prf_key = crate::locked::Vec::new();
    prf_key.extend(std::iter::repeat_n(0, 64));
    let hkdf = hkdf::Hkdf::<sha2::Sha256>::from_prk(prf.data())
        .map_err(|_| Error::HkdfExpand)?;
    let (enc_key, mac_key) = prf_key.data_mut().split_at_mut(32);
    hkdf.expand(b"enc", enc_key)
        .map_err(|_| Error::HkdfExpand)?;
    hkdf.expand(b"mac", mac_key)
        .map_err(|_| Error::HkdfExpand)?;
    let prf_key = crate::locked::Keys::new(prf_key)?;

    let private_key = crate::locked::PrivateKey::new(
        crate::cipherstring::CipherString::new(
            &option.encrypted_private_key,
        )?
        .decrypt_locked_symmetric(&prf_key)?,
    );
    let key = crate::locked::Keys::new(
        crate::cipherstring::CipherString::new(&option.encrypted_user_key)?
            .decrypt_locked_asymmetric(&private_key)?,
    )?;

    unlock_with_user_key(key, protected_private_key, protected_org_keys)
}

// on_tokens gets the rotated tokens before the /sync request, so the
// caller can save them: the old refresh token may already be consumed
pub async fn sync<H>(
    config: &crate::config::Config,
    access_token: &str,
    refresh_token: &str,
    on_tokens: H,
) -> (Option<RefreshedTokens>, Result<crate::api::SyncData>)
where
    H: Fn(RefreshedTokens) -> BoxFuture<()> + Send + Sync,
{
    with_exchange_refresh_token_async(
        access_token,
        refresh_token,
        |access_token| {
            let client = client_for(config);
            let access_token = access_token.to_string();
            Box::pin(async move { client.sync(&access_token).await })
        },
        |refresh_token| {
            let client = client_for(config);
            let refresh_token = refresh_token.to_string();
            Box::pin(async move {
                exchange_refresh_token_async(&client, &refresh_token).await
            })
        },
        on_tokens,
    )
    .await
}

/// A boxed future that resolves to `Result<T>` (not a plain `T`).
pub type BoxFuture<T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<T>> + Send>>;

pub fn add(
    access_token: &str,
    refresh_token: &str,
    name: &str,
    data: &crate::db::EntryData,
    fields: &[crate::db::Field],
    notes: Option<&str>,
    folder_id: Option<&str>,
) -> (Option<RefreshedTokens>, Result<Option<String>>) {
    with_exchange_refresh_token(
        access_token,
        refresh_token,
        |access_token| {
            let (client, _) = api_client()?;
            client.add(access_token, name, data, fields, notes, folder_id)
        },
        exchange_refresh_token,
        save_tokens,
    )
}

pub fn get_cipher(
    access_token: &str,
    refresh_token: &str,
    id: &str,
) -> (Option<RefreshedTokens>, Result<serde_json::Value>) {
    with_exchange_refresh_token(
        access_token,
        refresh_token,
        |access_token| {
            let (client, _) = api_client()?;
            client.get_cipher(access_token, id)
        },
        exchange_refresh_token,
        save_tokens,
    )
}

pub fn update_cipher(
    access_token: &str,
    refresh_token: &str,
    id: &str,
    cipher: &serde_json::Value,
) -> (Option<RefreshedTokens>, Result<()>) {
    with_exchange_refresh_token(
        access_token,
        refresh_token,
        |access_token| {
            let (client, _) = api_client()?;
            client.update_cipher(access_token, id, cipher)
        },
        exchange_refresh_token,
        save_tokens,
    )
}

pub fn remove(
    access_token: &str,
    refresh_token: &str,
    id: &str,
) -> (Option<RefreshedTokens>, Result<()>) {
    with_exchange_refresh_token(
        access_token,
        refresh_token,
        |access_token| {
            let (client, _) = api_client()?;
            client.remove(access_token, id)?;
            Ok(())
        },
        exchange_refresh_token,
        save_tokens,
    )
}

pub fn list_folders(
    access_token: &str,
    refresh_token: &str,
) -> (Option<RefreshedTokens>, Result<Vec<(String, String)>>) {
    with_exchange_refresh_token(
        access_token,
        refresh_token,
        |access_token| {
            let (client, _) = api_client()?;
            client.folders(access_token)
        },
        exchange_refresh_token,
        save_tokens,
    )
}

pub fn create_folder(
    access_token: &str,
    refresh_token: &str,
    name: &str,
) -> (Option<RefreshedTokens>, Result<String>) {
    with_exchange_refresh_token(
        access_token,
        refresh_token,
        |access_token| {
            let (client, _) = api_client()?;
            client.create_folder(access_token, name)
        },
        exchange_refresh_token,
        save_tokens,
    )
}

// the tokens from a successful refresh. refresh_token is None if the server
// doesn't rotate it, in which case the stored one stays valid
#[derive(Debug, Clone)]
pub struct RefreshedTokens {
    pub access_token: String,
    pub refresh_token: Option<String>,
}

impl RefreshedTokens {
    pub fn store(self, db: &mut crate::db::Db) {
        db.refresh_token_rejected = false;
        db.access_token = Some(self.access_token);
        if let Some(refresh_token) = self.refresh_token {
            db.refresh_token = Some(refresh_token);
        }
    }
}

// on_tokens saves the rotated tokens before the retry: the old refresh
// token may already be consumed
fn with_exchange_refresh_token<F, T, E, H>(
    access_token: &str,
    refresh_token: &str,
    f: F,
    exchange: E,
    on_tokens: H,
) -> (Option<RefreshedTokens>, Result<T>)
where
    F: Fn(&str) -> Result<T>,
    E: Fn(&str) -> Result<RefreshedTokens>,
    H: Fn(&RefreshedTokens) -> Result<()>,
{
    match f(access_token) {
        Ok(t) => (None, Ok(t)),
        Err(Error::RequestUnauthorized) => match exchange(refresh_token) {
            Ok(tokens) => {
                if let Err(e) = on_tokens(&tokens) {
                    return (Some(tokens), Err(e));
                }
                let res = f(&tokens.access_token);
                (Some(tokens), res)
            }
            Err(e) => (None, Err(e)),
        },
        Err(e) => (None, Err(e)),
    }
}

// save into a fresh load: the agent may have synced (and rotated tokens)
// while the request was in flight
fn save_tokens(tokens: &RefreshedTokens) -> Result<()> {
    crate::db::Db::update_configured(false, |db| {
        tokens.clone().store(db);
        crate::db::Update::Save(())
    })
}

async fn with_exchange_refresh_token_async<F, T, E, H>(
    access_token: &str,
    refresh_token: &str,
    f: F,
    exchange: E,
    on_tokens: H,
) -> (Option<RefreshedTokens>, Result<T>)
where
    F: Fn(&str) -> BoxFuture<T> + Send + Sync,
    E: Fn(&str) -> BoxFuture<RefreshedTokens> + Send + Sync,
    H: Fn(RefreshedTokens) -> BoxFuture<()> + Send + Sync,
    T: Send,
{
    match f(access_token).await {
        Ok(t) => (None, Ok(t)),
        Err(Error::RequestUnauthorized) => {
            match exchange(refresh_token).await {
                Ok(tokens) => {
                    if let Err(e) = on_tokens(tokens.clone()).await {
                        return (Some(tokens), Err(e));
                    }
                    let res = f(&tokens.access_token).await;
                    (Some(tokens), res)
                }
                Err(e) => (None, Err(e)),
            }
        }
        Err(e) => (None, Err(e)),
    }
}

fn exchange_refresh_token(refresh_token: &str) -> Result<RefreshedTokens> {
    let (client, _) = api_client()?;
    let (access_token, refresh_token) =
        client.exchange_refresh_token(refresh_token)?;
    Ok(RefreshedTokens {
        access_token,
        refresh_token,
    })
}

async fn exchange_refresh_token_async(
    client: &crate::api::Client,
    refresh_token: &str,
) -> Result<RefreshedTokens> {
    let (access_token, refresh_token) =
        client.exchange_refresh_token_async(refresh_token).await?;
    Ok(RefreshedTokens {
        access_token,
        refresh_token,
    })
}

fn api_client() -> Result<(crate::api::Client, crate::config::Config)> {
    let config = crate::config::Config::load()?;
    Ok((client_for(&config), config))
}

fn client_for(config: &crate::config::Config) -> crate::api::Client {
    crate::api::Client::new(
        &config.base_url(),
        &config.identity_url(),
        &config.ui_url(),
        config.client_cert_path(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locked(bytes: impl Iterator<Item = u8>) -> crate::locked::Vec {
        let mut v = crate::locked::Vec::new();
        v.extend(bytes);
        v
    }

    struct PrfFixture {
        user_key: crate::locked::Keys,
        option: crate::db::PrfOption,
        protected_private_key: String,
        orgs: std::collections::HashMap<String, String>,
    }

    fn rand_keys() -> crate::locked::Keys {
        let mut bytes = [0u8; 64];
        rand::fill(&mut bytes[..]);
        crate::locked::Keys::new(locked(bytes.into_iter())).unwrap()
    }

    fn sym(keys: &crate::locked::Keys, plain: &[u8]) -> String {
        crate::cipherstring::CipherString::encrypt_symmetric(keys, plain)
            .unwrap()
            .to_string()
    }

    fn prf_fixture() -> PrfFixture {
        use rsa::pkcs8::DecodePrivateKey as _;

        let der = crate::base64::decode(
            include_str!("testdata/rsa2048.pk8.b64").trim(),
        )
        .unwrap();
        let public = rsa::PrivateKey::from_pkcs8_der(&der)
            .unwrap()
            .to_public_key();
        let wrap = |plain: &[u8]| {
            let ct = public
                .encrypt(
                    &mut rand::rngs::SysRng,
                    rsa::Oaep::<sha1::Sha1>::new(),
                    plain,
                )
                .unwrap();
            format!("4.{}", crate::base64::encode(ct))
        };

        // PRF key per the HKDF rule, computed independently of prf_unlock
        let hkdf = hkdf::Hkdf::<sha2::Sha256>::from_prk(&[7u8; 32]).unwrap();
        let mut prf_key = [0u8; 64];
        hkdf.expand(b"enc", &mut prf_key[..32]).unwrap();
        hkdf.expand(b"mac", &mut prf_key[32..]).unwrap();
        let prf_key =
            crate::locked::Keys::new(locked(prf_key.into_iter())).unwrap();

        let user_key = rand_keys();
        let user_key_bytes: std::vec::Vec<u8> = user_key
            .enc_key()
            .iter()
            .chain(user_key.mac_key())
            .copied()
            .collect();
        let org_key = rand_keys();
        let org_key_bytes: std::vec::Vec<u8> = org_key
            .enc_key()
            .iter()
            .chain(org_key.mac_key())
            .copied()
            .collect();

        PrfFixture {
            option: crate::db::PrfOption {
                credential_id: "cred".to_string(),
                encrypted_private_key: sym(&prf_key, &der),
                encrypted_user_key: wrap(&user_key_bytes),
            },
            protected_private_key: sym(&user_key, &der),
            orgs: std::collections::HashMap::from([(
                "org".to_string(),
                wrap(&org_key_bytes),
            )]),
            user_key,
        }
    }

    fn run_prf_unlock(
        prf: &[u8],
        f: &PrfFixture,
        protected_private_key: &str,
    ) -> Result<(
        crate::locked::Keys,
        std::collections::HashMap<String, crate::locked::Keys>,
    )> {
        prf_unlock(
            &locked(prf.iter().copied()),
            &f.option,
            protected_private_key,
            &f.orgs,
        )
    }

    #[test]
    fn prf_unlock_roundtrip() {
        let f = prf_fixture();
        let (keys, org_keys) =
            run_prf_unlock(&[7u8; 32], &f, &f.protected_private_key).unwrap();
        assert_eq!(keys.enc_key(), f.user_key.enc_key());
        assert_eq!(keys.mac_key(), f.user_key.mac_key());
        assert_eq!(org_keys.len(), 1);
        assert!(org_keys.contains_key("org"));
    }

    #[test]
    fn prf_unlock_rejects_zero_output() {
        let f = prf_fixture();
        let res = run_prf_unlock(&[0u8; 32], &f, &f.protected_private_key);
        assert!(matches!(res, Err(Error::InvalidPrfOutput)));
    }

    #[test]
    fn prf_unlock_rejects_short_output() {
        let f = prf_fixture();
        let res = run_prf_unlock(&[7u8; 31], &f, &f.protected_private_key);
        assert!(matches!(res, Err(Error::InvalidPrfOutput)));
    }

    #[test]
    fn prf_unlock_wrong_prf_fails() {
        let f = prf_fixture();
        let res = run_prf_unlock(&[8u8; 32], &f, &f.protected_private_key);
        assert!(matches!(res, Err(Error::InvalidMac)));
    }

    #[test]
    fn prf_unlock_checks_protected_private_key() {
        let f = prf_fixture();
        let other = sym(&rand_keys(), b"whatever");
        assert!(run_prf_unlock(&[7u8; 32], &f, &other).is_err());
    }

    #[test]
    fn test_unlock_skips_bad_org_key() {
        let pw = locked(b"password".iter().copied());
        let password = crate::locked::Password::new(pw);
        let (email, kdf, iters) =
            ("a@b.c", crate::api::KdfType::Pbkdf2, 5_000);
        let identity = crate::identity::Identity::new(
            email, &password, kdf, iters, None, None,
        )
        .unwrap();

        let master = crate::locked::Keys::new(locked(0..64)).unwrap();
        let protected_key =
            crate::cipherstring::CipherString::encrypt_symmetric(
                &identity.keys,
                master
                    .enc_key()
                    .iter()
                    .chain(master.mac_key())
                    .copied()
                    .collect::<std::vec::Vec<u8>>()
                    .as_slice(),
            )
            .unwrap()
            .to_string();
        let protected_private_key =
            crate::cipherstring::CipherString::encrypt_symmetric(
                &master,
                b"not a real private key",
            )
            .unwrap()
            .to_string();

        let orgs = std::collections::HashMap::from([(
            "bad".to_string(),
            "2.garbage".to_string(),
        )]);
        let (_, org_keys) = unlock(
            email,
            &password,
            kdf,
            iters,
            None,
            None,
            &protected_key,
            &protected_private_key,
            &orgs,
        )
        .unwrap();
        assert!(org_keys.is_empty());
    }

    #[test]
    fn test_store_clears_rejected() {
        let mut db = crate::db::Db {
            refresh_token: Some("old-refresh".to_string()),
            refresh_token_rejected: true,
            ..Default::default()
        };
        RefreshedTokens {
            access_token: "new-access".to_string(),
            refresh_token: Some("new-refresh".to_string()),
        }
        .store(&mut db);
        assert!(!db.refresh_token_rejected);
        assert_eq!(db.refresh_token.as_deref(), Some("new-refresh"));

        db.refresh_token_rejected = true;
        RefreshedTokens {
            access_token: "newer-access".to_string(),
            refresh_token: None,
        }
        .store(&mut db);
        assert!(!db.refresh_token_rejected);
        assert_eq!(db.refresh_token.as_deref(), Some("new-refresh"));
        assert_eq!(db.access_token.as_deref(), Some("newer-access"));
    }

    // the rotated tokens must be saved before the retry: if the process
    // dies during the retry, the old refresh token is already consumed
    #[tokio::test]
    async fn test_tokens_handed_off_before_retry() {
        use std::sync::{Arc, Mutex};

        async fn run(
            fail_handoff: bool,
        ) -> (Vec<&'static str>, Option<RefreshedTokens>, Result<()>)
        {
            let log = Arc::new(Mutex::new(Vec::new()));
            let (f_log, h_log) = (log.clone(), log.clone());
            let (tokens, res) = with_exchange_refresh_token_async(
                "old-access",
                "old-refresh",
                move |access_token| {
                    let log = f_log.clone();
                    let first = access_token == "old-access";
                    Box::pin(async move {
                        if first {
                            return Err(Error::RequestUnauthorized);
                        }
                        log.lock().unwrap().push("retry");
                        Ok(())
                    })
                },
                |_| {
                    Box::pin(async {
                        Ok(RefreshedTokens {
                            access_token: "new-access".to_string(),
                            refresh_token: Some("new-refresh".to_string()),
                        })
                    })
                },
                move |tokens| {
                    let log = h_log.clone();
                    assert_eq!(tokens.access_token, "new-access");
                    Box::pin(async move {
                        log.lock().unwrap().push("handoff");
                        if fail_handoff {
                            return Err(Error::RequestUnauthorized);
                        }
                        Ok(())
                    })
                },
            )
            .await;
            let log = log.lock().unwrap().clone();
            (log, tokens, res)
        }

        let (log, tokens, res) = run(false).await;
        assert_eq!(log, ["handoff", "retry"]);
        assert_eq!(tokens.unwrap().access_token, "new-access");
        assert!(res.is_ok());

        let (log, tokens, res) = run(true).await;
        assert_eq!(log, ["handoff"]);
        assert_eq!(tokens.unwrap().access_token, "new-access");
        assert!(matches!(res, Err(Error::RequestUnauthorized)));
    }

    #[tokio::test]
    async fn sync_uses_the_given_config() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{
            AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _,
        };

        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let paths = Arc::new(Mutex::new(Vec::new()));
        let server_paths = paths.clone();
        let server = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = tokio::io::BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                let path = line.split(' ').nth(1).unwrap().to_string();
                let (status, body) = if path == "/api/sync" {
                    ("401 Unauthorized", "")
                } else {
                    ("400 Bad Request", r#"{"error":"invalid_grant"}"#)
                };
                server_paths.lock().unwrap().push(path);
                let res = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(res.as_bytes()).await.unwrap();
                // closing with unread input could reset the connection
                let _ = stream.read_to_end(&mut Vec::new()).await;
            }
        });

        let config = crate::config::Config {
            base_url: Some(format!("http://127.0.0.1:{port}")),
            ..Default::default()
        };
        let (tokens, res) = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            sync(&config, "access", "refresh", |_| {
                Box::pin(async { Ok(()) })
            }),
        )
        .await
        .unwrap();
        server.abort();

        assert!(tokens.is_none());
        assert!(matches!(res, Err(Error::RefreshTokenInvalid)));
        assert_eq!(
            *paths.lock().unwrap(),
            ["/api/sync", "/identity/connect/token"]
        );
    }

    fn blocking_run(
        fail_save: bool,
    ) -> (Vec<String>, Option<RefreshedTokens>, Result<()>) {
        let log = std::cell::RefCell::new(Vec::new());
        let (tokens, res) = with_exchange_refresh_token(
            "old",
            "old-refresh",
            |access_token| {
                log.borrow_mut().push(format!("f:{access_token}"));
                if access_token == "old" {
                    return Err(Error::RequestUnauthorized);
                }
                Ok(())
            },
            |_| {
                Ok(RefreshedTokens {
                    access_token: "new".to_string(),
                    refresh_token: Some("new-refresh".to_string()),
                })
            },
            |_| {
                log.borrow_mut().push("saved".to_string());
                if fail_save {
                    return Err(Error::RequestUnauthorized);
                }
                Ok(())
            },
        );
        (log.into_inner(), tokens, res)
    }

    #[test]
    fn blocking_retry_saves_tokens_before_retry() {
        let (log, tokens, res) = blocking_run(false);
        assert_eq!(log, ["f:old", "saved", "f:new"]);
        assert!(res.is_ok());
        assert!(tokens.is_some());
    }

    #[test]
    fn blocking_retry_stops_when_save_fails() {
        let (log, tokens, res) = blocking_run(true);
        assert_eq!(log, ["f:old", "saved"]);
        assert!(res.is_err());
        assert!(tokens.is_some());
    }
}
