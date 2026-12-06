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

pub async fn sync(
    access_token: &str,
    refresh_token: &str,
) -> (
    Option<RefreshedTokens>,
    Result<(
        String,
        String,
        std::collections::HashMap<String, String>,
        Vec<crate::db::Entry>,
    )>,
) {
    with_exchange_refresh_token_async(
        access_token,
        refresh_token,
        |access_token| {
            let access_token = access_token.to_string();
            Box::pin(async move { sync_once(&access_token).await })
        },
    )
    .await
}

async fn sync_once(
    access_token: &str,
) -> Result<(
    String,
    String,
    std::collections::HashMap<String, String>,
    Vec<crate::db::Entry>,
)> {
    let (client, _) = api_client()?;
    client.sync(access_token).await
}

pub fn add(
    access_token: &str,
    refresh_token: &str,
    name: &str,
    data: &crate::db::EntryData,
    fields: &[crate::db::Field],
    notes: Option<&str>,
    folder_id: Option<&str>,
) -> (Option<RefreshedTokens>, Result<Option<String>>) {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        add_once(access_token, name, data, fields, notes, folder_id)
    })
}

fn add_once(
    access_token: &str,
    name: &str,
    data: &crate::db::EntryData,
    fields: &[crate::db::Field],
    notes: Option<&str>,
    folder_id: Option<&str>,
) -> Result<Option<String>> {
    let (client, _) = api_client()?;
    client.add(access_token, name, data, fields, notes, folder_id)
}

pub fn get_cipher(
    access_token: &str,
    refresh_token: &str,
    id: &str,
) -> (Option<RefreshedTokens>, Result<serde_json::Value>) {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        let (client, _) = api_client()?;
        client.get_cipher(access_token, id)
    })
}

pub fn update_cipher(
    access_token: &str,
    refresh_token: &str,
    id: &str,
    cipher: &serde_json::Value,
) -> (Option<RefreshedTokens>, Result<()>) {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        let (client, _) = api_client()?;
        client.update_cipher(access_token, id, cipher)
    })
}

pub fn remove(
    access_token: &str,
    refresh_token: &str,
    id: &str,
) -> (Option<RefreshedTokens>, Result<()>) {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        remove_once(access_token, id)
    })
}

fn remove_once(access_token: &str, id: &str) -> Result<()> {
    let (client, _) = api_client()?;
    client.remove(access_token, id)?;
    Ok(())
}

pub fn list_folders(
    access_token: &str,
    refresh_token: &str,
) -> (Option<RefreshedTokens>, Result<Vec<(String, String)>>) {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        list_folders_once(access_token)
    })
}

fn list_folders_once(access_token: &str) -> Result<Vec<(String, String)>> {
    let (client, _) = api_client()?;
    client.folders(access_token)
}

pub fn create_folder(
    access_token: &str,
    refresh_token: &str,
    name: &str,
) -> (Option<RefreshedTokens>, Result<String>) {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        create_folder_once(access_token, name)
    })
}

fn create_folder_once(access_token: &str, name: &str) -> Result<String> {
    let (client, _) = api_client()?;
    client.create_folder(access_token, name)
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
        db.access_token = Some(self.access_token);
        if let Some(refresh_token) = self.refresh_token {
            db.refresh_token = Some(refresh_token);
        }
    }
}

fn with_exchange_refresh_token<F, T>(
    access_token: &str,
    refresh_token: &str,
    f: F,
) -> (Option<RefreshedTokens>, Result<T>)
where
    F: Fn(&str) -> Result<T>,
{
    match f(access_token) {
        Ok(t) => (None, Ok(t)),
        Err(Error::RequestUnauthorized) => {
            match exchange_refresh_token(refresh_token) {
                // keep the new tokens even if the retry fails: the old
                // refresh token may already be consumed
                Ok(tokens) => {
                    let res = f(&tokens.access_token);
                    (Some(tokens), res)
                }
                Err(e) => (None, Err(e)),
            }
        }
        Err(e) => (None, Err(e)),
    }
}

async fn with_exchange_refresh_token_async<F, T>(
    access_token: &str,
    refresh_token: &str,
    f: F,
) -> (Option<RefreshedTokens>, Result<T>)
where
    F: Fn(
            &str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<T>> + Send>,
        > + Send
        + Sync,
    T: Send,
{
    match f(access_token).await {
        Ok(t) => (None, Ok(t)),
        Err(Error::RequestUnauthorized) => {
            match exchange_refresh_token_async(refresh_token).await {
                Ok(tokens) => {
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
    refresh_token: &str,
) -> Result<RefreshedTokens> {
    let (client, _) = api_client()?;
    let (access_token, refresh_token) =
        client.exchange_refresh_token_async(refresh_token).await?;
    Ok(RefreshedTokens {
        access_token,
        refresh_token,
    })
}

fn api_client() -> Result<(crate::api::Client, crate::config::Config)> {
    let config = crate::config::Config::load()?;
    let client = crate::api::Client::new(
        &config.base_url(),
        &config.identity_url(),
        &config.ui_url(),
        config.client_cert_path(),
    );
    Ok((client, config))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locked(bytes: impl Iterator<Item = u8>) -> crate::locked::Vec {
        let mut v = crate::locked::Vec::new();
        v.extend(bytes);
        v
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
}
