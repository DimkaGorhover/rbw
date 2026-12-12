use anyhow::{ensure, Context as _};
use authenticator::{
    authenticatorservice::{AuthenticatorService, SignArgs},
    ctap2::server::{
        AuthenticationExtensionsClientInputs,
        AuthenticationExtensionsPRFInputs, AuthenticationExtensionsPRFValues,
        PublicKeyCredentialDescriptor, PublicKeyCredentialUserEntity,
        UserVerificationRequirement,
    },
    errors::{AuthenticatorError, U2FTokenError},
    statecallback::StateCallback,
    SignResult, StatusPinUv, StatusUpdate,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

use sha2::Digest as _;
use zeroize::Zeroize as _;

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Request {
    challenge: String,
    rp_id: Option<String>,
    // the server may send `null` for these
    allow_credentials: Option<Vec<Credential>>,
    timeout: Option<u64>,
    user_verification: Option<String>,
    extensions: Option<Extensions>,
}

#[derive(serde::Deserialize)]
struct Credential {
    id: String,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Default, serde::Deserialize)]
struct Extensions {
    appid: Option<String>,
}

struct Authentication {
    args: SignArgs,
    client_data: Vec<u8>,
    timeout: std::time::Duration,
    // passkey login: discoverable, `clientDataJSON`, user handle required
    login: bool,
}

fn decode(value: &str) -> anyhow::Result<Vec<u8>> {
    use base64::engine::{
        DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig,
    };
    GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent),
    )
    .decode(value)
    .context("invalid base64url in WebAuthn challenge")
}

fn prepare(
    ui_url: &str,
    challenge: serde_json::Value,
) -> anyhow::Result<Authentication> {
    let request: Request = serde_json::from_value(challenge)
        .context("invalid WebAuthn request from server")?;
    ensure!(
        !request
            .allow_credentials
            .as_deref()
            .unwrap_or_default()
            .is_empty(),
        "WebAuthn 2FA requires registered credential IDs"
    );
    prepare_request(ui_url, request)
}

// Passkey login: discoverable credentials allowed, UV and PRF forced.
fn prepare_login(
    ui_url: &str,
    options: serde_json::Value,
) -> anyhow::Result<Authentication> {
    let request: Request = serde_json::from_value(options)
        .context("invalid WebAuthn request from server")?;
    let mut authentication = with_prf(prepare_request(ui_url, request)?);
    authentication.login = true;
    Ok(authentication)
}

// PRF unlock against stored credential ids, with a local challenge.
fn prepare_unlock(
    ui_url: &str,
    credential_ids: &[String],
) -> anyhow::Result<Authentication> {
    let allow_credentials: Vec<_> = credential_ids
        .iter()
        .filter(|id| match decode(id) {
            Ok(bytes) if !bytes.is_empty() => true,
            _ => {
                log::warn!("skipping unusable passkey credential id {id:?}");
                false
            }
        })
        .map(|id| Credential {
            id: id.clone(),
            kind: "public-key".to_owned(),
        })
        .collect();
    ensure!(
        !allow_credentials.is_empty(),
        "no usable passkey credential ids"
    );
    let mut challenge = [0u8; 32];
    rand::fill(&mut challenge[..]);
    let request = Request {
        challenge: URL_SAFE_NO_PAD.encode(challenge),
        rp_id: None,
        allow_credentials: Some(allow_credentials),
        timeout: Some(60_000),
        user_verification: Some("required".to_owned()),
        extensions: None,
    };
    Ok(with_prf(prepare_request(ui_url, request)?))
}

fn with_prf(mut authentication: Authentication) -> Authentication {
    authentication.args.user_verification_req =
        UserVerificationRequirement::Required;
    // The crate applies the "WebAuthn PRF" salt hash itself.
    authentication.args.extensions.prf =
        Some(AuthenticationExtensionsPRFInputs {
            eval: Some(AuthenticationExtensionsPRFValues {
                first: sha2::Sha256::digest(b"passwordless-login").to_vec(),
                second: None,
            }),
            eval_by_credential: None,
        });
    authentication
}

fn prepare_request(
    ui_url: &str,
    request: Request,
) -> anyhow::Result<Authentication> {
    let url = url::Url::parse(ui_url).context("invalid web vault URL")?;
    let host = url.domain().context("WebAuthn requires a domain name")?;
    ensure!(
        url.scheme() == "https"
            || (url.scheme() == "http" && host == "localhost"),
        "WebAuthn requires HTTPS (except on localhost)"
    );
    let origin = url.origin().ascii_serialization();
    let rp_id = request.rp_id.unwrap_or_else(|| host.to_owned());
    // Require an exact match rather than accepting arbitrary domain suffixes
    // without a public suffix list. Use ui_url for split hosts.
    ensure!(
        rp_id == host,
        "WebAuthn relying party {rp_id} does not match the web vault host \
         {host}; if your web vault is served from a different host, set it \
         with `rbw config set ui_url`"
    );
    let extensions = request.extensions.unwrap_or_default();
    if let Some(appid) = &extensions.appid {
        let appid =
            url::Url::parse(appid).context("invalid WebAuthn AppID")?;
        ensure!(
            appid.origin() == url.origin(),
            "WebAuthn AppID must belong to the configured web vault origin"
        );
    }
    let challenge = decode(&request.challenge)?;
    ensure!(!challenge.is_empty(), "empty WebAuthn challenge");
    // Hash and submit exactly the same client data bytes.
    let client_data = serde_json::to_vec(&serde_json::json!({
        "type": "webauthn.get",
        "challenge": URL_SAFE_NO_PAD.encode(challenge),
        "origin": origin,
        "crossOrigin": false,
    }))?;
    let allow_list = request
        .allow_credentials
        .unwrap_or_default()
        .into_iter()
        .map(|credential| {
            ensure!(
                credential.kind == "public-key",
                "unsupported WebAuthn credential type"
            );
            let id = decode(&credential.id)?;
            ensure!(!id.is_empty(), "empty WebAuthn credential ID");
            Ok(PublicKeyCredentialDescriptor {
                id,
                transports: vec![],
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let user_verification_req = match request.user_verification.as_deref() {
        Some("discouraged") => UserVerificationRequirement::Discouraged,
        Some("required") => UserVerificationRequirement::Required,
        Some("preferred") | None => UserVerificationRequirement::Preferred,
        Some(_) => {
            anyhow::bail!("invalid WebAuthn user verification requirement")
        }
    };
    Ok(Authentication {
        args: SignArgs {
            client_data_hash: sha2::Sha256::digest(&client_data).into(),
            origin,
            relying_party_id: rp_id,
            allow_list,
            user_verification_req,
            user_presence_req: true,
            extensions: AuthenticationExtensionsClientInputs {
                app_id: extensions.appid,
                ..Default::default()
            },
            pin: None,
            use_ctap1_fallback: false,
        },
        client_data,
        timeout: std::time::Duration::from_millis(
            request.timeout.unwrap_or(60_000).clamp(1_000, 120_000),
        ),
        login: false,
    })
}

fn assertion_token(
    result: authenticator::SignResult,
    authentication: &Authentication,
) -> anyhow::Result<String> {
    let assertion = result.assertion;
    let credential = assertion
        .credentials
        .as_ref()
        .or_else(|| {
            (!authentication.login
                && authentication.args.allow_list.len() == 1)
                .then(|| &authentication.args.allow_list[0])
        })
        .context("security key did not identify the credential")?;
    // A discoverable login may return any credential for this rpId.
    ensure!(
        authentication.login
            || authentication
                .args
                .allow_list
                .iter()
                .any(|allowed| allowed.id == credential.id),
        "security key returned an unrequested credential"
    );
    let user_handle = assertion
        .user
        .map(|user| user.id)
        // 2FA keeps release A's output: an empty id is sent as ""
        .filter(|id| !authentication.login || !id.is_empty())
        .map(|id| URL_SAFE_NO_PAD.encode(id));
    ensure!(
        !authentication.login || user_handle.is_some(),
        "security key returned no user handle"
    );
    // Bitwarden's login endpoint wants `clientDataJSON`; 2FA keeps release A's.
    let client_data_key = if authentication.login {
        "clientDataJSON"
    } else {
        "clientDataJson"
    };
    let id = URL_SAFE_NO_PAD.encode(&credential.id);
    let mut extensions = serde_json::Map::new();
    if let Some(appid) = result.extensions.app_id {
        extensions.insert("appid".into(), appid.into());
    }
    Ok(serde_json::json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "response": {
            "authenticatorData": URL_SAFE_NO_PAD.encode(assertion.auth_data.to_vec()),
            client_data_key: URL_SAFE_NO_PAD.encode(&authentication.client_data),
            "signature": URL_SAFE_NO_PAD.encode(assertion.signature),
            "userHandle": user_handle,
        },
        "extensions": extensions,
    }).to_string())
}

fn select_by_email(
    entities: &[PublicKeyCredentialUserEntity],
    email: &str,
) -> Option<usize> {
    let email = email.to_lowercase();
    entities.iter().position(|entity| {
        entity
            .name
            .as_ref()
            .is_some_and(|name| name.to_lowercase() == email)
    })
}

// Copies the PRF output into locked memory and wipes the crate's copy.
fn prf_output(result: &mut SignResult) -> anyhow::Result<rbw::locked::Vec> {
    let values = result
        .extensions
        .prf
        .as_mut()
        .and_then(|prf| prf.results.as_mut())
        .context("security key returned no PRF output")?;
    let mut prf = rbw::locked::Vec::new();
    prf.extend(values.first.iter().copied());
    values.first.zeroize();
    if let Some(second) = &mut values.second {
        second.zeroize();
    }
    Ok(prf)
}

// Index of the returned credential in `ids`; None if the key named none
// and several were allowed.
fn credential_index(
    result: &SignResult,
    ids: &[String],
) -> anyhow::Result<Option<usize>> {
    let Some(credential) = &result.assertion.credentials else {
        return Ok((ids.len() == 1).then_some(0));
    };
    let index = ids
        .iter()
        .position(|id| decode(id).is_ok_and(|id| id == credential.id))
        .context("security key returned an unrequested credential")?;
    Ok(Some(index))
}

fn check_login_user(result: &SignResult, email: &str) -> anyhow::Result<()> {
    ensure!(
        result.assertion.credentials.is_some(),
        "security key did not identify the credential"
    );
    let user = result
        .assertion
        .user
        .as_ref()
        .filter(|user| !user.id.is_empty())
        .context("security key returned no user handle")?;
    if let Some(name) = &user.name {
        ensure!(
            name.to_lowercase() == email.to_lowercase(),
            "the passkey on this key belongs to {name:?}, not {email}"
        );
    }
    Ok(())
}

const PLUG_IN_WAIT: std::time::Duration = std::time::Duration::from_secs(3);
const PLUG_IN_ROUNDS: usize = 5;
// The library's clock starts at `sign`, not when the key appears, so give
// it plenty; rbw's own timer (`authentication.timeout`) is the real limit.
const LIBRARY_TIMEOUT_MS: u64 = 600_000;

#[derive(Debug)]
pub enum KeyFailure {
    ClientGone,
    KeyCancelled,
    PinCancelled,
    Other(anyhow::Error),
}

impl From<anyhow::Error> for KeyFailure {
    fn from(err: anyhow::Error) -> Self {
        Self::Other(err)
    }
}

enum PlugIn<T> {
    Answered(T),
    Cancelled,
    NoKey,
    DialogFailed(rbw::error::Error),
    ClientGone,
}

// Waits `wait` for the key, then asks the user to plug it in, up to
// PLUG_IN_ROUNDS times. `key` is pinned once, so an answer is never lost;
// answering while the dialog is open drops (closes) the dialog.
async fn plug_in_loop<T, A, C, F>(
    key: A,
    mut confirm: C,
    mut gone: tokio::sync::watch::Receiver<bool>,
    wait: std::time::Duration,
) -> PlugIn<T>
where
    A: std::future::Future<Output = T>,
    C: FnMut() -> F,
    F: std::future::Future<Output = rbw::error::Result<bool>>,
{
    let mut key = std::pin::pin!(key);
    for round in 0..=PLUG_IN_ROUNDS {
        tokio::select! {
            biased;
            Ok(_) = gone.wait_for(|g| *g) => return PlugIn::ClientGone,
            answer = &mut key => return PlugIn::Answered(answer),
            () = tokio::time::sleep(wait) => {}
        }
        if round == PLUG_IN_ROUNDS {
            break;
        }
        tokio::select! {
            biased;
            Ok(_) = gone.wait_for(|g| *g) => return PlugIn::ClientGone,
            answer = &mut key => return PlugIn::Answered(answer),
            confirmed = confirm() => match confirmed {
                Ok(true) => {}
                Ok(false) => return PlugIn::Cancelled,
                Err(err) => return PlugIn::DialogFailed(err),
            },
        }
    }
    PlugIn::NoKey
}

// Dropping this cancels a pending sign when `run` returns on rbw's timer.
struct Service(AuthenticatorService);
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.cancel();
    }
}

pub async fn progress(
    sock: &mut crate::sock::Sock,
    message: &str,
) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Progress {
        message: message.to_owned(),
    })
    .await
}

pub async fn authenticate(
    sock: &mut crate::sock::Sock,
    environment: &rbw::protocol::Environment,
    ui_url: &str,
    challenge: serde_json::Value,
) -> Result<String, KeyFailure> {
    let authentication = prepare(ui_url, challenge)?;
    let result =
        run(Some(sock), environment, &authentication, &Select::First).await?;
    Ok(assertion_token(result, &authentication)?)
}

pub struct PasskeyAssertion {
    pub device_response: String,
    // id of the credential that signed, URL-safe base64 without padding
    pub credential_id: String,
    pub prf: Option<rbw::locked::Vec>,
}

pub async fn passkey_login(
    sock: &mut crate::sock::Sock,
    environment: &rbw::protocol::Environment,
    ui_url: &str,
    options: serde_json::Value,
    email: &str,
) -> Result<PasskeyAssertion, KeyFailure> {
    let authentication = prepare_login(ui_url, options)?;
    let mut result = run(
        Some(sock),
        environment,
        &authentication,
        &Select::Email(email.to_owned()),
    )
    .await?;
    // Taken first so the crate's copy is wiped even if the checks fail.
    let prf = prf_output(&mut result).ok();
    // Never send an assertion for another account.
    check_login_user(&result, email)?;
    let credential_id = URL_SAFE_NO_PAD.encode(
        &result
            .assertion
            .credentials
            .as_ref()
            .context("security key did not identify the credential")?
            .id,
    );
    Ok(PasskeyAssertion {
        credential_id,
        device_response: assertion_token(result, &authentication)?,
        prf,
    })
}

pub struct PrfAssertion {
    pub index: Option<usize>,
    pub prf: rbw::locked::Vec,
}

pub async fn prf_assertion(
    sock: Option<&mut crate::sock::Sock>,
    environment: &rbw::protocol::Environment,
    ui_url: &str,
    credential_ids: &[String],
) -> Result<PrfAssertion, KeyFailure> {
    let authentication = prepare_unlock(ui_url, credential_ids)?;
    let mut result =
        run(sock, environment, &authentication, &Select::First).await?;
    let prf = prf_output(&mut result)?;
    Ok(PrfAssertion {
        index: credential_index(&result, credential_ids)?,
        prf,
    })
}

enum Select {
    // all allowed credentials belong to this account
    First,
    Email(String),
}

async fn run(
    mut sock: Option<&mut crate::sock::Sock>,
    environment: &rbw::protocol::Environment,
    authentication: &Authentication,
    select: &Select,
) -> Result<SignResult, KeyFailure> {
    let pinentry = crate::actions::config_pinentry()?;
    // ssh agent requests have no client; a live sender that never fires
    let (_keep, never) = tokio::sync::watch::channel(false);
    let gone = crate::actions::CLIENT_GONE
        .try_with(Clone::clone)
        .unwrap_or(never);
    let mut service = Service(
        AuthenticatorService::new().context("failed to initialize FIDO")?,
    );
    service.0.add_detected_transports();
    let (status_tx, status_rx) = std::sync::mpsc::channel();
    let (updates_tx, mut updates_rx) = tokio::sync::mpsc::unbounded_channel();
    // Forward the synchronous status channel without blocking the executor;
    // ends once every sender (ours and the service's) is gone.
    std::thread::spawn(move || {
        while let Ok(status) = status_rx.recv() {
            if updates_tx.send(status).is_err() {
                break;
            }
        }
    });

    // The first status update or result. A sign that times out before any
    // status means no key was there: start it again.
    let key = async {
        loop {
            let (result_tx, mut result_rx) = tokio::sync::oneshot::channel();
            service
                .0
                .sign(
                    LIBRARY_TIMEOUT_MS,
                    authentication.args.clone(),
                    status_tx.clone(),
                    StateCallback::new(Box::new(move |result| {
                        let _ = result_tx.send(result);
                    })),
                )
                .context("failed to start FIDO authentication")?;
            tokio::select! {
                biased;
                Some(status) = updates_rx.recv() => {
                    return anyhow::Ok((Some(status), result_rx));
                }
                result = &mut result_rx => match result {
                    Ok(Err(AuthenticatorError::U2FToken(
                        U2FTokenError::NotAllowed,
                    ))) => {}
                    result => {
                        let (tx, rx) = tokio::sync::oneshot::channel();
                        let _ = tx.send(result.context(
                            "FIDO operation ended without a result",
                        )?);
                        return Ok((None, rx));
                    }
                },
            }
        }
    };
    let (mut status, mut result_rx) = match plug_in_loop(
        key,
        || {
            rbw::pinentry::confirm(
                &pinentry,
                "rbw",
                "Plug in your security key.",
                "OK",
                "Cancel",
                environment,
            )
        },
        gone.clone(),
        PLUG_IN_WAIT,
    )
    .await
    {
        PlugIn::Answered(answer) => answer?,
        PlugIn::Cancelled => return Err(KeyFailure::KeyCancelled),
        PlugIn::NoKey => {
            return Err(KeyFailure::Other(anyhow::anyhow!(
                "no security key found after {PLUG_IN_ROUNDS} tries"
            )))
        }
        PlugIn::DialogFailed(err) => {
            return Err(KeyFailure::Other(
                anyhow::Error::from(err).context("plug-in dialog failed"),
            ))
        }
        PlugIn::ClientGone => return Err(KeyFailure::ClientGone),
    };

    let mut unmatched = false;
    let status_loop = async {
        loop {
            if let Some(status) = status.take() {
                handle_status(
                    status,
                    sock.as_deref_mut(),
                    environment,
                    &pinentry,
                    select,
                    &mut unmatched,
                )
                .await?;
            }
            tokio::select! {
                result = &mut result_rx => {
                    let result = result
                        .context("FIDO operation ended without a result")?;
                    if let (true, Select::Email(email), Err(AuthenticatorError::CancelledByUser)) =
                        (unmatched, select, &result)
                    {
                        return Err(KeyFailure::Other(anyhow::anyhow!(
                            "no passkey for {email} on this key"
                        )));
                    }
                    return Ok::<_, KeyFailure>(
                        result.context("security key authentication failed")?,
                    );
                }
                Some(next) = updates_rx.recv() => status = Some(next),
            }
        }
    };
    let mut gone = gone;
    let result = tokio::select! {
        biased;
        Ok(_) = gone.wait_for(|g| *g) => return Err(KeyFailure::ClientGone),
        result = status_loop => result?,
        () = tokio::time::sleep(authentication.timeout) => {
            return Err(KeyFailure::Other(anyhow::anyhow!(
                "timed out waiting for the security key"
            )));
        }
    };
    Ok(result)
}

async fn handle_status(
    status: StatusUpdate,
    sock: Option<&mut crate::sock::Sock>,
    environment: &rbw::protocol::Environment,
    pinentry: &str,
    select: &Select,
    unmatched: &mut bool,
) -> Result<(), KeyFailure> {
    match status {
        StatusUpdate::PresenceRequired | StatusUpdate::SelectDeviceNotice => {
            if let Some(sock) = sock {
                progress(sock, "Touch your security key.").await?;
            }
        }
        StatusUpdate::PinUvError(status) => {
            let (sender, error) = match status {
                StatusPinUv::PinRequired(sender) => (sender, None),
                StatusPinUv::InvalidPin(sender, attempts) => {
                    let error = attempts.map_or_else(
                        || "Incorrect security key PIN".to_owned(),
                        |attempts| {
                            format!(
                                "Incorrect security key PIN ({attempts} \
                                 attempts remaining)"
                            )
                        },
                    );
                    (sender, Some(error))
                }
                StatusPinUv::UvBlocked => {
                    if let Some(sock) = sock {
                        progress(
                            sock,
                            "Fingerprint is blocked; use the key's PIN.",
                        )
                        .await?;
                    }
                    return Ok(());
                }
                StatusPinUv::InvalidUv(_) => {
                    if let Some(sock) = sock {
                        progress(
                            sock,
                            "Security key verification failed; try again \
                             on the key.",
                        )
                        .await?;
                    }
                    return Ok(());
                }
                status => {
                    return Err(KeyFailure::Other(anyhow::anyhow!(
                        "security key PIN/verification failed: {status:?}"
                    )))
                }
            };
            // Without a client there is no progress line saying to touch.
            let description = if sock.is_some() {
                "Enter the PIN for your FIDO security key."
            } else {
                "Enter the PIN for your FIDO security key, then touch the key."
            };
            let pin = match crate::actions::getpin(
                pinentry,
                "Security Key PIN",
                description,
                error.as_deref(),
                environment,
                true,
            )
            .await
            {
                Ok(pin) => pin,
                Err(rbw::error::Error::PinentryCancelled) => {
                    return Err(KeyFailure::PinCancelled)
                }
                Err(err) => {
                    return Err(anyhow::Error::new(err)
                        .context("failed to read security key PIN")
                        .into())
                }
            };
            let pin = std::str::from_utf8(pin.password())
                .context("security key PIN is not UTF-8")?;
            // shortcut: authenticator::Pin holds the PIN in a plain String, not locked memory; upgrade if the crate takes bytes
            sender
                .send(authenticator::Pin::new(pin))
                .context("security key stopped waiting for a PIN")?;
        }
        StatusUpdate::SelectResultNotice(sender, entities) => {
            let choice = match select {
                Select::First => Some(0),
                Select::Email(email) => select_by_email(&entities, email),
            };
            // None makes the crate cancel; run reports it as no passkey.
            *unmatched = choice.is_none();
            sender
                .send(choice)
                .context("failed to select security key credential")?;
        }
        StatusUpdate::InteractiveManagement(_) => {
            return Err(KeyFailure::Other(anyhow::anyhow!(
                "unexpected FIDO management request"
            )))
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn challenge() -> serde_json::Value {
        json!({
            "challenge": "AQIDBA", "rpId": "vault.example.com",
            "allowCredentials": [{"type": "public-key", "id": "BQYH"}],
            "userVerification": "discouraged",
            "extensions": {"appid": "https://vault.example.com/app-id.json"},
            "timeout": 60000,
        })
    }

    #[test]
    fn parses_null_allow_credentials_and_extensions() {
        let mut options = challenge();
        options["allowCredentials"] = serde_json::Value::Null;
        options["extensions"] = serde_json::Value::Null;
        prepare_login("https://vault.example.com", options).unwrap();
    }

    #[test]
    fn credential_id_string_round_trips_through_decode() {
        let id = [0u8, 1, 2, 250, 251, 252, 253];
        let s = URL_SAFE_NO_PAD.encode(id);
        assert_eq!(decode(&s).unwrap(), id);
    }

    #[test]
    fn prepares_vaultwarden_request_and_hashes_exact_client_data() {
        let authentication =
            prepare("https://vault.example.com/path/", challenge()).unwrap();
        assert_eq!(authentication.args.relying_party_id, "vault.example.com");
        assert_eq!(authentication.args.allow_list[0].id, [5, 6, 7]);
        assert_eq!(
            authentication.args.user_verification_req,
            UserVerificationRequirement::Discouraged
        );
        assert!(authentication.args.user_presence_req);
        let data: serde_json::Value =
            serde_json::from_slice(&authentication.client_data).unwrap();
        assert_eq!(
            data,
            json!({
                "type": "webauthn.get", "challenge": "AQIDBA",
                "origin": "https://vault.example.com", "crossOrigin": false,
            })
        );
        let hash: [u8; 32] =
            sha2::Sha256::digest(&authentication.client_data).into();
        assert_eq!(authentication.args.client_data_hash, hash);
    }

    #[test]
    fn prepare_rejects_untrusted_origins_and_appids() {
        for url in [
            "http://vault.example.com",
            "https://evil.example",
            "file:///tmp/vault",
            "https://127.0.0.1",
        ] {
            assert!(prepare(url, challenge()).is_err(), "{url}");
        }
        for rp_id in [
            "example.com",
            "com",
            "evil.example",
            "vault.example.com.evil.example",
        ] {
            let mut request = challenge();
            request["rpId"] = rp_id.into();
            assert!(
                prepare("https://vault.example.com", request).is_err(),
                "{rp_id}"
            );
        }
        let mut request = challenge();
        request["extensions"]["appid"] =
            "https://evil.example/app-id.json".into();
        assert!(prepare("https://vault.example.com", request).is_err());
    }

    #[test]
    fn preserves_required_verification_and_bounds_timeout() {
        let mut request = challenge();
        request["userVerification"] = "required".into();
        request["timeout"] = u64::MAX.into();
        let authentication =
            prepare("https://vault.example.com", request).unwrap();
        assert_eq!(
            authentication.args.user_verification_req,
            UserVerificationRequirement::Required
        );
        assert_eq!(authentication.timeout.as_secs(), 120);
    }

    #[test]
    fn rejects_malformed_or_discoverable_requests() {
        for (key, value) in [
            ("challenge", json!("!invalid!")),
            ("challenge", json!("")),
            ("allowCredentials", json!([])),
            (
                "allowCredentials",
                json!([{"type": "public-key", "id": ""}]),
            ),
            (
                "allowCredentials",
                json!([{"type": "password", "id": "AQID"}]),
            ),
            ("userVerification", json!("ignore")),
        ] {
            let mut request = challenge();
            request[key] = value;
            assert!(
                prepare("https://vault.example.com", request).is_err(),
                "{key}"
            );
        }
    }

    #[test]
    fn supports_padded_base64_and_default_rp_id() {
        let mut request = challenge();
        request["challenge"] = "AQIDBA==".into();
        request.as_object_mut().unwrap().remove("rpId");
        request["extensions"] = json!({});
        let authentication =
            prepare("https://vault.example.com:8443/path", request).unwrap();
        let data: serde_json::Value =
            serde_json::from_slice(&authentication.client_data).unwrap();
        assert_eq!(data["challenge"], "AQIDBA");
        assert_eq!(data["origin"], "https://vault.example.com:8443");
    }

    fn result() -> authenticator::SignResult {
        use authenticator::ctap2::{
            attestation::{
                AuthenticatorData, AuthenticatorDataFlags, Extension,
            },
            commands::get_assertion::{Assertion, GetAssertionResult},
            server::{
                AuthenticationExtensionsClientOutputs,
                AuthenticatorAttachment, RpIdHash,
            },
        };
        GetAssertionResult {
            assertion: Assertion {
                credentials: None,
                auth_data: AuthenticatorData {
                    rp_id_hash: RpIdHash::from(&[0; 32][..]).unwrap(),
                    flags: AuthenticatorDataFlags::USER_PRESENT,
                    counter: 1,
                    credential_data: None,
                    extensions: Extension::default(),
                },
                signature: vec![8, 9, 10],
                user: None,
            },
            attachment: AuthenticatorAttachment::CrossPlatform,
            extensions: AuthenticationExtensionsClientOutputs {
                app_id: Some(true),
                ..Default::default()
            },
        }
    }

    #[test]
    fn serializes_assertion_in_vaultwarden_wire_format() {
        let authentication =
            prepare("https://vault.example.com", challenge()).unwrap();
        let token: serde_json::Value = serde_json::from_str(
            &assertion_token(result(), &authentication).unwrap(),
        )
        .unwrap();
        assert_eq!(token["id"], "BQYH");
        assert_eq!(token["rawId"], token["id"]);
        assert_eq!(token["type"], "public-key");
        assert_eq!(token["response"]["signature"], "CAkK");
        assert_eq!(token["extensions"], json!({"appid": true}));
        assert!(token["response"]["userHandle"].is_null());
        assert_eq!(
            decode(token["response"]["clientDataJson"].as_str().unwrap())
                .unwrap(),
            authentication.client_data
        );
        let auth_data =
            decode(token["response"]["authenticatorData"].as_str().unwrap())
                .unwrap();
        assert_eq!(auth_data.len(), 37);
        assert_eq!(&auth_data[32..], &[1, 0, 0, 0, 1]);
    }

    #[test]
    fn rejects_unknown_or_ambiguous_credentials() {
        let mut authentication =
            prepare("https://vault.example.com", challenge()).unwrap();
        let mut unknown = result();
        unknown.assertion.credentials = Some(PublicKeyCredentialDescriptor {
            id: vec![99],
            transports: vec![],
        });
        assert!(assertion_token(unknown, &authentication).is_err());
        authentication
            .args
            .allow_list
            .push(PublicKeyCredentialDescriptor {
                id: vec![99],
                transports: vec![],
            });
        assert!(assertion_token(result(), &authentication).is_err());
    }

    #[test]
    fn prepare_bitwarden_cloud() {
        let request = json!({
            "challenge": "AQIDBA", "rpId": "vault.bitwarden.com",
            "allowCredentials": [{"type": "public-key", "id": "BQYH"}],
            "userVerification": "discouraged",
            "extensions": {"appid": "https://vault.bitwarden.com/app-id.json"},
        });
        let authentication =
            prepare("https://vault.bitwarden.com", request).unwrap();
        assert_eq!(authentication.args.origin, "https://vault.bitwarden.com");
        assert!(!authentication.args.use_ctap1_fallback);
    }

    #[test]
    fn prepare_rejects_rp_mismatch_naming_hosts() {
        let mut request = challenge();
        request["rpId"] = "evil.example".into();
        let Err(err) = prepare("https://vault.bitwarden.com", request) else {
            panic!("expected error");
        };
        let text = err.to_string();
        assert!(text.contains("evil.example"), "{text}");
        assert!(text.contains("vault.bitwarden.com"), "{text}");
        assert!(text.contains("rbw config set ui_url"), "{text}");
    }

    fn login_options() -> serde_json::Value {
        json!({
            "challenge": "AQID", "rpId": "vault.bitwarden.com",
            "allowCredentials": [], "userVerification": "required",
            "timeout": 60000,
        })
    }

    fn assert_prf(authentication: &Authentication) {
        let ext = &authentication.args.extensions;
        assert_eq!(
            ext.prf.as_ref().unwrap().eval.as_ref().unwrap().first,
            sha2::Sha256::digest(b"passwordless-login").to_vec()
        );
        assert!(ext.hmac_get_secret.is_none());
        assert_eq!(
            authentication.args.user_verification_req,
            UserVerificationRequirement::Required
        );
    }

    fn user(
        id: &[u8],
        name: Option<&str>,
    ) -> authenticator::ctap2::server::PublicKeyCredentialUserEntity {
        authenticator::ctap2::server::PublicKeyCredentialUserEntity {
            id: id.to_vec(),
            name: name.map(str::to_owned),
            display_name: None,
        }
    }

    fn login_result() -> authenticator::SignResult {
        let mut result = result();
        result.assertion.credentials = Some(PublicKeyCredentialDescriptor {
            id: vec![4, 5, 6],
            transports: vec![],
        });
        result.assertion.user =
            Some(user(&[7, 8, 9], Some("me@example.com")));
        result
    }

    #[test]
    fn prepare_login_discoverable_with_prf() {
        let authentication =
            prepare_login("https://vault.bitwarden.com", login_options())
                .unwrap();
        assert_eq!(authentication.args.allow_list, []);
        assert_prf(&authentication);
        let data: serde_json::Value =
            serde_json::from_slice(&authentication.client_data).unwrap();
        assert_eq!(data["challenge"], "AQID");
    }

    #[test]
    fn prepare_login_keeps_origin_checks() {
        let mut options = login_options();
        options["rpId"] = "evil.com".into();
        let Err(err) = prepare_login("https://vault.bitwarden.com", options)
        else {
            panic!("expected error");
        };
        let text = err.to_string();
        assert!(text.contains("evil.com"), "{text}");
        assert!(text.contains("vault.bitwarden.com"), "{text}");
        assert!(prepare_login("http://vault.bitwarden.com", login_options())
            .is_err());
    }

    #[test]
    fn prepare_unlock_uses_ids_and_random_challenge() {
        let ids = ["AQID".to_owned(), "BAUG".to_owned()];
        let first =
            prepare_unlock("https://vault.example.com", &ids).unwrap();
        let ids_out: Vec<_> =
            first.args.allow_list.iter().map(|c| c.id.clone()).collect();
        assert_eq!(ids_out, [vec![1, 2, 3], vec![4, 5, 6]]);
        assert_eq!(first.args.relying_party_id, "vault.example.com");
        assert_eq!(first.timeout.as_secs(), 60);
        assert_prf(&first);
        let second =
            prepare_unlock("https://vault.example.com", &ids).unwrap();
        let challenge = |a: &Authentication| {
            let data: serde_json::Value =
                serde_json::from_slice(&a.client_data).unwrap();
            decode(data["challenge"].as_str().unwrap()).unwrap()
        };
        assert_eq!(challenge(&first).len(), 32);
        assert_eq!(challenge(&second).len(), 32);
        assert_ne!(challenge(&first), challenge(&second));
        assert!(prepare_unlock("https://vault.example.com", &[]).is_err());
        assert!(prepare_unlock(
            "https://vault.example.com",
            &["!bad!".to_owned()]
        )
        .is_err());
    }

    #[test]
    fn unlock_matches_credential_by_bytes() {
        let ids = ["AQID".to_owned(), "BAUG".to_owned()];
        let mut result = login_result();
        assert_eq!(credential_index(&result, &ids).unwrap(), Some(1));
        let padded = ["!bad!".to_owned(), "AQI=".to_owned()];
        result.assertion.credentials.as_mut().unwrap().id = vec![1, 2];
        assert_eq!(credential_index(&result, &padded).unwrap(), Some(1));
        result.assertion.credentials.as_mut().unwrap().id = vec![99];
        assert!(credential_index(&result, &ids).is_err());
        result.assertion.credentials = None;
        assert_eq!(credential_index(&result, &ids[..1]).unwrap(), Some(0));
        assert_eq!(credential_index(&result, &ids).unwrap(), None);
    }

    #[test]
    fn login_assertion_wire_format() {
        let authentication =
            prepare_login("https://vault.bitwarden.com", login_options())
                .unwrap();
        let token: serde_json::Value = serde_json::from_str(
            &assertion_token(login_result(), &authentication).unwrap(),
        )
        .unwrap();
        assert_eq!(token["id"], "BAUG");
        assert!(token["response"].get("clientDataJson").is_none());
        assert_eq!(
            decode(token["response"]["clientDataJSON"].as_str().unwrap())
                .unwrap(),
            authentication.client_data
        );
        assert_eq!(token["response"]["userHandle"], "BwgJ");
    }

    #[test]
    fn login_assertion_requires_credential_and_user() {
        let authentication =
            prepare_login("https://vault.bitwarden.com", login_options())
                .unwrap();
        assert!(assertion_token(login_result(), &authentication).is_ok());
        let mut no_credential = login_result();
        no_credential.assertion.credentials = None;
        assert!(assertion_token(no_credential, &authentication).is_err());
        let mut no_user = login_result();
        no_user.assertion.user = None;
        assert!(assertion_token(no_user, &authentication).is_err());
        let mut empty_id = login_result();
        empty_id.assertion.user = Some(user(&[], Some("me@example.com")));
        assert!(assertion_token(empty_id, &authentication).is_err());
    }

    #[test]
    fn prf_output_missing_is_failure() {
        use authenticator::ctap2::server::{
            AuthenticationExtensionsPRFOutputs,
            AuthenticationExtensionsPRFValues,
        };
        let mut result = result();
        assert!(prf_output(&mut result).is_err());
        result.extensions.prf = Some(AuthenticationExtensionsPRFOutputs {
            enabled: None,
            results: None,
        });
        assert!(prf_output(&mut result).is_err());
        result.extensions.prf.as_mut().unwrap().results =
            Some(AuthenticationExtensionsPRFValues {
                first: vec![3; 32],
                second: None,
            });
        assert_eq!(prf_output(&mut result).unwrap().data(), [3; 32]);
        let left = result.extensions.prf.unwrap().results.unwrap().first;
        assert!(left.iter().all(|&b| b == 0), "crate copy not zeroized");
    }

    #[test]
    fn login_rejects_other_account_name() {
        let mut result = login_result();
        assert!(check_login_user(&result, "ME@example.com").is_ok());
        assert!(check_login_user(&result, "other@example.com").is_err());
        result.assertion.user = Some(user(&[7], None));
        assert!(check_login_user(&result, "other@example.com").is_ok());
        result.assertion.user = Some(user(&[], None));
        assert!(check_login_user(&result, "me@example.com").is_err());
        result.assertion.credentials = None;
        result.assertion.user = Some(user(&[7], None));
        assert!(check_login_user(&result, "me@example.com").is_err());
    }

    #[test]
    fn login_name_mismatch_escapes_control_characters() {
        let mut result = login_result();
        result.assertion.user = Some(user(&[7], Some("evil\x1b[2J")));
        let err = check_login_user(&result, "me@example.com").unwrap_err();
        assert!(!err.to_string().contains('\x1b'), "{err}");
    }

    #[test]
    fn two_factor_keeps_empty_user_handle() {
        let authentication =
            prepare("https://vault.example.com", challenge()).unwrap();
        let mut result = result();
        result.assertion.user = Some(user(&[], None));
        let token: serde_json::Value = serde_json::from_str(
            &assertion_token(result, &authentication).unwrap(),
        )
        .unwrap();
        assert_eq!(token["response"]["userHandle"], "");
    }

    #[test]
    fn select_by_email_picks_case_insensitively() {
        let entities = [
            user(&[1], None),
            user(&[2], Some("x@y.z")),
            user(&[3], Some("Me@Example.com")),
        ];
        assert_eq!(select_by_email(&entities, "me@example.com"), Some(2));
        assert_eq!(select_by_email(&entities, "no@example.com"), None);
    }

    const WAIT: std::time::Duration = std::time::Duration::from_secs(3);

    // The sender stays alive for the whole test: a dropped sender disables
    // the gone branch rather than reading as a hangup.
    fn gone_at(
        at: Option<std::time::Duration>,
    ) -> tokio::sync::watch::Receiver<bool> {
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            if let Some(at) = at {
                tokio::time::sleep(at).await;
                tx.send_replace(true);
            }
            std::future::pending::<()>().await;
        });
        rx
    }

    fn key_at(at: std::time::Duration) -> tokio::sync::oneshot::Receiver<()> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            tokio::time::sleep(at).await;
            let _ = tx.send(());
        });
        rx
    }

    fn scripted(
        calls: &std::cell::Cell<usize>,
        answer: fn() -> rbw::error::Result<bool>,
    ) -> impl FnMut() -> std::future::Ready<rbw::error::Result<bool>> + '_
    {
        move || {
            calls.set(calls.get() + 1);
            std::future::ready(answer())
        }
    }

    fn pending_dialog(
        calls: &std::cell::Cell<usize>,
    ) -> impl FnMut() -> std::future::Pending<rbw::error::Result<bool>> + '_
    {
        move || {
            calls.set(calls.get() + 1);
            std::future::pending()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn plug_in_key_already_present() {
        let calls = std::cell::Cell::new(0);
        let outcome = plug_in_loop(
            std::future::ready(()),
            scripted(&calls, || Ok(true)),
            gone_at(None),
            WAIT,
        )
        .await;
        assert!(matches!(outcome, PlugIn::Answered(())));
        assert_eq!(calls.get(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn plug_in_cancel() {
        let calls = std::cell::Cell::new(0);
        let outcome = plug_in_loop(
            std::future::pending::<()>(),
            scripted(&calls, || Ok(false)),
            gone_at(None),
            WAIT,
        )
        .await;
        assert!(matches!(outcome, PlugIn::Cancelled));
        assert_eq!(calls.get(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn plug_in_ok_then_key() {
        let calls = std::cell::Cell::new(0);
        let outcome = plug_in_loop(
            key_at(WAIT + std::time::Duration::from_secs(1)),
            scripted(&calls, || Ok(true)),
            gone_at(None),
            WAIT,
        )
        .await;
        assert!(matches!(outcome, PlugIn::Answered(Ok(()))));
        assert_eq!(calls.get(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn plug_in_key_answers_during_dialog() {
        let calls = std::cell::Cell::new(0);
        let outcome = plug_in_loop(
            key_at(WAIT + std::time::Duration::from_secs(1)),
            pending_dialog(&calls),
            gone_at(None),
            WAIT,
        )
        .await;
        assert!(matches!(outcome, PlugIn::Answered(Ok(()))));
        assert_eq!(calls.get(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn plug_in_client_gone() {
        let calls = std::cell::Cell::new(0);
        let outcome = plug_in_loop(
            std::future::pending::<()>(),
            pending_dialog(&calls),
            gone_at(Some(WAIT + std::time::Duration::from_secs(1))),
            WAIT,
        )
        .await;
        assert!(matches!(outcome, PlugIn::ClientGone));
        assert_eq!(calls.get(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn plug_in_confirm_error_is_dialog_failed() {
        let calls = std::cell::Cell::new(0);
        let outcome = plug_in_loop(
            std::future::pending::<()>(),
            scripted(&calls, || {
                Err(rbw::error::Error::PinentryErrorMessage {
                    error: "timeout".into(),
                })
            }),
            gone_at(None),
            WAIT,
        )
        .await;
        assert!(matches!(outcome, PlugIn::DialogFailed(_)));
        assert_eq!(calls.get(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn plug_in_five_oks_is_no_key() {
        let calls = std::cell::Cell::new(0);
        let start = tokio::time::Instant::now();
        let outcome = plug_in_loop(
            std::future::pending::<()>(),
            scripted(&calls, || Ok(true)),
            gone_at(None),
            WAIT,
        )
        .await;
        assert!(matches!(outcome, PlugIn::NoKey));
        assert_eq!(calls.get(), PLUG_IN_ROUNDS);
        assert_eq!(start.elapsed(), WAIT * 6);
    }
}
