use anyhow::Context as _;
use sha2::Digest as _;

use rbw::protocol::{MASTER_PASSWORD_REQUIRED, UNLOCK_PENDING};

pub async fn register(
    sock: &mut crate::sock::Sock,
    environment: &rbw::protocol::Environment,
) -> anyhow::Result<()> {
    let db = load_db_or_new()?;

    if db.needs_login() {
        let url_str = config_base_url()?;
        let url = reqwest::Url::parse(&url_str)
            .context("failed to parse base url")?;
        let Some(host) = url.host_str() else {
            return Err(anyhow::anyhow!(
                "couldn't find host in rbw base url {url_str}"
            ));
        };

        let email = config_email()?;

        let mut attempts = Attempts::new();
        loop {
            let err = attempts.err();
            let client_id = getpin(
                &config_pinentry()?,
                "API key client__id",
                &format!("Log in to {host}"),
                err.as_deref(),
                environment,
                false,
            )
            .await
            .context("failed to read client_id from pinentry")?;
            let client_secret = getpin(
                &config_pinentry()?,
                "API key client__secret",
                &format!("Log in to {host}"),
                err.as_deref(),
                environment,
                false,
            )
            .await
            .context("failed to read client_secret from pinentry")?;
            let apikey = rbw::locked::ApiKey::new(client_id, client_secret);
            match rbw::actions::register(&email, apikey.clone()).await {
                Ok(()) => {
                    break;
                }
                Err(rbw::error::Error::IncorrectPassword { message }) => {
                    attempts
                        .wrong(message)
                        .context("failed to log in to bitwarden instance")?;
                }
                Err(e) => {
                    return Err(e)
                        .context("failed to log in to bitwarden instance")
                }
            }
        }
    }

    respond_ack(sock).await?;

    Ok(())
}

pub async fn login(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    explicit: bool,
) -> anyhow::Result<()> {
    let db = load_db_or_new()?;

    let needs = |db: &rbw::db::Db| {
        db.needs_login() || (explicit && db.refresh_token_rejected)
    };

    if needs(&db) {
        // One login prompt at a time. A client that needs no login never
        // waits, so it still reaches the fail-fast `UNLOCK_PENDING`.
        let guard = match CLIENT_GONE.try_with(Clone::clone) {
            Ok(mut gone) => tokio::select! {
                guard = unlock_guard(true) => guard?,
                Ok(_) = gone.wait_for(|gone| *gone) => {
                    return Err(rbw::error::Error::PinentryCancelled.into());
                }
            },
            Err(_) => unlock_guard(true).await?,
        };
        let res = async {
        let db = load_db_or_new()?;
        if !needs(&db) {
            return Ok(());
        }

        let url_str = config_base_url()?;
        let url = reqwest::Url::parse(&url_str)
            .context("failed to parse base url")?;
        let Some(host) = url.host_str() else {
            return Err(anyhow::anyhow!(
                "couldn't find host in rbw base url {url_str}"
            ));
        };

        let email = config_email()?;

        let setting = rbw::config::Config::load()
            .context("failed to load config")?
            .fido2_unlock;
        match login_key_decision(setting, cfg!(feature = "fido2")) {
            KeyLogin::NotBuilt => warn_fido2_not_built(),
            #[cfg(feature = "fido2")]
            KeyLogin::Try => {
                match try_passkey_login(
                    sock,
                    state.clone(),
                    environment,
                    &email,
                )
                .await
                {
                    // the passkey login stands: no password login after it
                    Ok(res) => {
                        res.context("logged in with the passkey, but failed to finish")?;
                        return Ok(());
                    }
                    Err(failure) => {
                        // read after the failure: a failed progress send
                        // flips it just before
                        let client_gone = CLIENT_GONE
                            .try_with(|g| *g.borrow())
                            .unwrap_or(false);
                        let message = match &failure {
                            crate::webauthn::KeyFailure::Other(e) => {
                                log::warn!("passkey login failed: {e:#}");
                                format!("Passkey login failed: {e:#}; using the master password.")
                            }
                            _ => {
                                "No passkey used; using the master password."
                                    .to_owned()
                            }
                        };
                        match after_login_key_failure(
                            KeyFailureKind::from(&failure),
                            client_gone,
                        ) {
                            LoginNext::Password => {
                                crate::webauthn::progress(sock, &message)
                                    .await?;
                            }
                            LoginNext::Stop => {
                                return Err(match failure {
                                    crate::webauthn::KeyFailure::Other(e)
                                        if !client_gone =>
                                    {
                                        e
                                    }
                                    _ => rbw::error::Error::PinentryCancelled
                                        .into(),
                                });
                            }
                        }
                    }
                }
            }
            // unreachable without `fido2`: decided NotBuilt instead
            #[cfg(not(feature = "fido2"))]
            KeyLogin::Try => {}
            KeyLogin::Skip => {}
        }

        let mut attempts = Attempts::new();
        'attempts: loop {
            let err = attempts.err();
            let password = getpin(
                &config_pinentry()?,
                "Master Password",
                &format!("Log in to {host}"),
                err.as_deref(),
                environment,
                true,
            )
            .await
            .context("failed to read password from pinentry")?;
            match until_gone(rbw::actions::login(
                &email,
                password.clone(),
                None,
                None,
            ))
            .await
            {
                Ok((
                    access_token,
                    refresh_token,
                    kdf,
                    iterations,
                    memory,
                    parallelism,
                    protected_key,
                )) => {
                    login_success(
                        state.clone(),
                        access_token,
                        refresh_token,
                        kdf,
                        iterations,
                        memory,
                        parallelism,
                        protected_key,
                        password,
                        email,
                    )
                    .await?;
                    break 'attempts;
                }
                Err(rbw::error::Error::TwoFactorRequired {
                    providers,
                    #[cfg(feature = "fido2")]
                    webauthn,
                    sso_email_2fa_session_token,
                    ..
                }) => {
                    let supported_types: Vec<_> = [
                        #[cfg(feature = "fido2")]
                        rbw::api::TwoFactorProviderType::WebAuthn,
                        rbw::api::TwoFactorProviderType::Authenticator,
                        rbw::api::TwoFactorProviderType::Yubikey,
                        rbw::api::TwoFactorProviderType::Email,
                    ]
                    .into_iter()
                    .filter(|provider| providers.contains(provider))
                    .collect();

                    #[cfg_attr(
                        not(feature = "fido2"),
                        expect(
                            clippy::never_loop,
                            reason = "only a WebAuthn cancel loops"
                        )
                    )]
                    for &provider in &supported_types {
                        let (
                            access_token,
                            refresh_token,
                            kdf,
                            iterations,
                            memory,
                            parallelism,
                            protected_key,
                        ) = match provider {
                            #[cfg(feature = "fido2")]
                            rbw::api::TwoFactorProviderType::WebAuthn => {
                                let challenge = webauthn.as_ref().context(
                                    "server did not provide a WebAuthn challenge",
                                )?;
                                let ui_url =
                                    rbw::config::Config::load()
.context("failed to load config for the security key")?
.ui_url();
                                match crate::webauthn::authenticate(
                                    sock,
                                    environment,
                                    &ui_url,
                                    challenge.0.clone(),
                                )
                                .await
                                {
                                    Ok(token) => until_gone(rbw::actions::login(
                                        &email,
                                        password.clone(),
                                        Some(&token),
                                        Some(provider),
                                    ))
                                    .await
                                    .context(
                                        "security key rejected; run `rbw login` again for a new challenge",
                                    )?,
                                    Err(failure) => {
                                        // read after the failure: a failed
                                        // progress send flips it just before
                                        let client_gone = CLIENT_GONE
                                            .try_with(|g| *g.borrow())
                                            .unwrap_or(false);
                                        let next = supported_types
                                            .iter()
                                            .skip_while(|&&p| p != provider)
                                            .nth(1);
                                        match after_key_failure(
                                            KeyFailureKind::from(&failure),
                                            client_gone,
                                            next.is_some(),
                                        ) {
                                            KeyNext::FallThrough => {
                                                if let Some(next) = next {
                                                    crate::webauthn::progress(
                                                        sock,
                                                        &format!(
                                                            "No security key used; trying {}.",
                                                            next.header()
                                                        ),
                                                    )
                                                    .await?;
                                                }
                                                continue;
                                            }
                                            KeyNext::NoSecurityKey => {
                                                anyhow::bail!(
                                                    "security key cancelled and no other two-step login method is available"
                                                )
                                            }
                                            KeyNext::Stop => {
                                                return Err(match failure {
                                                    crate::webauthn::KeyFailure::Other(e)
                                                        if !client_gone =>
                                                    {
                                                        e
                                                    }
                                                    _ => rbw::error::Error::PinentryCancelled.into(),
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                            _ => {
                                if provider
                                    == rbw::api::TwoFactorProviderType::Email
                                {
                                    // a hangup after a WebAuthn cancel must not mail a code
                                    if CLIENT_GONE
                                        .try_with(|g| *g.borrow())
                                        .unwrap_or(false)
                                    {
                                        return Err(
                                            rbw::error::Error::PinentryCancelled
                                                .into(),
                                        );
                                    }
                                    if let Some(sso_email_2fa_session_token) =
                                        sso_email_2fa_session_token
                                    {
                                        rbw::actions::send_two_factor_email(
                                            &email,
                                            &sso_email_2fa_session_token.0,
                                        )
                                        .await?;
                                    }
                                }
                                two_factor(
                                    environment,
                                    &email,
                                    password.clone(),
                                    provider,
                                )
                                .await?
                            }
                        };
                        login_success(
                            state.clone(),
                            access_token,
                            refresh_token,
                            kdf,
                            iterations,
                            memory,
                            parallelism,
                            protected_key,
                            password,
                            email,
                        )
                        .await?;
                        break 'attempts;
                    }
                    return Err(unsupported_two_factor(&providers));
                }
                Err(rbw::error::Error::IncorrectPassword { message }) => {
                    attempts
                        .wrong(message)
                        .context("failed to log in to bitwarden instance")?;
                }
                Err(e) => {
                    return Err(e)
                        .context("failed to log in to bitwarden instance")
                }
            }
        }
        Ok::<(), anyhow::Error>(())
        }
        .await;
        note_unlock_result(&res, &UNLOCK_FAILURES);
        drop(guard);
        res?;
    }

    respond_ack(sock).await?;

    Ok(())
}

#[cfg_attr(not(feature = "fido2"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyFailureKind {
    ClientGone,
    KeyCancelled,
    PinCancelled,
    Other,
}

#[cfg(feature = "fido2")]
impl From<&crate::webauthn::KeyFailure> for KeyFailureKind {
    fn from(failure: &crate::webauthn::KeyFailure) -> Self {
        match failure {
            crate::webauthn::KeyFailure::ClientGone => Self::ClientGone,
            crate::webauthn::KeyFailure::KeyCancelled => Self::KeyCancelled,
            crate::webauthn::KeyFailure::PinCancelled => Self::PinCancelled,
            crate::webauthn::KeyFailure::Other(_) => Self::Other,
        }
    }
}

#[cfg_attr(not(feature = "fido2"), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
enum KeyNext {
    FallThrough,
    NoSecurityKey,
    Stop,
}

// Only the user's own cancel moves on, and never once the client is gone
// (a hangup also reads as a PIN cancel; falling through could mail a code).
#[cfg_attr(not(feature = "fido2"), allow(dead_code))]
fn after_key_failure(
    kind: KeyFailureKind,
    client_gone: bool,
    has_next: bool,
) -> KeyNext {
    match kind {
        _ if client_gone => KeyNext::Stop,
        KeyFailureKind::KeyCancelled | KeyFailureKind::PinCancelled
            if has_next =>
        {
            KeyNext::FallThrough
        }
        KeyFailureKind::KeyCancelled | KeyFailureKind::PinCancelled => {
            KeyNext::NoSecurityKey
        }
        KeyFailureKind::ClientGone | KeyFailureKind::Other => KeyNext::Stop,
    }
}

fn unsupported_two_factor(
    providers: &[rbw::api::TwoFactorProviderType],
) -> anyhow::Error {
    if !cfg!(feature = "fido2")
        && providers.contains(&rbw::api::TwoFactorProviderType::WebAuthn)
    {
        anyhow::anyhow!(
            "this account uses a security key, but rbw was built without the `fido2` feature"
        )
    } else {
        anyhow::anyhow!("unsupported two factor methods: {providers:?}")
    }
}

async fn two_factor(
    environment: &rbw::protocol::Environment,
    email: &str,
    password: rbw::locked::Password,
    provider: rbw::api::TwoFactorProviderType,
) -> anyhow::Result<(
    String,
    String,
    rbw::api::KdfType,
    u32,
    Option<u32>,
    Option<u32>,
    String,
)> {
    let mut attempts = Attempts::new();
    loop {
        let err = attempts.err();
        let code = getpin(
            &config_pinentry()?,
            provider.header(),
            provider.message(),
            err.as_deref(),
            environment,
            provider.grab(),
        )
        .await
        .context("failed to read code from pinentry")?;
        let code = std::str::from_utf8(code.password())
            .context("code was not valid utf8")?;
        match until_gone(rbw::actions::login(
            email,
            password.clone(),
            Some(code),
            Some(provider),
        ))
        .await
        {
            Ok((
                access_token,
                refresh_token,
                kdf,
                iterations,
                memory,
                parallelism,
                protected_key,
            )) => {
                return Ok((
                    access_token,
                    refresh_token,
                    kdf,
                    iterations,
                    memory,
                    parallelism,
                    protected_key,
                ))
            }
            Err(rbw::error::Error::IncorrectPassword { message }) => {
                attempts
                    .wrong(message)
                    .context("failed to log in to bitwarden instance")?;
            }
            // can get this if the user passes an empty string
            Err(rbw::error::Error::TwoFactorRequired { .. }) => {
                let message = "TOTP code is not a number".to_string();
                attempts
                    .wrong(message)
                    .context("failed to log in to bitwarden instance")?;
            }
            Err(e) => {
                return Err(e)
                    .context("failed to log in to bitwarden instance")
            }
        }
    }
}

struct Attempts {
    i: u8,
    msg: Option<String>,
}

impl Attempts {
    fn new() -> Self {
        Self { i: 1, msg: None }
    }

    fn err(&self) -> Option<String> {
        self.msg
            .as_ref()
            .filter(|_| self.i > 1)
            .map(|m| format!("{m} (attempt {}/3)", self.i))
    }

    // Err on the third wrong answer; otherwise remember it for the re-prompt.
    fn wrong(&mut self, message: String) -> Result<(), rbw::error::Error> {
        if self.i == 3 {
            return Err(rbw::error::Error::IncorrectPassword { message });
        }
        self.msg = Some(message);
        self.i += 1;
        Ok(())
    }
}

async fn login_success(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    access_token: String,
    refresh_token: String,
    kdf: rbw::api::KdfType,
    iterations: u32,
    memory: Option<u32>,
    parallelism: Option<u32>,
    protected_key: String,
    password: rbw::locked::Password,
    email: String,
) -> anyhow::Result<()> {
    let db = store_login(
        state.clone(),
        access_token,
        refresh_token,
        kdf,
        iterations,
        memory,
        parallelism,
        protected_key.clone(),
    )
    .await?;

    let Some(protected_private_key) = db.protected_private_key else {
        return Err(anyhow::anyhow!(
            "failed to find protected private key in db"
        ));
    };

    let res = rbw::actions::unlock(
        &email,
        &password,
        kdf,
        iterations,
        memory,
        parallelism,
        &protected_key,
        &protected_private_key,
        &db.protected_org_keys,
    );

    match res {
        Ok((keys, org_keys)) => {
            unlock_success(state, keys, org_keys).await;
        }
        Err(e) => return Err(e).context("failed to unlock database"),
    }

    Ok(())
}

// Stores a fresh login, then syncs and returns the reloaded db.
async fn store_login(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    access_token: String,
    refresh_token: String,
    kdf: rbw::api::KdfType,
    iterations: u32,
    memory: Option<u32>,
    parallelism: Option<u32>,
    protected_key: String,
) -> anyhow::Result<rbw::db::Db> {
    rbw::db::Db::update_configured_async(true, move |db| {
        db.access_token = Some(access_token);
        db.refresh_token = Some(refresh_token);
        db.refresh_token_rejected = false;
        db.kdf = Some(kdf);
        db.iterations = Some(iterations);
        db.memory = memory;
        db.parallelism = parallelism;
        db.protected_key = Some(protected_key);
        rbw::db::Update::Save(())
    })
    .await?;

    sync(None, state).await?;
    load_db()
}

// constant time: a reprompt must not leak how much of the key matched
fn same_key(a: &rbw::locked::Keys, b: &rbw::locked::Keys) -> bool {
    use subtle::ConstantTimeEq as _;
    (a.enc_key().ct_eq(b.enc_key()) & a.mac_key().ct_eq(b.mac_key())).into()
}

// `expected`: the unlocked agent's key; the db file may have been swapped
// on disk, so a password that only opens the file is not enough
async fn prompt_master_password(
    description: &str,
    environment: &rbw::protocol::Environment,
    expected: Option<&rbw::locked::Keys>,
) -> anyhow::Result<(
    rbw::locked::Keys,
    std::collections::HashMap<String, rbw::locked::Keys>,
)> {
    let db = load_db()?;

    let Some(kdf) = db.kdf else {
        return Err(anyhow::anyhow!("failed to find kdf type in db"));
    };

    let Some(iterations) = db.iterations else {
        return Err(anyhow::anyhow!(
            "failed to find number of iterations in db"
        ));
    };

    let memory = db.memory;
    let parallelism = db.parallelism;

    let Some(protected_key) = db.protected_key else {
        return Err(anyhow::anyhow!("failed to find protected key in db"));
    };
    let Some(protected_private_key) = db.protected_private_key else {
        return Err(anyhow::anyhow!(
            "failed to find protected private key in db"
        ));
    };

    let email = config_email()?;

    let mut attempts = Attempts::new();
    loop {
        let err = attempts.err();
        let password = getpin(
            &config_pinentry()?,
            "Master Password",
            description,
            err.as_deref(),
            environment,
            true,
        )
        .await
        .context("failed to read password from pinentry")?;
        match rbw::actions::unlock(
            &email,
            &password,
            kdf,
            iterations,
            memory,
            parallelism,
            &protected_key,
            &protected_private_key,
            &db.protected_org_keys,
        ) {
            Ok(keys)
                if expected
                    .is_none_or(|expected| same_key(&keys.0, expected)) =>
            {
                return Ok(keys)
            }
            Ok(_) => {
                attempts
                    .wrong("Password is incorrect. Try again.".to_string())
                    .context("failed to unlock database")?;
            }
            Err(rbw::error::Error::IncorrectPassword { message }) => {
                attempts
                    .wrong(message)
                    .context("failed to unlock database")?;
            }
            Err(e) => return Err(e).context("failed to unlock database"),
        }
    }
}

tokio::task_local! {
    /// Set per CLI request; turns true once that client hangs up.
    pub static CLIENT_GONE: tokio::sync::watch::Receiver<bool>;
}

// A client gone mid-prompt or mid-login (Ctrl+C, closed tab) ends it:
// dropping the future kills pinentry and frees any lock held around it.
// Only the wait is cut short, never the save that follows it.
pub async fn until_gone<T>(
    fut: impl std::future::Future<Output = rbw::error::Result<T>>,
) -> rbw::error::Result<T> {
    // ssh agent requests have no client socket to watch
    let Ok(mut gone) = CLIENT_GONE.try_with(Clone::clone) else {
        return fut.await;
    };
    tokio::select! {
        res = fut => res,
        Ok(_) = gone.wait_for(|gone| *gone) => {
            Err(rbw::error::Error::PinentryCancelled)
        }
    }
}

pub async fn getpin(
    pinentry: &str,
    prompt: &str,
    desc: &str,
    err: Option<&str>,
    environment: &rbw::protocol::Environment,
    grab: bool,
) -> rbw::error::Result<rbw::locked::Password> {
    until_gone(rbw::pinentry::getpin(
        pinentry,
        prompt,
        desc,
        err,
        environment,
        grab,
    ))
    .await
}

// Serializes login and unlock prompts: concurrent CLI calls would each open one.
// Not held in the reprompt path (`decrypt_cipher`).
static UNLOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// `wait: false` fails fast with `UNLOCK_PENDING` instead of queueing behind
// another client's open prompt.
async fn unlock_guard(
    wait: bool,
) -> anyhow::Result<tokio::sync::MutexGuard<'static, ()>> {
    if wait {
        Ok(UNLOCK.lock().await)
    } else {
        UNLOCK
            .try_lock()
            .map_err(|_| anyhow::anyhow!(UNLOCK_PENDING))
    }
}

// Bumped whenever a guarded login or unlock fails, so SSH clients queued
// behind it give up instead of each opening another prompt.
static UNLOCK_FAILURES: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

fn note_unlock_result<T>(
    res: &anyhow::Result<T>,
    counter: &std::sync::atomic::AtomicU64,
) {
    if res.is_err() {
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

fn waiter_gives_up(before: u64, now: u64, still_locked: bool) -> bool {
    now != before && still_locked
}

#[derive(Debug, PartialEq, Eq)]
enum KeyUnlock {
    Skip,
    NotBuilt,
    NoOptions,
    Try,
}

fn key_unlock_decision(
    setting: bool,
    fido2_built: bool,
    options: usize,
) -> KeyUnlock {
    match (setting, fido2_built, options) {
        (false, _, _) => KeyUnlock::Skip,
        (true, false, _) => KeyUnlock::NotBuilt,
        (true, true, 0) => KeyUnlock::NoOptions,
        (true, true, _) => KeyUnlock::Try,
    }
}

#[cfg_attr(not(feature = "fido2"), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
enum UnlockNext {
    Password,
    Stop,
}

// Any failure falls back to the password, unless the client is gone.
#[cfg_attr(not(feature = "fido2"), allow(dead_code))]
fn after_unlock_key_failure(
    kind: KeyFailureKind,
    client_gone: bool,
) -> UnlockNext {
    match kind {
        _ if client_gone => UnlockNext::Stop,
        KeyFailureKind::ClientGone => UnlockNext::Stop,
        KeyFailureKind::KeyCancelled
        | KeyFailureKind::PinCancelled
        | KeyFailureKind::Other => UnlockNext::Password,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum KeyLogin {
    Skip,
    NotBuilt,
    Try,
}

fn login_key_decision(setting: bool, fido2_built: bool) -> KeyLogin {
    match (setting, fido2_built) {
        (false, _) => KeyLogin::Skip,
        (true, false) => KeyLogin::NotBuilt,
        (true, true) => KeyLogin::Try,
    }
}

#[cfg_attr(not(feature = "fido2"), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
enum LoginNext {
    Password,
    Stop,
}

// Any failure falls back to the password login, unless the client is gone
// (then no email is sent and no 2FA prompt appears).
#[cfg_attr(not(feature = "fido2"), allow(dead_code))]
fn after_login_key_failure(
    kind: KeyFailureKind,
    client_gone: bool,
) -> LoginNext {
    match kind {
        _ if client_gone => LoginNext::Stop,
        KeyFailureKind::ClientGone => LoginNext::Stop,
        KeyFailureKind::KeyCancelled
        | KeyFailureKind::PinCancelled
        | KeyFailureKind::Other => LoginNext::Password,
    }
}

// Same comparison as the key's user-name check: case-insensitive.
#[cfg_attr(not(feature = "fido2"), allow(dead_code))]
fn email_matches(configured: &str, access_token: &str) -> bool {
    rbw::api::access_token_email(access_token).is_some_and(|email| {
        email.to_lowercase() == configured.to_lowercase()
    })
}

fn warn_fido2_not_built() {
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| {
        log::warn!(
            "fido2_unlock is set, but rbw was built without the `fido2` feature; using the master password"
        );
    });
}

#[cfg(feature = "fido2")]
async fn try_key_unlock(
    sock: Option<&mut crate::sock::Sock>,
    environment: &rbw::protocol::Environment,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> Result<(), crate::webauthn::KeyFailure> {
    let db = load_db()?;
    let protected_private_key = db
        .protected_private_key
        .as_deref()
        .context("failed to find protected private key in db")?;
    let ui_url = rbw::config::Config::load()
        .context("failed to load config for the security key")?
        .ui_url();
    let ids: Vec<String> = db
        .prf_options
        .iter()
        .map(|option| option.credential_id.clone())
        .collect();
    let assertion =
        crate::webauthn::prf_assertion(sock, environment, &ui_url, &ids)
            .await?;
    // No index: the key named none of several credentials; try each.
    let options = match assertion.index {
        Some(index) => std::slice::from_ref(&db.prf_options[index]),
        None => &db.prf_options[..],
    };
    let (keys, org_keys) = options
        .iter()
        .find_map(|option| {
            rbw::actions::prf_unlock(
                &assertion.prf,
                option,
                protected_private_key,
                &db.protected_org_keys,
            )
            .inspect_err(|e| log::debug!("passkey unlock failed: {e}"))
            .ok()
        })
        .context("the security key could not unlock this vault")?;
    unlock_success(state, keys, org_keys).await;
    Ok(())
}

// Err: nothing was stored, fall back to the password login.
// Ok(res): the login is stored and stands; `res` is the unlock after it.
#[cfg(feature = "fido2")]
async fn try_passkey_login(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    email: &str,
) -> Result<anyhow::Result<()>, crate::webauthn::KeyFailure> {
    let (options, token) = rbw::actions::webauthn_assertion_options()
        .await
        .context("failed to get passkey login options")?;
    let ui_url = rbw::config::Config::load()
        .context("failed to load config for the security key")?
        .ui_url();
    let assertion = crate::webauthn::passkey_login(
        sock,
        environment,
        &ui_url,
        options.0,
        email,
    )
    .await?;
    let login = rbw::actions::login_webauthn(
        &token.0,
        &assertion.device_response,
        &assertion.credential_id,
    )
    .await
    .context("the server rejected the passkey")?;
    if !email_matches(email, &login.access_token) {
        // `login` (and its tokens) is dropped unsaved
        return Err(anyhow::anyhow!(
            "the passkey belongs to a different account"
        )
        .into());
    }
    let (kdf, iterations, memory, parallelism) =
        rbw::actions::prelogin(email)
            .await
            .context("failed to get the KDF settings")?;
    Ok(finish_passkey_login(
        sock,
        state,
        environment,
        login,
        assertion.prf,
        (kdf, iterations, memory, parallelism),
    )
    .await)
}

#[cfg(feature = "fido2")]
async fn finish_passkey_login(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    login: rbw::api::WebauthnLogin,
    prf: Option<rbw::locked::Vec>,
    (kdf, iterations, memory, parallelism): (
        rbw::api::KdfType,
        u32,
        Option<u32>,
        Option<u32>,
    ),
) -> anyhow::Result<()> {
    let mut db = store_login(
        state.clone(),
        login.access_token,
        login.refresh_token,
        kdf,
        iterations,
        memory,
        parallelism,
        login.protected_key,
    )
    .await?;
    if db.prf_options.is_empty() {
        if let Some(option) = &login.prf_option {
            let option = option.clone();
            db.prf_options = vec![option.clone()];
            rbw::db::Db::update_configured_async(false, move |db| {
                if db.prf_options.is_empty() {
                    db.prf_options = vec![option];
                    rbw::db::Update::Save(())
                } else {
                    rbw::db::Update::Skip(())
                }
            })
            .await?;
        }
    }
    // the login response's option belongs to the credential just used
    let unlocked = match (prf, login.prf_option) {
        (Some(prf), Some(option)) => {
            let protected_private_key =
                db.protected_private_key
                    .as_deref()
                    .context("failed to find protected private key in db")?;
            rbw::actions::prf_unlock(
                &prf,
                &option,
                protected_private_key,
                &db.protected_org_keys,
            )
            .context("the passkey could not unlock this vault")
        }
        (Some(_), None) => Err(anyhow::anyhow!(
            "the passkey has no encryption key for this account"
        )),
        (None, _) => {
            Err(anyhow::anyhow!("the passkey returned no encryption key"))
        }
    };
    let (keys, org_keys) = match unlocked {
        Ok(keys) => keys,
        Err(e) => {
            log::info!("passkey unlock after login failed: {e:#}");
            crate::webauthn::progress(
                sock,
                &format!("Logged in with the passkey, but {e:#}; using the master password."),
            )
            .await?;
            prompt_master_password(
                &format!(
                    "Unlock the local database for '{}'",
                    rbw::dirs::profile()
                ),
                environment,
                None,
            )
            .await?
        }
    };
    unlock_success(state, keys, org_keys).await;
    Ok(())
}

async fn unlock_state(
    sock: Option<&mut crate::sock::Sock>,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    wait: bool,
) -> anyhow::Result<()> {
    if !state.lock().await.needs_unlock() {
        return Ok(());
    }
    // The check below is the re-check: a waiting caller sees the unlocked state.
    let before = UNLOCK_FAILURES.load(std::sync::atomic::Ordering::SeqCst);
    let _guard = unlock_guard(wait).await?;
    let needs_unlock = state.lock().await.needs_unlock();
    if wait
        && waiter_gives_up(
            before,
            UNLOCK_FAILURES.load(std::sync::atomic::Ordering::SeqCst),
            needs_unlock,
        )
    {
        return Err(rbw::error::Error::PinentryCancelled.into());
    }
    let res = async {
    if needs_unlock {
        let setting = rbw::config::Config::load()
            .context("failed to load config")?
            .fido2_unlock;
        let options = if setting {
            load_db()?.prf_options.len()
        } else {
            0
        };
        match key_unlock_decision(setting, cfg!(feature = "fido2"), options) {
            KeyUnlock::NotBuilt => warn_fido2_not_built(),
            KeyUnlock::NoOptions => {
                log::info!("no passkey with encryption is registered for this account");
                if let Some(sock) = sock {
                    sock.send(&rbw::protocol::Response::Progress {
                        message: "no passkey with encryption is registered for this account".to_owned(),
                    })
                    .await?;
                }
            }
            #[cfg(feature = "fido2")]
            KeyUnlock::Try => {
                let mut sock = sock;
                match try_key_unlock(
                    sock.as_deref_mut(),
                    environment,
                    state.clone(),
                )
                .await
                {
                    Ok(()) => return Ok(()),
                    Err(failure) => {
                        // read after the failure: a failed progress send
                        // flips it just before
                        let client_gone = CLIENT_GONE
                            .try_with(|g| *g.borrow())
                            .unwrap_or(false);
                        let message = match &failure {
                            crate::webauthn::KeyFailure::Other(e) => {
                                log::warn!("security key unlock failed: {e:#}");
                                format!("Security key unlock failed: {e:#}; using the master password.")
                            }
                            _ => "No security key used; using the master password.".to_owned(),
                        };
                        match after_unlock_key_failure(
                            KeyFailureKind::from(&failure),
                            client_gone,
                        ) {
                            UnlockNext::Password => {
                                if let Some(sock) = sock {
                                    crate::webauthn::progress(sock, &message)
                                        .await?;
                                }
                            }
                            UnlockNext::Stop => {
                                return Err(
                                    rbw::error::Error::PinentryCancelled
                                        .into(),
                                );
                            }
                        }
                    }
                }
            }
            // unreachable without `fido2`: decided NotBuilt instead
            #[cfg(not(feature = "fido2"))]
            KeyUnlock::Try => {}
            KeyUnlock::Skip => {}
        }
        let (keys, org_keys) = prompt_master_password(
            &format!(
                "Unlock the local database for '{}'",
                rbw::dirs::profile()
            ),
            environment,
            None,
        )
        .await?;
        unlock_success(state, keys, org_keys).await;
    }

    Ok(())
    }
    .await;
    note_unlock_result(&res, &UNLOCK_FAILURES);
    res
}

pub async fn unlock(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
) -> anyhow::Result<()> {
    unlock_state(Some(sock), state, environment, false).await?;

    respond_ack(sock).await?;

    Ok(())
}

async fn unlock_success(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    keys: rbw::locked::Keys,
    org_keys: std::collections::HashMap<String, rbw::locked::Keys>,
) {
    let mut state = state.lock().await;
    state.priv_key = Some(keys);
    state.org_keys = Some(org_keys);
    state.set_timeout();
}

pub async fn lock(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    state.lock().await.clear();

    respond_ack(sock).await?;

    Ok(())
}

pub async fn check_lock(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    if state.lock().await.needs_unlock() {
        return Err(anyhow::anyhow!("agent is locked"));
    }

    respond_ack(sock).await?;

    Ok(())
}

// one sync at a time, so an older server reply can't overwrite a newer one;
// quit also takes it, so it does not exit halfway through a save
pub static SYNC: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub async fn sync(
    sock: Option<&mut crate::sock::Sock>,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    let guard = SYNC.lock().await;

    // read once: a `config set` during the sync must not mix two accounts
    let (config, email) = rbw::db::Db::configured()?;
    let server = config.server_name();
    let db = rbw::db::Db::load(&server, &email)?;

    let access_token = if let Some(access_token) = &db.access_token {
        access_token.clone()
    } else {
        return Err(anyhow::anyhow!("failed to find access token in db"));
    };
    let refresh_token = if let Some(refresh_token) = &db.refresh_token {
        refresh_token.clone()
    } else {
        return Err(anyhow::anyhow!("failed to find refresh token in db"));
    };
    if db.refresh_token_rejected {
        return Err(rbw::error::Error::RefreshTokenInvalid)
            .context("failed to sync database from server");
    }
    // the old refresh token may already be consumed, so save the new ones
    // before the download. reload so a concurrent CLI save is not undone
    let (_, res) = rbw::actions::sync(
        &config,
        &access_token,
        &refresh_token,
        |tokens| {
            Box::pin(rbw::db::Db::update_async(
                server.clone(),
                email.clone(),
                false,
                move |db| {
                    tokens.store(db);
                    rbw::db::Update::Save(())
                },
            ))
        },
    )
    .await;
    let data = match res {
        Ok(res) => res,
        // the server will never accept this refresh token again, so
        // retrying on every sync interval would just repeat the same
        // rejection. remember that instead, so that syncing fails without
        // contacting the server until the next `rbw login`.
        Err(rbw::error::Error::RefreshTokenInvalid) => {
            log::warn!(
                "refresh token rejected: archive changes in Bitwarden are not seen until 'rbw login'"
            );
            // a concurrent sync may have rotated the token while this
            // request was in flight, in which case the stored one is still
            // valid, so only mark it if it is still the one we sent
            rbw::db::Db::update_async(
                server.clone(),
                email.clone(),
                false,
                move |db| {
                    if mark_rejected(db, &refresh_token) {
                        rbw::db::Update::Save(())
                    } else {
                        rbw::db::Update::Skip(())
                    }
                },
            )
            .await?;
            return Err(rbw::error::Error::RefreshTokenInvalid)
                .context("failed to sync database from server");
        }
        Err(e) => {
            return Err(e).context("failed to sync database from server");
        }
    };
    state
        .lock()
        .await
        .set_master_password_reprompt(&data.entries);
    // reload: the CLI may have rotated the tokens while the request was in
    // flight, and saving the early copy would undo that
    let (protected_private_key, protected_org_keys) =
        rbw::db::Db::update_async(
            server.clone(),
            email.clone(),
            false,
            |db| {
                let keys = (
                    data.protected_private_key.clone(),
                    data.protected_org_keys.clone(),
                );
                apply_sync(db, data);
                rbw::db::Update::Save(keys)
            },
        )
        .await?;
    // an unlocked agent must pick up the keys of a newly joined
    // organization without a lock and unlock
    refresh_org_keys(
        &mut *state.lock().await,
        &protected_private_key,
        &protected_org_keys,
    );
    drop(guard);

    if let Err(e) = subscribe_to_notifications(state.clone()).await {
        eprintln!("failed to subscribe to notifications: {e}");
    }

    if let Some(sock) = sock {
        respond_ack(sock).await?;
    }

    Ok(())
}

fn refresh_org_keys(
    state: &mut crate::state::State,
    protected_private_key: &str,
    protected_org_keys: &std::collections::HashMap<String, String>,
) {
    let Some(priv_key) = state.priv_key.clone() else {
        return;
    };
    match rbw::actions::unlock_with_user_key(
        priv_key,
        protected_private_key,
        protected_org_keys,
    ) {
        Ok((_, org_keys)) => state.org_keys = Some(org_keys),
        Err(e) => log::warn!("failed to refresh organization keys: {e}"),
    }
}

// returns whether the flag was set, i.e. the stored token is still the
// one the server rejected
fn mark_rejected(db: &mut rbw::db::Db, sent: &str) -> bool {
    let same = db.refresh_token.as_deref() == Some(sent);
    if same {
        db.refresh_token_rejected = true;
    }
    same
}

fn apply_sync(db: &mut rbw::db::Db, data: rbw::api::SyncData) {
    db.protected_key = Some(data.protected_key);
    db.protected_private_key = Some(data.protected_private_key);
    db.protected_org_keys = data.protected_org_keys;
    db.entries = data.entries;
    db.prf_options = data.prf_options;
    // the key is wrapped with these settings, so they change together
    if let Some(kdf) = data.kdf {
        db.kdf = Some(kdf.kdf);
        db.iterations = Some(kdf.iterations);
        db.memory = kdf.memory;
        db.parallelism = kdf.parallelism;
    }
    db.archive_aware = true;
    db.favorites_synced = true;
}

#[derive(Debug, PartialEq, Eq)]
enum RepromptDecision {
    // the keys are gone: fail without prompting
    Locked,
    // the set was filled by a sync: look the cipherstring up in it
    UseSet,
    // a sync to fill the set failed recently: reprompt without retrying
    Reprompt,
    // no set yet: try a sync to fill it
    Sync,
    // no set yet, but the master password was typed since the last unlock
    NoPrompt,
}

fn reprompt_decision(
    locked: bool,
    initialized: bool,
    fallback_ok: bool,
    failed_at: Option<std::time::Instant>,
    now: std::time::Instant,
) -> RepromptDecision {
    if locked {
        RepromptDecision::Locked
    } else if initialized {
        RepromptDecision::UseSet
    } else if fallback_ok {
        // still stronger than trusting the disk copy: the master password
        // must be typed at least once per unlock
        RepromptDecision::NoPrompt
    } else if failed_at.is_some_and(|t| {
        now.saturating_duration_since(t) < std::time::Duration::from_secs(60)
    }) {
        RepromptDecision::Reprompt
    } else {
        RepromptDecision::Sync
    }
}

// the master password prompt of a reprompt was cancelled, or pinentry failed
#[derive(Debug)]
struct PromptCancelled;

impl std::fmt::Display for PromptCancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("master password prompt cancelled")
    }
}

impl std::error::Error for PromptCancelled {}

// only `getpin` returns these
fn is_pinentry_failure(e: &anyhow::Error) -> bool {
    matches!(
        e.downcast_ref::<rbw::error::Error>(),
        Some(
            rbw::error::Error::PinentryCancelled
                | rbw::error::Error::PinentryErrorMessage { .. }
                | rbw::error::Error::PinentryReadOutput { .. }
                | rbw::error::Error::PinentryWait { .. }
                | rbw::error::Error::FailedToParsePinentry { .. }
                | rbw::error::Error::Spawn { .. }
                | rbw::error::Error::WriteStdin { .. }
        )
    )
}

fn reprompt_hash(cipherstring: &str) -> [u8; 32] {
    sha2::Sha256::digest(cipherstring).into()
}

async fn decrypt_cipher(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    cipherstring: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<zeroize::Zeroizing<String>> {
    let master_password_reprompt = reprompt_hash(cipherstring);
    let decision = {
        let state = state.lock().await;
        reprompt_decision(
            state.needs_unlock(),
            state.master_password_reprompt_initialized(),
            state.reprompt_fallback_ok,
            state.reprompt_sync_failed_at,
            std::time::Instant::now(),
        )
    };
    // (needs a prompt, the prompt is the fail-closed fallback)
    let (needs_reprompt, fallback) = match decision {
        RepromptDecision::Locked => {
            return Err(anyhow::anyhow!(
                "failed to find decryption keys in in-memory state"
            ));
        }
        RepromptDecision::UseSet => (
            state.lock().await.reprompt.needs_prompt(
                &master_password_reprompt,
                crate::timeout::clock_including_suspend(),
            ),
            false,
        ),
        RepromptDecision::NoPrompt => (false, false),
        RepromptDecision::Reprompt => (true, true),
        RepromptDecision::Sync => {
            // the state guard is dropped above: sync locks state itself.
            // concurrent decrypts after a restart may each start a sync;
            // that is harmless, the last one to finish fills the set.
            // spawned so a timeout doesn't cancel it midway and lose a
            // refreshed token; it keeps running in the background.
            let res = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                tokio::spawn(sync(None, state.clone())),
            )
            .await;
            let mut state = state.lock().await;
            // checked again: the set may be filled even if this wait timed
            // out (e.g. slow notification subscribe, or a concurrent sync)
            if state.master_password_reprompt_initialized() {
                (
                    state.reprompt.needs_prompt(
                        &master_password_reprompt,
                        crate::timeout::clock_including_suspend(),
                    ),
                    false,
                )
            } else {
                state.reprompt_sync_failed_at =
                    Some(std::time::Instant::now());
                match res {
                    Ok(Ok(Err(e))) => log::warn!(
                        "couldn't sync the master password reprompt list, asking for the master password: {e:#}"
                    ),
                    Ok(Err(e)) => log::warn!(
                        "couldn't sync the master password reprompt list, asking for the master password: {e}"
                    ),
                    Ok(Ok(Ok(()))) => log::warn!(
                        "sync finished without filling the master password reprompt list, asking for the master password"
                    ),
                    Err(_) => log::warn!(
                        "couldn't sync the master password reprompt list in time, asking for the master password"
                    ),
                }
                // fail closed: never trust the on-disk copy of the list
                (true, true)
            }
        }
    };
    // the lock is released while pinentry is open: holding it would stall
    // the agent's main loop, so nothing else could run and the vault would
    // never lock on timeout
    if needs_reprompt {
        // cloned so the state lock is not held across the prompt
        let Some(expected) = state.lock().await.priv_key.clone() else {
            return Err(anyhow::anyhow!("agent is locked"));
        };
        // rbw-pinentry-keyring matches this text to skip auto-answering
        let res = prompt_master_password(
            "Accessing this entry requires the master password",
            environment,
            Some(&expected),
        )
        .await
        .map_err(|e| {
            if is_pinentry_failure(&e) {
                e.context(PromptCancelled)
            } else {
                e
            }
        });
        if fallback {
            let mut state = state.lock().await;
            if res.is_err() {
                // lock: otherwise every remaining entry of an `rbw ls`
                // opens its own prompt for the next 60 s
                state.clear();
            } else if !state.needs_unlock() {
                // one fallback prompt covers the rest of this unlock;
                // ignored once a sync fills the set. not if the agent
                // locked meanwhile, or the flag would outlive that unlock.
                state.reprompt_fallback_ok = true;
            }
        } else if res.is_ok() {
            let mut state = state.lock().await;
            // not if the agent locked meanwhile: the grace is per unlock
            if !state.needs_unlock() {
                state.reprompt.granted(
                    &master_password_reprompt,
                    crate::timeout::clock_including_suspend(),
                );
            }
        }
        res?;
    }

    decrypt_with_keys(&*state.lock().await, cipherstring, entry_key, org_id)
}

// never prompts and never touches a grace: callers decide that first
fn decrypt_with_keys(
    state: &crate::state::State,
    cipherstring: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<zeroize::Zeroizing<String>> {
    let Some(keys) = state.key(org_id) else {
        return Err(anyhow::anyhow!(
            "failed to find decryption keys in in-memory state"
        ));
    };
    let entry_key = entry_key
        .map(|entry_key| decrypt_entry_key(keys, entry_key))
        .transpose()?;

    let cipherstring = rbw::cipherstring::CipherString::new(cipherstring)
        .context("failed to parse encrypted secret")?;
    let plaintext = String::from_utf8(
        cipherstring
            .decrypt_symmetric(keys, entry_key.as_ref())
            .context("failed to decrypt encrypted secret")?,
    )
    .context("failed to parse decrypted secret")?;

    Ok(zeroize::Zeroizing::new(plaintext))
}

pub async fn decrypt(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    cipherstring: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<()> {
    let plaintext =
        decrypt_cipher(state, environment, cipherstring, entry_key, org_id)
            .await?;
    sock.send(&rbw::protocol::Response::Decrypt {
        plaintext: plaintext.to_string(),
    })
    .await?;

    Ok(())
}

fn stops_batch(e: &anyhow::Error) -> bool {
    e.downcast_ref::<PromptCancelled>().is_some()
        || matches!(
            e.downcast_ref::<rbw::error::Error>(),
            Some(rbw::error::Error::IncorrectPassword { .. })
        )
}

// a cancelled prompt, a wrong master password or a vault that locked midway
// fails the whole request, so an item can't look empty
fn batch_item(
    res: anyhow::Result<zeroize::Zeroizing<String>>,
    locked: bool,
) -> anyhow::Result<Result<String, String>> {
    match res {
        Ok(p) => Ok(Ok(p.to_string())),
        Err(e) if locked || stops_batch(&e) => Err(e),
        Err(e) => Ok(Err(format!("{e:#}"))),
    }
}

pub async fn decrypt_many(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    items: &[rbw::protocol::DecryptItem],
    prompt: bool,
) -> anyhow::Result<()> {
    if state.lock().await.needs_unlock() {
        return Err(anyhow::anyhow!(
            "failed to find decryption keys in in-memory state"
        ));
    }

    let mut plaintexts = Vec::with_capacity(items.len());
    for item in items {
        let res =
            decrypt_item(state.clone(), environment, item, prompt).await;
        let locked = res.is_err() && state.lock().await.needs_unlock();
        plaintexts.push(batch_item(res, locked)?);
    }
    sock.send(&rbw::protocol::Response::DecryptMany { plaintexts })
        .await?;

    Ok(())
}

pub async fn copy_decrypted(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    item: &rbw::protocol::DecryptItem,
    prompt: bool,
) -> anyhow::Result<()> {
    check_clipboard(&state).await?;
    let plaintext =
        decrypt_item(state.clone(), environment, item, prompt).await?;
    clipboard_store(sock, state, &plaintext).await
}

pub async fn totp(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    item: &rbw::protocol::DecryptItem,
    prompt: bool,
) -> anyhow::Result<()> {
    let secret = decrypt_item(state, environment, item, prompt).await?;
    let (code, remaining) = totp_now(&secret)?;
    sock.send(&rbw::protocol::Response::Totp { code, remaining })
        .await?;

    Ok(())
}

pub async fn copy_totp(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    item: &rbw::protocol::DecryptItem,
    prompt: bool,
) -> anyhow::Result<()> {
    check_clipboard(&state).await?;
    let secret =
        decrypt_item(state.clone(), environment, item, prompt).await?;
    let code = zeroize::Zeroizing::new(totp_now(&secret)?.0);
    clipboard_store(sock, state, &code).await
}

// copy actions fail here, before a decrypt could prompt
#[cfg(feature = "clipboard")]
async fn check_clipboard(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    if state.lock().await.clipboard.is_none() {
        return Err(anyhow::anyhow!("no clipboard available"));
    }
    Ok(())
}

#[cfg(not(feature = "clipboard"))]
#[allow(clippy::unused_async)] // same signature as the clipboard build's
async fn check_clipboard(
    _state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    Err(anyhow::anyhow!("clipboard not supported"))
}

// prompt: false can't reach pinentry: the gate and `decrypt_with_keys`
// run under one lock, and an item that would prompt fails. it only reads
// the grace, so a live refresh never extends it
async fn decrypt_item(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    item: &rbw::protocol::DecryptItem,
    prompt: bool,
) -> anyhow::Result<zeroize::Zeroizing<String>> {
    if !prompt {
        let state = state.lock().await;
        if state.needs_unlock() {
            return Err(anyhow::anyhow!(
                "failed to find decryption keys in in-memory state"
            ));
        }
        no_prompt_gate(
            &state.reprompt,
            state.master_password_reprompt_initialized(),
            state.reprompt_fallback_ok,
            &reprompt_hash(&item.cipherstring),
            crate::timeout::clock_including_suspend(),
        )
        .map_err(anyhow::Error::msg)?;
        return decrypt_with_keys(
            &state,
            &item.cipherstring,
            item.entry_key.as_deref(),
            item.org_id.as_deref(),
        );
    }
    decrypt_cipher(
        state,
        environment,
        &item.cipherstring,
        item.entry_key.as_deref(),
        item.org_id.as_deref(),
    )
    .await
}

fn totp_now(secret: &str) -> anyhow::Result<(String, u64)> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    rbw::totp::generate_at(secret, now)
}

// whether an item may be decrypted without a prompt; only reads the grace,
// and fails closed until the reprompt set is filled
fn no_prompt_gate(
    reprompt: &crate::reprompt::Reprompt,
    initialized: bool,
    fallback_ok: bool,
    hash: &[u8; 32],
    now: std::time::Duration,
) -> Result<(), &'static str> {
    let ok = if initialized {
        reprompt.live(hash, now)
    } else {
        fallback_ok
    };
    if ok {
        Ok(())
    } else {
        Err(MASTER_PASSWORD_REQUIRED)
    }
}

// entries can have their own encryption key, which is itself encrypted with
// the user's or the organization's key
fn decrypt_entry_key(
    keys: &rbw::locked::Keys,
    entry_key: &str,
) -> anyhow::Result<rbw::locked::Keys> {
    let key_cipherstring = rbw::cipherstring::CipherString::new(entry_key)
        .context("failed to parse individual item encryption key")?;
    rbw::locked::Keys::new(
        key_cipherstring
            .decrypt_locked_symmetric(keys)
            .context("failed to decrypt individual item encryption key")?,
    )
    .context("invalid individual item encryption key")
}

pub async fn encrypt(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    plaintext: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<()> {
    let state = state.lock().await;
    let Some(keys) = state.key(org_id) else {
        return Err(anyhow::anyhow!(
            "failed to find encryption keys in in-memory state"
        ));
    };
    let entry_key = entry_key
        .map(|entry_key| decrypt_entry_key(keys, entry_key))
        .transpose()?;
    let cipherstring = rbw::cipherstring::CipherString::encrypt_symmetric(
        entry_key.as_ref().unwrap_or(keys),
        plaintext.as_bytes(),
    )
    .context("failed to encrypt plaintext secret")?;
    let cipherstring = cipherstring.to_string();
    // Release the lock before the socket write, which a stalled client can block.
    drop(state);

    sock.send(&rbw::protocol::Response::Encrypt { cipherstring })
        .await?;

    Ok(())
}

#[cfg(feature = "clipboard")]
pub async fn clipboard_store(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    text: &str,
) -> anyhow::Result<()> {
    let mut guard = state.lock().await;
    let Some(clipboard) = &mut guard.clipboard else {
        return Err(anyhow::anyhow!("no clipboard available"));
    };
    clipboard.set_text(text).map_err(|e| {
        anyhow::anyhow!("couldn't store value to clipboard: {e}")
    })?;
    // shortcut: copying the same text again within 45 s is cleared by the first timer; add a generation counter if users hit it.
    let text = zeroize::Zeroizing::new(text.to_string());
    // record it under the same lock as the copy so copy A cannot overwrite copy B's record
    guard.clipboard_text = Some(text.clone());
    // Release the lock before the socket write, which a stalled client can block.
    drop(guard);
    tokio::spawn(async move {
        tokio::time::sleep(CLIPBOARD_CLEAR_AFTER).await;
        let mut state = state.lock().await;
        if let Some(clipboard) = &mut state.clipboard {
            let cur = clipboard.get_text().ok().map(zeroize::Zeroizing::new);
            if should_clear(cur.as_deref().map(String::as_str), &text) {
                let _ = clipboard.clear();
            }
        }
        if state.clipboard_text.as_ref() == Some(&text) {
            state.clipboard_text = None;
        }
    });

    respond_ack(sock).await?;

    Ok(())
}

// clear only while the clipboard still holds what we copied
#[cfg(feature = "clipboard")]
pub fn should_clear(current: Option<&str>, copied: &str) -> bool {
    current == Some(copied)
}

#[cfg(feature = "clipboard")]
const CLIPBOARD_CLEAR_AFTER: std::time::Duration =
    std::time::Duration::from_secs(45);

#[cfg(not(feature = "clipboard"))]
pub async fn clipboard_store(
    sock: &mut crate::sock::Sock,
    _state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    _text: &str,
) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Error {
        error: "clipboard not supported".to_string(),
    })
    .await?;

    Ok(())
}

pub async fn version(sock: &mut crate::sock::Sock) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Version {
        version: rbw::protocol::VERSION,
    })
    .await?;

    Ok(())
}

async fn respond_ack(sock: &mut crate::sock::Sock) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Ack).await?;

    Ok(())
}

fn config_email() -> anyhow::Result<String> {
    rbw::config::Config::load()?.email.ok_or_else(|| {
        anyhow::Error::new(rbw::error::Error::ConfigMissingEmail)
    })
}

fn load_db() -> anyhow::Result<rbw::db::Db> {
    rbw::db::Db::load_configured().map_err(anyhow::Error::new)
}

// a missing db means we were never logged in. any other error (a file we
// can't read, invalid json) must not be taken for that, or we would start an
// interactive login and overwrite the cached vault
fn load_db_or_new() -> anyhow::Result<rbw::db::Db> {
    match load_db() {
        Err(e)
            if matches!(
                e.downcast_ref::<rbw::error::Error>(),
                Some(rbw::error::Error::LoadDb { source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound
            ) =>
        {
            Ok(rbw::db::Db::new())
        }
        res => res,
    }
}

fn config_base_url() -> anyhow::Result<String> {
    let config = rbw::config::Config::load()?;
    Ok(config.base_url())
}

pub fn config_pinentry() -> anyhow::Result<String> {
    let config = rbw::config::Config::load()?;
    Ok(config.pinentry)
}

// only the scheme of the server URL changes, never the token
fn websocket_url(notifications_url: &str, access_token: &str) -> String {
    let url = notifications_url.strip_prefix("https://").map_or_else(
        || {
            notifications_url.strip_prefix("http://").map_or_else(
                || notifications_url.to_string(),
                |rest| format!("ws://{rest}"),
            )
        },
        |rest| format!("wss://{rest}"),
    );
    format!("{url}/hub?access_token={access_token}")
}

pub async fn subscribe_to_notifications(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    if state.lock().await.notifications_handler.is_connected() {
        return Ok(());
    }

    let config = rbw::config::Config::load().context("Config is missing")?;
    let db = load_db()?;
    let access_token =
        db.access_token.context("Error getting access token")?;

    let websocket_url =
        websocket_url(&config.notifications_url(), &access_token);

    // connect without holding the state lock, so a slow server can't stall
    // the agent
    let channels = state.lock().await.notifications_handler.channels();
    let conn = crate::notifications::subscribe_to_notifications(
        websocket_url,
        channels,
    )
    .await
    .map_err(|err| anyhow::anyhow!(err.to_string()))?;
    state
        .lock()
        .await
        .notifications_handler
        .set_connection(conn);
    Ok(())
}

const SSH_NEEDS_SYNC: &str = "SSH keys are unavailable until the vault is synced by this version of rbw: run 'rbw sync' (or 'rbw login' if the session was rejected)";

fn ssh_key_entries(
    db: &rbw::db::Db,
) -> anyhow::Result<impl Iterator<Item = &rbw::db::Entry>> {
    db.ssh_key_entries().ok_or_else(|| {
        log::warn!("{SSH_NEEDS_SYNC}");
        anyhow::anyhow!(SSH_NEEDS_SYNC)
    })
}

// Listing must not keep an already-unlocked vault alive; signing does.
fn resets_timer(signing: bool, was_locked: bool) -> bool {
    signing || was_locked
}

async fn ssh_prologue(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    signing: bool,
) -> anyhow::Result<rbw::protocol::Environment> {
    let (environment, was_locked) = {
        let state = state.lock().await;
        if signing {
            state.set_timeout();
        }
        (state.last_environment().clone(), state.needs_unlock())
    };
    unlock_state(None, state.clone(), &environment, true).await?;
    // The lock timer may have fired while the unlock prompt was open.
    if resets_timer(signing, was_locked) {
        state.lock().await.set_timeout();
    }
    Ok(environment)
}

pub async fn get_ssh_public_keys(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<Vec<String>> {
    let environment = ssh_prologue(state.clone(), false).await?;

    let db = load_db()?;
    let mut pubkeys = Vec::new();

    for entry in ssh_key_entries(&db)? {
        if let rbw::db::EntryData::SshKey {
            public_key: Some(encrypted),
            ..
        } = &entry.data
        {
            let plaintext = match decrypt_cipher(
                state.clone(),
                &environment,
                encrypted,
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            )
            .await
            {
                Ok(p) => p,
                Err(e) => {
                    log::warn!("skipping ssh key '{}': {e:#}", entry.id);
                    continue;
                }
            };

            pubkeys.push(plaintext.to_string());
        }
    }

    Ok(pubkeys)
}

fn key_pairs(
    private: &ssh_agent_lib::ssh_key::PrivateKey,
    public: &ssh_agent_lib::ssh_key::PublicKey,
) -> bool {
    private.public_key().key_data() == public.key_data()
}

// true when a private key decrypt error must be returned, not skipped
fn ssh_decrypt_fatal(e: &anyhow::Error, locked: bool) -> bool {
    locked || e.downcast_ref::<PromptCancelled>().is_some()
}

pub async fn find_ssh_private_key(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    request_public_key: ssh_agent_lib::ssh_key::PublicKey,
) -> anyhow::Result<ssh_agent_lib::ssh_key::PrivateKey> {
    let environment = ssh_prologue(state.clone(), true).await?;

    let request_bytes = request_public_key.to_bytes();

    let db = load_db()?;

    for entry in ssh_key_entries(&db)? {
        if let rbw::db::EntryData::SshKey {
            private_key,
            public_key,
            ..
        } = &entry.data
        {
            let Some(public_key_enc) = public_key else {
                continue;
            };
            let public_key_bytes = match decrypt_cipher(
                state.clone(),
                &environment,
                public_key_enc,
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            )
            .await
            .and_then(|plain| {
                ssh_agent_lib::ssh_key::PublicKey::from_openssh(&plain)
                    .map(|k| k.to_bytes())
                    .map_err(anyhow::Error::new)
            }) {
                Ok(bytes) => bytes,
                Err(e) => {
                    log::warn!("skipping ssh key '{}': {e:#}", entry.id);
                    continue;
                }
            };

            if public_key_bytes != request_bytes {
                continue;
            }
            // A bad matching item (shared, broken, or wrong key) must not
            // stop signing with the real key later in the list, so every
            // failure but a cancelled reprompt or a locked agent skips.
            // shortcut: a shared item with the same public key, placed
            // first and flagged for reprompt, still makes each signature ask
            // for the master password, and cancelling that prompt fails the
            // sign. A wrong password there is skipped like any bad entry
            // (the sign ends "No matching private key found"), and a second
            // entry with the same public key prompts again. In fallback
            // mode a failed prompt locks the agent, so the sign fails
            // instead.
            let Some(private_key_enc) = private_key.as_ref() else {
                log::warn!(
                    "skipping ssh key '{}': matching entry has no private key",
                    entry.id
                );
                continue;
            };
            let private_key_plaintext = match decrypt_cipher(
                state.clone(),
                &environment,
                private_key_enc,
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            )
            .await
            {
                Ok(p) => p,
                Err(e) => {
                    if ssh_decrypt_fatal(
                        &e,
                        state.lock().await.needs_unlock(),
                    ) {
                        return Err(e);
                    }
                    log::warn!("skipping ssh key '{}': {e:#}", entry.id);
                    continue;
                }
            };
            let private =
                match ssh_agent_lib::ssh_key::PrivateKey::from_openssh(
                    private_key_plaintext,
                ) {
                    Ok(k) => k,
                    Err(e) => {
                        log::warn!("skipping ssh key '{}': {e:#}", entry.id);
                        continue;
                    }
                };
            if !key_pairs(&private, &request_public_key) {
                log::warn!(
                    "skipping ssh key '{}': private key does not match its public key",
                    entry.id
                );
                continue;
            }
            return Ok(private);
        }
    }

    Err(anyhow::anyhow!("No matching private key found"))
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "clipboard")]
    #[test]
    fn clear_when_unchanged() {
        assert!(super::should_clear(Some("a"), "a"));
    }

    #[cfg(feature = "clipboard")]
    #[test]
    fn clear_skips_newer_copy() {
        assert!(!super::should_clear(Some("b"), "a"));
        assert!(!super::should_clear(None, "a"));
    }

    use super::{apply_sync, refresh_org_keys, resets_timer};

    fn rand_keys() -> rbw::locked::Keys {
        let mut bytes = [0u8; 64];
        rand::fill(&mut bytes[..]);
        let mut v = rbw::locked::Vec::new();
        v.extend(bytes.into_iter());
        rbw::locked::Keys::new(v).unwrap()
    }

    fn key_bytes(k: &rbw::locked::Keys) -> std::vec::Vec<u8> {
        k.enc_key().iter().chain(k.mac_key()).copied().collect()
    }

    // (user key, protected private key, org id -> RSA-wrapped org key)
    fn org_fixture() -> (
        rbw::locked::Keys,
        String,
        std::collections::HashMap<String, String>,
    ) {
        use rsa::pkcs8::DecodePrivateKey as _;
        let der = rbw::base64::decode(
            include_str!("../../testdata/rsa2048.pk8.b64").trim(),
        )
        .unwrap();
        let public = rsa::PrivateKey::from_pkcs8_der(&der)
            .unwrap()
            .to_public_key();
        let ct = public
            .encrypt(
                &mut rand::rngs::SysRng,
                rsa::Oaep::<sha1::Sha1>::new(),
                &key_bytes(&rand_keys()),
            )
            .unwrap();
        let user_key = rand_keys();
        let ppk = rbw::cipherstring::CipherString::encrypt_symmetric(
            &user_key, &der,
        )
        .unwrap()
        .to_string();
        let orgs = std::collections::HashMap::from([(
            "new-org".to_string(),
            format!("4.{}", rbw::base64::encode(ct)),
        )]);
        (user_key, ppk, orgs)
    }

    #[tokio::test]
    async fn refresh_after_clear_stays_locked() {
        let (mut state, _r) =
            crate::state::State::for_test(std::time::Duration::from_secs(60));
        let (_, ppk, orgs) = org_fixture();
        refresh_org_keys(&mut state, &ppk, &orgs);
        assert!(state.priv_key.is_none());
        assert!(state.org_keys.is_none());
    }

    #[tokio::test]
    async fn refresh_adds_new_org_key() {
        let (mut state, _r) =
            crate::state::State::for_test(std::time::Duration::from_secs(60));
        let (user_key, ppk, orgs) = org_fixture();
        state.priv_key = Some(user_key);
        state.org_keys = Some(std::collections::HashMap::new());
        refresh_org_keys(&mut state, &ppk, &orgs);
        assert!(state.org_keys.unwrap().contains_key("new-org"));
    }

    #[tokio::test]
    async fn refresh_bad_key_keeps_old() {
        let (mut state, _r) =
            crate::state::State::for_test(std::time::Duration::from_secs(60));
        let (user_key, _, orgs) = org_fixture();
        state.priv_key = Some(user_key);
        state.org_keys = Some(std::collections::HashMap::from([(
            "old".to_string(),
            rand_keys(),
        )]));
        refresh_org_keys(&mut state, "garbage", &orgs);
        let keys = state.org_keys.unwrap();
        assert!(keys.contains_key("old") && !keys.contains_key("new-org"));
    }

    #[tokio::test]
    async fn unlock_success_arms_timer() {
        let (state, mut timer_r) = crate::state::State::for_test(
            std::time::Duration::from_millis(50),
        );
        let state = std::sync::Arc::new(tokio::sync::Mutex::new(state));
        let mut v = rbw::locked::Vec::new();
        v.extend(std::iter::repeat_n(7u8, 64));
        let keys = rbw::locked::Keys::new(v).unwrap();
        super::unlock_success(
            state.clone(),
            keys,
            std::collections::HashMap::new(),
        )
        .await;
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            timer_r.recv(),
        )
        .await
        .expect("lock timer never fired")
        .unwrap();
    }

    #[test]
    fn test_ssh_resets_timer() {
        assert!(resets_timer(true, true));
        assert!(resets_timer(true, false));
        assert!(resets_timer(false, true));
        assert!(!resets_timer(false, false));
    }

    use super::{key_pairs, ssh_decrypt_fatal};

    fn test_key(seed: u8) -> ssh_agent_lib::ssh_key::PrivateKey {
        ssh_agent_lib::ssh_key::PrivateKey::from(
            ssh_agent_lib::ssh_key::private::Ed25519Keypair::from_seed(
                &[seed; 32],
            ),
        )
    }

    #[test]
    fn test_ssh_key_pairs() {
        let (a, b) = (test_key(1), test_key(2));
        assert!(key_pairs(&a, a.public_key()));
        assert!(!key_pairs(&a, b.public_key()));
    }

    #[test]
    fn test_ssh_decrypt_fatal() {
        let cancelled =
            anyhow::anyhow!("pinentry failed").context(PromptCancelled);
        assert!(ssh_decrypt_fatal(&cancelled, false));
        let mac = anyhow::Error::new(rbw::error::Error::InvalidMac);
        assert!(ssh_decrypt_fatal(&mac, true));
        assert!(!ssh_decrypt_fatal(&mac, false));
    }

    use super::Attempts;
    use super::{
        getpin, is_pinentry_failure, mark_rejected, no_prompt_gate,
        note_unlock_result, reprompt_decision, reprompt_hash, unlock_guard,
        until_gone, waiter_gives_up, PromptCancelled, RepromptDecision,
        CLIENT_GONE, UNLOCK_PENDING,
    };
    use anyhow::Context as _;
    use std::time::{Duration, Instant};

    #[test]
    fn websocket_url_maps_scheme() {
        assert_eq!(
            super::websocket_url("https://n.example", "t"),
            "wss://n.example/hub?access_token=t"
        );
        assert_eq!(
            super::websocket_url("http://localhost:8000/notifications", "t"),
            "ws://localhost:8000/notifications/hub?access_token=t"
        );
        assert_eq!(
            super::websocket_url("https://n.example", "https://x"),
            "wss://n.example/hub?access_token=https://x"
        );
    }

    #[test]
    fn mark_rejected_only_for_the_sent_token() {
        let mut db = rbw::db::Db {
            refresh_token: Some("new".to_string()),
            ..rbw::db::Db::default()
        };
        assert!(!mark_rejected(&mut db, "old"));
        assert!(!db.refresh_token_rejected);
        assert!(mark_rejected(&mut db, "new"));
        assert!(db.refresh_token_rejected);
    }

    fn sync_data() -> rbw::api::SyncData {
        rbw::api::SyncData {
            protected_key: "k".to_string(),
            protected_private_key: "p".to_string(),
            protected_org_keys: std::collections::HashMap::new(),
            entries: vec![],
            prf_options: vec![],
            kdf: None,
        }
    }

    #[test]
    fn sync_replaces_kdf_settings() {
        let settings = |db: &rbw::db::Db| {
            (db.kdf, db.iterations, db.memory, db.parallelism)
        };
        let argon = (
            Some(rbw::api::KdfType::Argon2id),
            Some(4),
            Some(64),
            Some(3),
        );
        let mut db = rbw::db::Db {
            kdf: argon.0,
            iterations: argon.1,
            memory: argon.2,
            parallelism: argon.3,
            ..rbw::db::Db::default()
        };
        apply_sync(&mut db, sync_data());
        assert_eq!(settings(&db), argon);
        apply_sync(
            &mut db,
            rbw::api::SyncData {
                kdf: Some(rbw::api::KdfSettings {
                    kdf: rbw::api::KdfType::Pbkdf2,
                    iterations: 700_000,
                    memory: None,
                    parallelism: None,
                }),
                ..sync_data()
            },
        );
        assert_eq!(
            settings(&db),
            (Some(rbw::api::KdfType::Pbkdf2), Some(700_000), None, None)
        );
    }

    #[test]
    fn sync_replaces_prf_options() {
        let opt = |id: &str| rbw::db::PrfOption {
            credential_id: id.to_string(),
            encrypted_private_key: String::new(),
            encrypted_user_key: String::new(),
        };
        let mut db = rbw::db::Db {
            prf_options: vec![opt("old1"), opt("old2")],
            ..rbw::db::Db::default()
        };
        apply_sync(
            &mut db,
            rbw::api::SyncData {
                prf_options: vec![opt("new")],
                ..sync_data()
            },
        );
        assert_eq!(db.prf_options, vec![opt("new")]);
    }

    #[test]
    fn test_only_pinentry_failure_is_cancel() {
        // as prompt_master_password wraps them
        let cancel: anyhow::Result<()> =
            Err(rbw::error::Error::PinentryCancelled)
                .context("failed to read password from pinentry");
        let cancel = cancel.unwrap_err();
        assert!(is_pinentry_failure(&cancel));
        assert!(cancel
            .context(PromptCancelled)
            .downcast_ref::<PromptCancelled>()
            .is_some());

        let wrong: anyhow::Result<()> =
            Err(rbw::error::Error::IncorrectPassword {
                message: String::new(),
            })
            .context("failed to unlock database");
        assert!(!is_pinentry_failure(&wrong.unwrap_err()));
    }

    #[test]
    fn test_stops_batch() {
        use super::stops_batch;
        let wrong = || rbw::error::Error::IncorrectPassword {
            message: "x".into(),
        };
        assert!(stops_batch(
            &anyhow::anyhow!("pinentry failed").context(PromptCancelled)
        ));
        assert!(stops_batch(&anyhow::Error::new(wrong())));
        assert!(stops_batch(&anyhow::Error::new(wrong()).context("c")));
        assert!(!stops_batch(&anyhow::anyhow!("other")));
    }

    #[test]
    fn batch_item_stops_when_locked() {
        use super::batch_item;
        let bad = || Err(anyhow::anyhow!("no keys"));
        assert!(batch_item(bad(), true).is_err());
        assert_eq!(batch_item(bad(), false).unwrap(), Err("no keys".into()));
        let ok = || Ok(zeroize::Zeroizing::new("v".to_string()));
        assert_eq!(batch_item(ok(), true).unwrap(), Ok("v".into()));
        assert_eq!(batch_item(ok(), false).unwrap(), Ok("v".into()));
    }

    #[test]
    fn batch_item_stops_on_cancel() {
        use super::batch_item;
        let e =
            Err(anyhow::anyhow!("pinentry failed").context(PromptCancelled));
        let e = batch_item(e, false).unwrap_err();
        assert!(
            format!("{e:#}").starts_with("master password prompt cancelled")
        );
    }

    #[test]
    fn batch_item_stops_on_wrong_password() {
        use super::batch_item;
        let e = rbw::error::Error::IncorrectPassword {
            message: "x".into(),
        };
        assert!(batch_item(Err(anyhow::Error::new(e)), false).is_err());
    }

    #[test]
    fn batch_item_keeps_other_errors() {
        use super::batch_item;
        assert_eq!(
            batch_item(Err(anyhow::anyhow!("other")), false).unwrap(),
            Err("other".to_string())
        );
        assert_eq!(
            batch_item(Ok(zeroize::Zeroizing::new("v".to_string())), false)
                .unwrap(),
            Ok("v".to_string())
        );
    }

    #[tokio::test]
    async fn client_hangup_cancels_the_prompt() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let pinentry = dir.path().join("pinentry");
        // a pinentry that never answers
        std::fs::write(&pinentry, "#!/bin/sh\nexec sleep 60\n").unwrap();
        std::fs::set_permissions(
            &pinentry,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let env = rbw::protocol::Environment::default();
        let prompt = CLIENT_GONE.scope(
            rx,
            getpin(pinentry.to_str().unwrap(), "p", "d", None, &env, false),
        );
        let hangup = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            tx.send(true).unwrap();
            std::future::pending::<()>().await;
        };
        let res = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! { res = prompt => res, () = hangup => unreachable!() }
        })
        .await
        .unwrap();
        assert!(matches!(res, Err(rbw::error::Error::PinentryCancelled)));
    }

    #[tokio::test]
    async fn until_gone_cancels() {
        let (tx, rx) = tokio::sync::watch::channel(false);
        let wait = CLIENT_GONE.scope(
            rx,
            until_gone(std::future::pending::<rbw::error::Result<()>>()),
        );
        let hangup = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            tx.send(true).unwrap();
            std::future::pending::<()>().await;
        };
        let res = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! { res = wait => res, () = hangup => unreachable!() }
        })
        .await
        .unwrap();
        assert!(matches!(res, Err(rbw::error::Error::PinentryCancelled)));
    }

    #[tokio::test]
    async fn until_gone_passes_value() {
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let res = CLIENT_GONE.scope(rx, until_gone(async { Ok(5) })).await;
        assert_eq!(res.unwrap(), 5);
        assert_eq!(until_gone(async { Ok(5) }).await.unwrap(), 5);
    }

    #[tokio::test]
    async fn cli_unlock_fails_fast_while_a_prompt_is_open() {
        let open = unlock_guard(true).await.unwrap();
        let err = unlock_guard(false).await.unwrap_err();
        assert_eq!(err.to_string(), UNLOCK_PENDING);
        drop(open);
        assert!(unlock_guard(false).await.is_ok());
    }

    #[test]
    fn waiter_gives_up_after_a_failure() {
        assert!(waiter_gives_up(3, 4, true));
    }

    #[test]
    fn waiter_prompts_when_nothing_failed() {
        assert!(!waiter_gives_up(3, 3, true));
    }

    #[test]
    fn waiter_proceeds_when_unlocked() {
        assert!(!waiter_gives_up(3, 4, false));
    }

    #[test]
    fn note_unlock_result_bumps_only_on_err() {
        let c = std::sync::atomic::AtomicU64::new(0);
        note_unlock_result(&Ok(()), &c);
        assert_eq!(c.load(std::sync::atomic::Ordering::SeqCst), 0);
        note_unlock_result::<()>(&Err(anyhow::anyhow!("x")), &c);
        assert_eq!(c.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn late_client_still_prompts() {
        use std::sync::atomic::Ordering::SeqCst;
        let c = std::sync::atomic::AtomicU64::new(3);
        let before = c.load(SeqCst);
        note_unlock_result::<()>(&Err(anyhow::anyhow!("cancelled")), &c);
        assert_eq!(c.load(SeqCst), 4);
        // the waiter gives up: no bump
        assert!(waiter_gives_up(before, c.load(SeqCst), true));
        assert_eq!(c.load(SeqCst), 4);
        let late = c.load(SeqCst);
        assert!(!waiter_gives_up(late, c.load(SeqCst), true));
    }

    #[test]
    fn reprompt_decision_fails_fast_when_locked() {
        // checked before anything that could prompt or sync
        let now = Instant::now();
        for (initialized, fallback_ok, failed_at) in [
            (true, false, None),
            (false, true, None),
            (false, false, Some(now)),
            (false, false, None),
        ] {
            assert_eq!(
                reprompt_decision(
                    true,
                    initialized,
                    fallback_ok,
                    failed_at,
                    now
                ),
                RepromptDecision::Locked
            );
        }
    }

    #[test]
    fn reprompt_decision_uses_the_synced_set() {
        let now = Instant::now();
        assert_eq!(
            reprompt_decision(false, true, false, None, now),
            RepromptDecision::UseSet
        );
        assert_eq!(
            reprompt_decision(false, true, false, Some(now), now),
            RepromptDecision::UseSet
        );
    }

    #[test]
    fn reprompt_decision_ignores_fallback_once_initialized() {
        let now = Instant::now();
        assert_eq!(
            reprompt_decision(false, true, true, None, now),
            RepromptDecision::UseSet
        );
    }

    #[test]
    fn reprompt_decision_skips_prompt_after_fallback_prompt() {
        let now = Instant::now();
        assert_eq!(
            reprompt_decision(false, false, true, None, now),
            RepromptDecision::NoPrompt
        );
        assert_eq!(
            reprompt_decision(false, false, true, Some(now), now),
            RepromptDecision::NoPrompt
        );
    }

    #[test]
    fn reprompt_decision_backs_off_after_a_recent_failure() {
        let failed = Instant::now();
        let now = failed + Duration::from_secs(59);
        assert_eq!(
            reprompt_decision(false, false, false, Some(failed), now),
            RepromptDecision::Reprompt
        );
    }

    #[test]
    fn reprompt_decision_syncs_otherwise() {
        let failed = Instant::now();
        assert_eq!(
            reprompt_decision(false, false, false, None, failed),
            RepromptDecision::Sync
        );
        assert_eq!(
            reprompt_decision(
                false,
                false,
                false,
                Some(failed),
                failed + Duration::from_secs(60)
            ),
            RepromptDecision::Sync
        );
    }

    fn reprompt() -> crate::reprompt::Reprompt {
        let mut r = crate::reprompt::Reprompt::default();
        r.fill(&[
            crate::reprompt::tests::entry("a", true),
            crate::reprompt::tests::entry("b", false),
        ]);
        r
    }

    #[test]
    fn test_no_prompt_gate_fails_closed() {
        let mut r = reprompt();
        let protected = reprompt_hash("a-totp");
        let t = Duration::from_secs(1000);
        // unprotected
        assert_eq!(
            no_prompt_gate(&r, true, false, &reprompt_hash("b-totp"), t),
            Ok(())
        );
        assert_eq!(
            no_prompt_gate(&r, true, false, &protected, t),
            Err("master password required")
        );
        r.granted(&protected, t);
        assert_eq!(
            no_prompt_gate(
                &r,
                true,
                false,
                &protected,
                t + Duration::from_secs(59)
            ),
            Ok(())
        );
        assert_eq!(
            no_prompt_gate(
                &r,
                true,
                false,
                &protected,
                t + Duration::from_secs(61)
            ),
            Err("master password required")
        );
        // set not filled yet: only the fallback prompt lets it through
        assert_eq!(
            no_prompt_gate(&r, false, false, &protected, t),
            Err("master password required")
        );
        assert_eq!(no_prompt_gate(&r, false, true, &protected, t), Ok(()));
    }

    #[test]
    fn test_totp_no_prompt_keeps_grace_expiry() {
        let mut r = reprompt();
        let protected = reprompt_hash("a-totp");
        let t = Duration::from_secs(1000);
        r.granted(&protected, t);
        // the no-prompt path only reads the grace (`&Reprompt`, and
        // `decrypt_with_keys` takes `&State`), so it can't restart it
        assert_eq!(
            no_prompt_gate(
                &r,
                true,
                false,
                &protected,
                t + Duration::from_secs(50)
            ),
            Ok(())
        );
        assert!(!r.live(&protected, t + Duration::from_secs(61)));
    }

    #[test]
    fn next_step_cancel_falls_through() {
        use super::{after_key_failure, KeyFailureKind, KeyNext};
        for kind in
            [KeyFailureKind::KeyCancelled, KeyFailureKind::PinCancelled]
        {
            assert_eq!(
                after_key_failure(kind, false, true),
                KeyNext::FallThrough
            );
        }
    }

    #[test]
    fn next_step_cancel_none_left() {
        use super::{after_key_failure, KeyFailureKind, KeyNext};
        assert_eq!(
            after_key_failure(KeyFailureKind::KeyCancelled, false, false),
            KeyNext::NoSecurityKey
        );
    }

    #[test]
    fn next_step_failure_stops() {
        use super::{after_key_failure, KeyFailureKind, KeyNext};
        assert_eq!(
            after_key_failure(KeyFailureKind::Other, false, true),
            KeyNext::Stop
        );
    }

    #[test]
    fn next_step_client_gone_wins() {
        use super::{after_key_failure, KeyFailureKind, KeyNext};
        assert_eq!(
            after_key_failure(KeyFailureKind::PinCancelled, true, true),
            KeyNext::Stop
        );
        assert_eq!(
            after_key_failure(KeyFailureKind::ClientGone, false, true),
            KeyNext::Stop
        );
    }

    #[test]
    fn key_unlock_decision_cases() {
        use super::{key_unlock_decision, KeyUnlock};
        assert_eq!(key_unlock_decision(false, true, 2), KeyUnlock::Skip);
        assert_eq!(key_unlock_decision(false, false, 2), KeyUnlock::Skip);
        assert_eq!(key_unlock_decision(true, false, 2), KeyUnlock::NotBuilt);
        assert_eq!(key_unlock_decision(true, true, 0), KeyUnlock::NoOptions);
        assert_eq!(key_unlock_decision(true, true, 1), KeyUnlock::Try);
    }

    #[test]
    fn unlock_falls_back_on_every_key_failure() {
        use super::{after_unlock_key_failure, KeyFailureKind, UnlockNext};
        for kind in [
            KeyFailureKind::KeyCancelled,
            KeyFailureKind::PinCancelled,
            KeyFailureKind::Other,
        ] {
            assert_eq!(
                after_unlock_key_failure(kind, false),
                UnlockNext::Password
            );
        }
        assert_eq!(
            after_unlock_key_failure(KeyFailureKind::ClientGone, false),
            UnlockNext::Stop
        );
        // Ctrl+C at the PIN prompt
        assert_eq!(
            after_unlock_key_failure(KeyFailureKind::PinCancelled, true),
            UnlockNext::Stop
        );
    }

    #[test]
    fn email_matches_cases() {
        use base64::Engine as _;
        let token = |claims: &str| {
            format!(
                "h.{}.s",
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(claims)
            )
        };
        assert!(super::email_matches(
            "me@example.com",
            &token(r#"{"email":"Me@Example.com"}"#)
        ));
        assert!(!super::email_matches(
            "me@example.com",
            &token(r#"{"email":"other@example.com"}"#)
        ));
        assert!(!super::email_matches(
            "me@example.com",
            &token(r#"{"sub":"x"}"#)
        ));
        assert!(!super::email_matches("me@example.com", "garbage"));
    }

    #[test]
    fn login_falls_back_on_every_key_failure() {
        use super::{after_login_key_failure, KeyFailureKind, LoginNext};
        for kind in [
            KeyFailureKind::KeyCancelled,
            KeyFailureKind::PinCancelled,
            KeyFailureKind::Other,
        ] {
            assert_eq!(
                after_login_key_failure(kind, false),
                LoginNext::Password
            );
        }
        assert_eq!(
            after_login_key_failure(KeyFailureKind::ClientGone, false),
            LoginNext::Stop
        );
        // Ctrl+C at the PIN prompt: no email, no 2FA prompt
        assert_eq!(
            after_login_key_failure(KeyFailureKind::PinCancelled, true),
            LoginNext::Stop
        );
    }

    #[test]
    fn login_key_decision_cases() {
        use super::{login_key_decision, KeyLogin};
        assert_eq!(login_key_decision(false, true), KeyLogin::Skip);
        assert_eq!(login_key_decision(false, false), KeyLogin::Skip);
        assert_eq!(login_key_decision(true, false), KeyLogin::NotBuilt);
        assert_eq!(login_key_decision(true, true), KeyLogin::Try);
    }

    #[cfg(not(feature = "fido2"))]
    #[test]
    fn unsupported_message_names_fido2_feature() {
        let err = super::unsupported_two_factor(&[
            rbw::api::TwoFactorProviderType::WebAuthn,
        ]);
        assert!(err.to_string().contains("fido2"), "{err}");
    }

    #[test]
    fn unsupported_message_generic() {
        let err = super::unsupported_two_factor(&[
            rbw::api::TwoFactorProviderType::Duo,
        ]);
        assert!(
            err.to_string().contains("unsupported two factor methods"),
            "{err}"
        );
    }

    #[test]
    fn attempts_counts_to_three() {
        let mut a = Attempts::new();
        assert_eq!(a.err(), None);
        a.wrong("bad".into()).unwrap();
        assert_eq!(a.err().as_deref(), Some("bad (attempt 2/3)"));
        a.wrong("bad".into()).unwrap();
        assert_eq!(a.err().as_deref(), Some("bad (attempt 3/3)"));
        assert!(matches!(
            a.wrong("bad".into()),
            Err(rbw::error::Error::IncorrectPassword { message }) if message == "bad"
        ));
    }

    fn keys_from(bytes: [u8; 64]) -> rbw::locked::Keys {
        let mut v = rbw::locked::Vec::new();
        v.extend(bytes.into_iter());
        rbw::locked::Keys::new(v).unwrap()
    }

    #[test]
    fn reprompt_key_matches_equal_keys() {
        let k = rand_keys();
        assert!(super::same_key(&k, &k.clone()));
    }

    #[test]
    fn reprompt_key_differs_in_mac() {
        let mut other = [7u8; 64];
        other[63] ^= 1;
        assert!(!super::same_key(&keys_from([7u8; 64]), &keys_from(other)));
    }

    #[test]
    fn reprompt_key_differs_in_enc() {
        let mut other = [7u8; 64];
        other[0] ^= 1;
        assert!(!super::same_key(&keys_from([7u8; 64]), &keys_from(other)));
    }
}
