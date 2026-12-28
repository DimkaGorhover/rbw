// serde_repr generates some as conversions that we can't seem to silence from
// here, unfortunately
#![allow(clippy::as_conversions)]

use crate::prelude::*;

use rand::distr::SampleString as _;
use sha2::Digest as _;

use crate::json::{
    DeserializeJsonWithPath as _, DeserializeJsonWithPathAsync as _,
};

#[derive(
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
    Debug,
    Copy,
    Clone,
    PartialEq,
    Eq,
)]
#[repr(u8)]
pub enum UriMatchType {
    Domain = 0,
    Host = 1,
    StartsWith = 2,
    Exact = 3,
    RegularExpression = 4,
    Never = 5,
}

impl std::fmt::Display for UriMatchType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        #[allow(clippy::enum_glob_use)]
        use UriMatchType::*;
        let s = match self {
            Domain => "domain",
            Host => "host",
            StartsWith => "starts_with",
            Exact => "exact",
            RegularExpression => "regular_expression",
            Never => "never",
        };
        write!(f, "{s}")
    }
}

fn number_or_text<'de, D, T>(d: D) -> std::result::Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: TryFrom<u64, Error = Error> + std::str::FromStr<Err = Error>,
{
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum Code {
        Number(u64),
        Text(String),
    }

    match serde::Deserialize::deserialize(d)? {
        Code::Number(n) => T::try_from(n),
        Code::Text(s) => s.parse(),
    }
    .map_err(serde::de::Error::custom)
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum TwoFactorProviderType {
    Authenticator = 0,
    Email = 1,
    Duo = 2,
    Yubikey = 3,
    U2f = 4,
    Remember = 5,
    OrganizationDuo = 6,
    WebAuthn = 7,
}

impl TwoFactorProviderType {
    pub fn message(&self) -> &str {
        match *self {
            Self::Authenticator => "Enter the 6 digit verification code from your authenticator app.",
            Self::Yubikey => "Insert your Yubikey and push the button.",
            Self::Email => "Enter the PIN you received via email.",
            _ => "Enter the code."
        }
    }

    pub fn header(&self) -> &str {
        match *self {
            Self::Authenticator => "Authenticator App",
            Self::Yubikey => "Yubikey",
            Self::Email => "Email Code",
            _ => "Two Factor Authentication",
        }
    }

    pub fn grab(&self) -> bool {
        !matches!(self, Self::Email)
    }
}

impl<'de> serde::Deserialize<'de> for TwoFactorProviderType {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        number_or_text(deserializer)
    }
}

impl std::convert::TryFrom<u64> for TwoFactorProviderType {
    type Error = Error;

    fn try_from(ty: u64) -> Result<Self> {
        match ty {
            0 => Ok(Self::Authenticator),
            1 => Ok(Self::Email),
            2 => Ok(Self::Duo),
            3 => Ok(Self::Yubikey),
            4 => Ok(Self::U2f),
            5 => Ok(Self::Remember),
            6 => Ok(Self::OrganizationDuo),
            7 => Ok(Self::WebAuthn),
            _ => Err(Error::InvalidTwoFactorProvider {
                ty: format!("{ty}"),
            }),
        }
    }
}

impl std::str::FromStr for TwoFactorProviderType {
    type Err = Error;

    fn from_str(ty: &str) -> Result<Self> {
        ty.parse::<u64>()
            .ok()
            .and_then(|n| Self::try_from(n).ok())
            .ok_or_else(|| Error::InvalidTwoFactorProvider {
                ty: ty.to_string(),
            })
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum KdfType {
    Pbkdf2 = 0,
    Argon2id = 1,
}

impl<'de> serde::Deserialize<'de> for KdfType {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        number_or_text(deserializer)
    }
}

impl std::convert::TryFrom<u64> for KdfType {
    type Error = Error;

    fn try_from(ty: u64) -> Result<Self> {
        match ty {
            0 => Ok(Self::Pbkdf2),
            1 => Ok(Self::Argon2id),
            _ => Err(Error::InvalidKdfType {
                ty: format!("{ty}"),
            }),
        }
    }
}

impl std::str::FromStr for KdfType {
    type Err = Error;

    fn from_str(ty: &str) -> Result<Self> {
        ty.parse::<u64>()
            .ok()
            .and_then(|n| Self::try_from(n).ok())
            .ok_or_else(|| Error::InvalidKdfType { ty: ty.to_string() })
    }
}

impl serde::Serialize for KdfType {
    fn serialize<S>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let s = match self {
            Self::Pbkdf2 => "0",
            Self::Argon2id => "1",
        };
        serializer.serialize_str(s)
    }
}

#[derive(
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
    Debug,
    Copy,
    Clone,
    Default,
    PartialEq,
    Eq,
)]
#[repr(u8)]
pub enum CipherRepromptType {
    #[default]
    None = 0,
    Password = 1,
}

#[derive(serde::Serialize, Debug)]
struct PreloginReq {
    email: String,
}

#[derive(serde::Deserialize, Debug)]
struct PreloginRes {
    #[serde(rename = "Kdf", alias = "kdf")]
    kdf: KdfType,
    #[serde(rename = "KdfIterations", alias = "kdfIterations")]
    kdf_iterations: u32,
    #[serde(rename = "KdfMemory", alias = "kdfMemory")]
    kdf_memory: Option<u32>,
    #[serde(rename = "KdfParallelism", alias = "kdfParallelism")]
    kdf_parallelism: Option<u32>,
}

#[derive(serde::Serialize, Debug)]
struct ConnectTokenReq {
    grant_type: String,
    scope: String,
    client_id: String,
    #[serde(rename = "deviceType")]
    device_type: u32,
    #[serde(rename = "deviceIdentifier")]
    device_identifier: String,
    #[serde(rename = "deviceName")]
    device_name: String,
    #[serde(rename = "devicePushToken")]
    device_push_token: String,
    #[serde(rename = "twoFactorToken")]
    two_factor_token: Option<String>,
    #[serde(rename = "twoFactorProvider")]
    two_factor_provider: Option<u32>,
    #[serde(flatten)]
    auth: ConnectTokenAuth,
}

#[derive(serde::Serialize, Debug)]
#[serde(untagged)]
enum ConnectTokenAuth {
    Password(ConnectTokenPassword),
    AuthCode(ConnectTokenAuthCode),
    ClientCredentials(ConnectTokenClientCredentials),
    Webauthn(ConnectTokenWebauthn),
}

#[derive(serde::Serialize, Debug)]
struct ConnectTokenWebauthn {
    token: Redacted<String>,
    #[serde(rename = "deviceResponse")]
    device_response: Redacted<String>,
}

#[derive(serde::Deserialize, Debug)]
struct AssertionOptionsRes {
    #[serde(rename = "options", alias = "Options")]
    options: Redacted<serde_json::Value>,
    #[serde(rename = "token", alias = "Token")]
    token: Redacted<String>,
}

#[derive(serde::Deserialize)]
struct WebauthnTokenRes {
    access_token: String,
    refresh_token: String,
    #[serde(rename = "Key", alias = "key", default)]
    key: Option<String>,
    #[serde(
        rename = "UserDecryptionOptions",
        alias = "userDecryptionOptions",
        default
    )]
    user_decryption_options: Option<WebauthnUserDecryptionOptions>,
}

#[derive(serde::Deserialize, Debug)]
struct WebauthnUserDecryptionOptions {
    #[serde(
        rename = "WebAuthnPrfOption",
        alias = "webAuthnPrfOption",
        default
    )]
    web_authn_prf_option: Option<PrfOptionWire>,
}

// older self-hosted servers send the option without `CredentialId`
#[derive(serde::Deserialize, Debug)]
struct PrfOptionWire {
    #[serde(rename = "CredentialId", alias = "credentialId", default)]
    credential_id: Option<String>,
    #[serde(rename = "EncryptedPrivateKey", alias = "encryptedPrivateKey")]
    encrypted_private_key: String,
    #[serde(rename = "EncryptedUserKey", alias = "encryptedUserKey")]
    encrypted_user_key: String,
}

impl PrfOptionWire {
    fn into_prf_option(self, fallback_id: &str) -> crate::db::PrfOption {
        crate::db::PrfOption {
            credential_id: self
                .credential_id
                .unwrap_or_else(|| fallback_id.to_owned()),
            encrypted_private_key: self.encrypted_private_key,
            encrypted_user_key: self.encrypted_user_key,
        }
    }
}

/// The result of a passkey login. Keeps the tokens out of `Debug`.
pub struct WebauthnLogin {
    pub access_token: String,
    pub refresh_token: String,
    pub protected_key: String,
    pub prf_option: Option<crate::db::PrfOption>,
}

impl std::fmt::Debug for WebauthnLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebauthnLogin")
            .field("prf_option", &self.prf_option)
            .finish_non_exhaustive()
    }
}

fn assertion_options_from_res(
    res: AssertionOptionsRes,
) -> (Redacted<serde_json::Value>, Redacted<String>) {
    (res.options, res.token)
}

fn webauthn_login_from_res(
    res: WebauthnTokenRes,
    credential_id: &str,
) -> Result<WebauthnLogin> {
    Ok(WebauthnLogin {
        access_token: res.access_token,
        refresh_token: res.refresh_token,
        protected_key: res.key.ok_or(Error::NoMasterPassword)?,
        prf_option: res
            .user_decryption_options
            .and_then(|o| o.web_authn_prf_option)
            .map(|o| o.into_prf_option(credential_id)),
    })
}

#[derive(serde::Serialize, Debug)]
struct ConnectTokenPassword {
    username: String,
    password: String,
}

#[derive(serde::Serialize, Debug)]
struct ConnectTokenAuthCode {
    code: String,
    code_verifier: String,
    redirect_uri: String,
}

#[derive(serde::Serialize, Debug)]
struct ConnectTokenClientCredentials {
    username: String,
    client_secret: String,
}

#[derive(serde::Deserialize, Debug)]
struct ConnectTokenRes {
    access_token: String,
    refresh_token: String,
    #[serde(rename = "Key", alias = "key", default)]
    key: Option<String>,
}

impl ConnectTokenRes {
    // a token reply without a key (e.g. an sso account with no master
    // password) cannot unlock the vault
    fn into_parts(self) -> Result<(String, String, String)> {
        let key = self.key.ok_or(Error::NoMasterPassword)?;
        Ok((self.access_token, self.refresh_token, key))
    }
}

/// Holds a secret-ish value (the WebAuthn challenge) and keeps it out of logs.
#[derive(serde::Serialize, serde::Deserialize, Clone)]
#[serde(transparent)]
pub struct Redacted<T>(pub T);

impl<T> std::fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Redacted(..)")
    }
}

#[derive(serde::Deserialize, Debug)]
struct ConnectErrorRes {
    error: String,
    error_description: Option<String>,
    #[serde(rename = "ErrorModel", alias = "errorModel")]
    error_model: Option<ConnectErrorResErrorModel>,
    #[serde(
        rename = "TwoFactorProviders",
        alias = "twoFactorProviders",
        default,
        deserialize_with = "lenient_providers"
    )]
    two_factor_providers: Option<Vec<TwoFactorProviderType>>,
    #[serde(rename = "TwoFactorProviders2", alias = "twoFactorProviders2")]
    two_factor_providers2: Option<
        Redacted<std::collections::HashMap<String, serde_json::Value>>,
    >,
    #[serde(
        rename = "SsoEmail2faSessionToken",
        alias = "ssoEmail2faSessionToken"
    )]
    sso_email_2fa_session_token: Option<Redacted<String>>,
}

impl ConnectErrorRes {
    fn provider_types(&self) -> Option<Vec<TwoFactorProviderType>> {
        match &self.two_factor_providers {
            Some(providers) if !providers.is_empty() => {
                return Some(providers.clone());
            }
            _ => {}
        }
        let metadata = self.two_factor_providers2.as_ref()?;
        let mut providers: Vec<_> = metadata
            .0
            .keys()
            .filter_map(|provider| provider.parse().ok())
            .collect();
        providers.sort_by_key(|provider| *provider as u32);
        Some(providers)
    }
}

#[derive(serde::Deserialize, Debug)]
struct ConnectErrorResErrorModel {
    #[serde(rename = "Message", alias = "message")]
    message: String,
}

#[derive(serde::Serialize, Debug)]
struct ConnectRefreshTokenReq {
    grant_type: String,
    client_id: String,
    refresh_token: String,
}

#[derive(serde::Deserialize, Debug)]
struct ConnectRefreshTokenRes {
    access_token: String,
    // bitwarden doesn't rotate refresh tokens, but a vaultwarden backed by
    // an sso provider relays a rotating one, and the old one is consumed by
    // the exchange
    #[serde(default)]
    refresh_token: Option<String>,
}

#[derive(serde::Serialize)]
struct SendEmailLoginReq {
    email: String,
    #[serde(rename = "DeviceIdentifier", alias = "deviceIdentifier")]
    device_identifier: String,
    #[serde(
        rename = "SsoEmail2faSessionToken",
        alias = "ssoEmail2faSessionToken"
    )]
    sso_email_2fa_session_token: String,
}

#[derive(serde::Deserialize, Debug)]
struct SyncRes {
    #[serde(rename = "Ciphers", alias = "ciphers")]
    #[serde(deserialize_with = "lenient_ciphers")]
    ciphers: Vec<SyncResCipher>,
    #[serde(rename = "Profile", alias = "profile")]
    profile: SyncResProfile,
    #[serde(rename = "Folders", alias = "folders")]
    folders: Vec<SyncResFolder>,
    #[serde(rename = "UserDecryption", alias = "userDecryption", default)]
    user_decryption: Option<SyncResUserDecryption>,
}

#[derive(serde::Deserialize, Debug)]
struct SyncResUserDecryption {
    #[serde(
        rename = "WebAuthnPrfOptions",
        alias = "webAuthnPrfOptions",
        default
    )]
    #[serde(deserialize_with = "lenient_prf_options")]
    web_authn_prf_options: Option<Vec<crate::db::PrfOption>>,
    #[serde(
        rename = "MasterPasswordUnlock",
        alias = "masterPasswordUnlock",
        default
    )]
    #[serde(deserialize_with = "lenient_kdf")]
    kdf: Option<KdfSettings>,
}

/// How the master password is turned into a key.
#[derive(serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfSettings {
    #[serde(rename = "KdfType", alias = "kdfType")]
    pub kdf: KdfType,
    #[serde(rename = "Iterations", alias = "iterations")]
    pub iterations: u32,
    #[serde(rename = "Memory", alias = "memory")]
    pub memory: Option<u32>,
    #[serde(rename = "Parallelism", alias = "parallelism")]
    pub parallelism: Option<u32>,
}

fn lenient_kdf<'de, D>(
    d: D,
) -> std::result::Result<Option<KdfSettings>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(serde::Deserialize)]
    struct Unlock {
        #[serde(rename = "Kdf", alias = "kdf")]
        kdf: Option<KdfSettings>,
    }

    let raw: serde_json::Value = serde::Deserialize::deserialize(d)?;
    // null is normal for an account without a master password: no warning
    Ok(match serde_json::from_value::<Option<Unlock>>(raw) {
        Ok(unlock) => unlock.and_then(|u| u.kdf),
        Err(e) => {
            log::warn!("skipping malformed kdf settings: {e}");
            None
        }
    })
}

// one element this client does not understand must not fail the whole reply
fn lenient_list<'de, D, T>(
    d: D,
    what: &str,
) -> std::result::Result<Option<Vec<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let raw: Option<Vec<serde_json::Value>> =
        serde::Deserialize::deserialize(d)?;
    Ok(raw.map(|raw| {
        raw.into_iter()
            .filter_map(|v| match serde_json::from_value(v) {
                Ok(x) => Some(x),
                Err(e) => {
                    log::warn!("skipping {what}: {e}");
                    None
                }
            })
            .collect()
    }))
}

fn lenient_providers<'de, D>(
    d: D,
) -> std::result::Result<Option<Vec<TwoFactorProviderType>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    lenient_list(d, "unknown two factor provider")
}

fn lenient_prf_options<'de, D>(
    d: D,
) -> std::result::Result<Option<Vec<crate::db::PrfOption>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    lenient_list(d, "malformed passkey unlock option")
}

// one item in an unknown shape must not fail the whole sync
fn lenient_ciphers<'de, D>(
    d: D,
) -> std::result::Result<Vec<SyncResCipher>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw: Vec<serde_json::Value> = serde::Deserialize::deserialize(d)?;
    Ok(raw
        .into_iter()
        .filter_map(|v| {
            let id = v
                .get("Id")
                .or_else(|| v.get("id"))
                .and_then(|i| i.as_str())
                .unwrap_or("?")
                .to_string();
            match serde_json::from_value(v) {
                Ok(c) => Some(c),
                Err(e) => {
                    log::warn!("skipping item {id} in an unknown shape: {e}");
                    None
                }
            }
        })
        .collect())
}

/// What a sync brings back: the keys, the entries and the passkey unlock
/// options, and the KDF settings if the server sends them.
#[derive(Debug)]
pub struct SyncData {
    pub protected_key: String,
    pub protected_private_key: String,
    pub protected_org_keys: std::collections::HashMap<String, String>,
    pub entries: Vec<crate::db::Entry>,
    pub prf_options: Vec<crate::db::PrfOption>,
    pub kdf: Option<KdfSettings>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct SyncResCipher {
    #[serde(rename = "Id", alias = "id")]
    id: String,
    #[serde(rename = "FolderId", alias = "folderId")]
    folder_id: Option<String>,
    #[serde(rename = "OrganizationId", alias = "organizationId")]
    organization_id: Option<String>,
    #[serde(rename = "Name", alias = "name")]
    name: String,
    #[serde(rename = "Login", alias = "login")]
    login: Option<CipherLogin>,
    #[serde(rename = "Card", alias = "card")]
    card: Option<CipherCard>,
    #[serde(rename = "Identity", alias = "identity")]
    identity: Option<CipherIdentity>,
    #[serde(rename = "SecureNote", alias = "secureNote")]
    secure_note: Option<CipherSecureNote>,
    #[serde(rename = "SshKey", alias = "sshKey")]
    ssh_key: Option<CipherSshKey>,
    #[serde(rename = "Notes", alias = "notes")]
    notes: Option<String>,
    #[serde(rename = "PasswordHistory", alias = "passwordHistory")]
    password_history: Option<Vec<SyncResPasswordHistory>>,
    #[serde(rename = "Fields", alias = "fields")]
    fields: Option<Vec<CipherField>>,
    #[serde(rename = "DeletedDate", alias = "deletedDate")]
    deleted_date: Option<String>,
    #[serde(rename = "ArchivedDate", alias = "archivedDate", default)]
    archived_date: Option<String>,
    #[serde(rename = "RevisionDate", alias = "revisionDate", default)]
    revision_date: Option<String>,
    #[serde(rename = "Favorite", alias = "favorite", default)]
    favorite: bool,
    #[serde(rename = "Key", alias = "key")]
    key: Option<String>,
    #[serde(
        rename = "Reprompt",
        alias = "reprompt",
        default,
        deserialize_with = "lenient_reprompt"
    )]
    reprompt: CipherRepromptType,
}

impl SyncResCipher {
    fn to_entry(
        &self,
        folders: &[SyncResFolder],
    ) -> Option<crate::db::Entry> {
        if self.deleted_date.is_some() {
            return None;
        }
        let history =
            self.password_history
                .as_ref()
                .map_or_else(Vec::new, |history| {
                    history
                        .iter()
                        .filter_map(|entry| {
                            // Gets rid of entries with a non-existent
                            // password
                            entry.password.clone().map(|p| {
                                crate::db::HistoryEntry {
                                    last_used_date: entry
                                        .last_used_date
                                        .clone(),
                                    password: p,
                                }
                            })
                        })
                        .collect()
                });

        let (folder, folder_id) =
            self.folder_id.as_ref().map_or((None, None), |folder_id| {
                let mut folder_name = None;
                for folder in folders {
                    if &folder.id == folder_id {
                        folder_name = Some(folder.name.clone());
                    }
                }
                (folder_name, Some(folder_id))
            });
        let data = if let Some(login) = &self.login {
            crate::db::EntryData::Login {
                username: login.username.clone(),
                password: login.password.clone(),
                totp: login.totp.clone(),
                uris: login.uris.as_ref().map_or_else(
                    std::vec::Vec::new,
                    |uris| {
                        uris.iter()
                            .filter_map(|uri| {
                                uri.uri.clone().map(|s| crate::db::Uri {
                                    uri: s,
                                    match_type: uri.match_type,
                                })
                            })
                            .collect()
                    },
                ),
            }
        } else if let Some(card) = &self.card {
            crate::db::EntryData::Card {
                cardholder_name: card.cardholder_name.clone(),
                number: card.number.clone(),
                brand: card.brand.clone(),
                exp_month: card.exp_month.clone(),
                exp_year: card.exp_year.clone(),
                code: card.code.clone(),
            }
        } else if let Some(identity) = &self.identity {
            crate::db::EntryData::Identity {
                title: identity.title.clone(),
                first_name: identity.first_name.clone(),
                middle_name: identity.middle_name.clone(),
                last_name: identity.last_name.clone(),
                company: identity.company.clone(),
                address1: identity.address1.clone(),
                address2: identity.address2.clone(),
                address3: identity.address3.clone(),
                city: identity.city.clone(),
                state: identity.state.clone(),
                postal_code: identity.postal_code.clone(),
                country: identity.country.clone(),
                phone: identity.phone.clone(),
                email: identity.email.clone(),
                ssn: identity.ssn.clone(),
                license_number: identity.license_number.clone(),
                passport_number: identity.passport_number.clone(),
                username: identity.username.clone(),
            }
        } else if let Some(_secure_note) = &self.secure_note {
            crate::db::EntryData::SecureNote
        } else if let Some(ssh_key) = &self.ssh_key {
            crate::db::EntryData::SshKey {
                private_key: ssh_key.private_key.clone(),
                public_key: ssh_key.public_key.clone(),
                fingerprint: ssh_key.fingerprint.clone(),
            }
        } else {
            return None;
        };
        let fields = self.fields.as_ref().map_or_else(Vec::new, |fields| {
            fields
                .iter()
                .map(|field| crate::db::Field {
                    ty: field.ty,
                    name: field.name.clone(),
                    value: field.value.clone(),
                })
                .collect()
        });
        Some(crate::db::Entry {
            id: self.id.clone(),
            org_id: self.organization_id.clone(),
            folder,
            folder_id: folder_id.map(std::string::ToString::to_string),
            name: self.name.clone(),
            data,
            fields,
            notes: self.notes.clone(),
            history,
            key: self.key.clone(),
            master_password_reprompt: self.reprompt,
            archived_date: self.archived_date.clone(),
            revision_date: self.revision_date.clone(),
            favorite: self.favorite,
        })
    }
}

#[derive(serde::Deserialize, Debug)]
struct SyncResProfile {
    #[serde(rename = "Key", alias = "key")]
    key: String,
    #[serde(rename = "PrivateKey", alias = "privateKey")]
    private_key: String,
    #[serde(rename = "Organizations", alias = "organizations")]
    organizations: Vec<SyncResProfileOrganization>,
}

#[derive(serde::Deserialize, Debug)]
struct SyncResProfileOrganization {
    #[serde(rename = "Id", alias = "id")]
    id: String,
    #[serde(rename = "Key", alias = "key")]
    key: String,
}

#[derive(serde::Deserialize, Debug, Clone)]
struct SyncResFolder {
    #[serde(rename = "Id", alias = "id")]
    id: String,
    #[serde(rename = "Name", alias = "name")]
    name: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherLogin {
    #[serde(rename = "Username", alias = "username")]
    username: Option<String>,
    #[serde(rename = "Password", alias = "password")]
    password: Option<String>,
    #[serde(rename = "Totp", alias = "totp")]
    totp: Option<String>,
    #[serde(rename = "Uris", alias = "uris")]
    uris: Option<Vec<CipherLoginUri>>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherLoginUri {
    #[serde(rename = "Uri", alias = "uri")]
    uri: Option<String>,
    #[serde(
        rename = "Match",
        alias = "match",
        default,
        deserialize_with = "lenient_match"
    )]
    match_type: Option<UriMatchType>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherCard {
    #[serde(rename = "CardholderName", alias = "cardholderName")]
    cardholder_name: Option<String>,
    #[serde(rename = "Number", alias = "number")]
    number: Option<String>,
    #[serde(rename = "Brand", alias = "brand")]
    brand: Option<String>,
    #[serde(rename = "ExpMonth", alias = "expMonth")]
    exp_month: Option<String>,
    #[serde(rename = "ExpYear", alias = "expYear")]
    exp_year: Option<String>,
    #[serde(rename = "Code", alias = "code")]
    code: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherIdentity {
    #[serde(rename = "Title", alias = "title")]
    title: Option<String>,
    #[serde(rename = "FirstName", alias = "firstName")]
    first_name: Option<String>,
    #[serde(rename = "MiddleName", alias = "middleName")]
    middle_name: Option<String>,
    #[serde(rename = "LastName", alias = "lastName")]
    last_name: Option<String>,
    #[serde(rename = "Company", alias = "company")]
    company: Option<String>,
    #[serde(rename = "Address1", alias = "address1")]
    address1: Option<String>,
    #[serde(rename = "Address2", alias = "address2")]
    address2: Option<String>,
    #[serde(rename = "Address3", alias = "address3")]
    address3: Option<String>,
    #[serde(rename = "City", alias = "city")]
    city: Option<String>,
    #[serde(rename = "State", alias = "state")]
    state: Option<String>,
    #[serde(rename = "PostalCode", alias = "postalCode")]
    postal_code: Option<String>,
    #[serde(rename = "Country", alias = "country")]
    country: Option<String>,
    #[serde(rename = "Phone", alias = "phone")]
    phone: Option<String>,
    #[serde(rename = "Email", alias = "email")]
    email: Option<String>,
    #[serde(rename = "SSN", alias = "ssn")]
    ssn: Option<String>,
    #[serde(rename = "LicenseNumber", alias = "licenseNumber")]
    license_number: Option<String>,
    #[serde(rename = "PassportNumber", alias = "passportNumber")]
    passport_number: Option<String>,
    #[serde(rename = "Username", alias = "username")]
    username: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherSshKey {
    #[serde(rename = "PrivateKey", alias = "privateKey")]
    private_key: Option<String>,
    #[serde(rename = "PublicKey", alias = "publicKey")]
    public_key: Option<String>,
    #[serde(rename = "Fingerprint", alias = "keyFingerprint")]
    fingerprint: Option<String>,
}

#[derive(
    serde_repr::Serialize_repr,
    serde_repr::Deserialize_repr,
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
)]
#[repr(u16)]
pub enum FieldType {
    Text = 0,
    Hidden = 1,
    Boolean = 2,
    Linked = 3,
}

// a number from a newer server must not cost the user the whole item
fn lenient_match<'de, D>(
    d: D,
) -> std::result::Result<Option<UriMatchType>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize as _;
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(v.and_then(|v| serde_json::from_value(v).ok()))
}

// unknown fails closed, as `draft::check_open` does
fn lenient_reprompt<'de, D>(
    d: D,
) -> std::result::Result<CipherRepromptType, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize as _;
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(match v {
        None | Some(serde_json::Value::Null) => CipherRepromptType::None,
        Some(serde_json::Value::Number(n)) if n.as_u64() == Some(0) => {
            CipherRepromptType::None
        }
        Some(_) => CipherRepromptType::Password,
    })
}

// unknown becomes Hidden, as search skips only hidden fields
fn lenient_field_type<'de, D>(
    d: D,
) -> std::result::Result<Option<FieldType>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize as _;
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(match v {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => {
            Some(serde_json::from_value(v).unwrap_or(FieldType::Hidden))
        }
    })
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherField {
    #[serde(
        rename = "Type",
        alias = "type",
        default,
        deserialize_with = "lenient_field_type"
    )]
    ty: Option<FieldType>,
    #[serde(rename = "Name", alias = "name")]
    name: Option<String>,
    #[serde(rename = "Value", alias = "value")]
    value: Option<String>,
}

// this is just a name and some notes, both of which are already on the cipher
// object
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct CipherSecureNote {}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
struct SyncResPasswordHistory {
    #[serde(rename = "LastUsedDate", alias = "lastUsedDate")]
    last_used_date: String,
    #[serde(rename = "Password", alias = "password")]
    password: Option<String>,
}

// serialise-only: `CipherSecureNote` above is what sync deserialises
#[derive(serde::Serialize, Debug)]
struct SecureNotePost {
    #[serde(rename = "type")]
    ty: u8,
}

#[derive(serde::Serialize, Debug)]
struct CiphersPostReq {
    #[serde(rename = "type")]
    ty: u32, // XXX what are the valid types?
    #[serde(rename = "folderId")]
    folder_id: Option<String>,
    name: String,
    notes: Option<String>,
    login: Option<CipherLogin>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fields: Option<Vec<CipherField>>,
    #[serde(rename = "secureNote", skip_serializing_if = "Option::is_none")]
    secure_note: Option<SecureNotePost>,
    #[serde(
        rename = "encryptedFor",
        skip_serializing_if = "Option::is_none"
    )]
    encrypted_for: Option<String>,
}

fn add_request(
    name: &str,
    data: &crate::db::EntryData,
    fields: &[crate::db::Field],
    notes: Option<&str>,
    folder_id: Option<&str>,
    encrypted_for: Option<String>,
) -> Result<CiphersPostReq> {
    let (ty, login, secure_note) = match data {
        crate::db::EntryData::Login {
            username,
            password,
            totp,
            uris,
        } => {
            let uris = if uris.is_empty() {
                None
            } else {
                Some(
                    uris.iter()
                        .map(|s| CipherLoginUri {
                            uri: Some(s.uri.clone()),
                            match_type: s.match_type,
                        })
                        .collect(),
                )
            };
            (
                1,
                Some(CipherLogin {
                    username: username.clone(),
                    password: password.clone(),
                    totp: totp.clone(),
                    uris,
                }),
                None,
            )
        }
        crate::db::EntryData::SecureNote => {
            (2, None, Some(SecureNotePost { ty: 0 }))
        }
        _ => return Err(Error::UnsupportedEntryType),
    };
    let fields = (!fields.is_empty()).then(|| {
        fields
            .iter()
            .map(|f| CipherField {
                ty: f.ty,
                name: f.name.clone(),
                value: f.value.clone(),
            })
            .collect()
    });
    Ok(CiphersPostReq {
        ty,
        folder_id: folder_id.map(std::string::ToString::to_string),
        name: name.to_string(),
        notes: notes.map(std::string::ToString::to_string),
        login,
        fields,
        secure_note,
        encrypted_for,
    })
}

fn added_id(body: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    v.get("id")
        .or_else(|| v.get("Id"))?
        .as_str()
        .map(std::string::ToString::to_string)
}

#[derive(serde::Deserialize, Debug)]
struct FoldersRes {
    #[serde(rename = "Data", alias = "data")]
    data: Vec<FoldersResData>,
}

#[derive(serde::Deserialize, Debug)]
struct FoldersResData {
    #[serde(rename = "Id", alias = "id")]
    id: String,
    #[serde(rename = "Name", alias = "name")]
    name: String,
}

#[derive(serde::Serialize, Debug)]
struct FoldersPostReq {
    name: String,
}

// Used for the Bitwarden-Client-Name header. Accepted values:
// https://github.com/bitwarden/server/blob/main/src/Core/Enums/BitwardenClient.cs
const BITWARDEN_CLIENT: &str = "cli";

// DeviceType.LinuxDesktop, as per Bitwarden API device types.
const DEVICE_TYPE: u8 = 8;

fn user_agent() -> String {
    format!("{}/{}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))
}

fn default_headers() -> reqwest::header::HeaderMap {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "Bitwarden-Client-Name",
        reqwest::header::HeaderValue::from_static(BITWARDEN_CLIENT),
    );
    headers.insert("Device-Type", DEVICE_TYPE.to_string().parse().unwrap());
    headers
}

#[derive(Debug)]
pub struct Client {
    base_url: String,
    identity_url: String,
    ui_url: String,
    client_cert_path: Option<std::path::PathBuf>,
}

impl Client {
    pub fn new(
        base_url: &str,
        identity_url: &str,
        ui_url: &str,
        client_cert_path: Option<&std::path::Path>,
    ) -> Self {
        Self {
            base_url: base_url.to_string(),
            identity_url: identity_url.to_string(),
            ui_url: ui_url.to_string(),
            client_cert_path: client_cert_path
                .map(std::path::Path::to_path_buf),
        }
    }

    fn identity(&self) -> Result<Option<reqwest::Identity>> {
        let Some(path) = self.client_cert_path.as_ref() else {
            return Ok(None);
        };
        let buf = std::fs::read(path).map_err(|e| Error::LoadClientCert {
            source: e,
            file: path.clone(),
        })?;
        reqwest::Identity::from_pem(&buf)
            .map(Some)
            .map_err(|e| Error::CreateReqwestClient { source: e })
    }

    fn reqwest_client(&self) -> Result<reqwest::Client> {
        let mut headers = default_headers();
        headers.insert(
            "Bitwarden-Client-Version",
            reqwest::header::HeaderValue::from_static(env!(
                "CARGO_PKG_VERSION"
            )),
        );
        let mut builder = reqwest::Client::builder()
            .user_agent(user_agent())
            .default_headers(headers)
            .connect_timeout(std::time::Duration::from_secs(30))
            // per-read, not whole-request, so a big /sync on a slow link survives
            .read_timeout(std::time::Duration::from_secs(60));
        // loopback tests must not go through a developer's proxy
        if cfg!(test) {
            builder = builder.no_proxy();
        }
        if let Some(id) = self.identity()? {
            builder = builder.identity(id);
        }
        builder
            .build()
            .map_err(|e| Error::CreateReqwestClient { source: e })
    }

    fn blocking_client(&self) -> Result<reqwest::blocking::Client> {
        let mut builder = reqwest::blocking::Client::builder()
            .user_agent(user_agent())
            .default_headers(default_headers());
        if let Some(id) = self.identity()? {
            builder = builder.identity(id);
        }
        builder
            .build()
            .map_err(|e| Error::CreateReqwestClient { source: e })
    }

    pub async fn prelogin(
        &self,
        email: &str,
    ) -> Result<(KdfType, u32, Option<u32>, Option<u32>)> {
        let prelogin = PreloginReq {
            email: email.to_string(),
        };
        let client = self.reqwest_client()?;
        let res = client
            .post(self.identity_url("/accounts/prelogin"))
            .json(&prelogin)
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        if !res.status().is_success() {
            return Err(Error::RequestFailed {
                status: res.status().as_u16(),
            });
        }
        let prelogin_res: PreloginRes = res.json_with_path().await?;
        Ok((
            prelogin_res.kdf,
            prelogin_res.kdf_iterations,
            prelogin_res.kdf_memory,
            prelogin_res.kdf_parallelism,
        ))
    }

    pub async fn webauthn_assertion_options(
        &self,
    ) -> Result<(Redacted<serde_json::Value>, Redacted<String>)> {
        let client = self.reqwest_client()?;
        let res = client
            .get(self.identity_url("/accounts/webauthn/assertion-options"))
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        if res.status() != reqwest::StatusCode::OK {
            return Err(Error::RequestFailed {
                status: res.status().as_u16(),
            });
        }
        let body: AssertionOptionsRes = res.json_with_path().await?;
        Ok(assertion_options_from_res(body))
    }

    pub async fn login_webauthn(
        &self,
        device_id: &str,
        token: &str,
        device_response: &str,
        credential_id: &str,
    ) -> Result<WebauthnLogin> {
        let connect_req =
            webauthn_token_req(device_id, token, device_response);
        let client = self.reqwest_client()?;
        let res = client
            .post(self.identity_url("/connect/token"))
            .form(&connect_req)
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        if res.status() == reqwest::StatusCode::OK {
            webauthn_login_from_res(
                res.json_with_path().await?,
                credential_id,
            )
        } else {
            Err(login_error(res).await)
        }
    }

    pub async fn register(
        &self,
        email: &str,
        device_id: &str,
        apikey: &crate::locked::ApiKey,
    ) -> Result<()> {
        let connect_req = ConnectTokenReq {
            auth: ConnectTokenAuth::ClientCredentials(
                ConnectTokenClientCredentials {
                    username: email.to_string(),
                    client_secret: apikey_str(apikey.client_secret())?,
                },
            ),
            grant_type: "client_credentials".to_string(),
            scope: "api".to_string(),
            client_id: apikey_str(apikey.client_id())?,
            device_type: u32::from(DEVICE_TYPE),
            device_identifier: device_id.to_string(),
            device_name: "rbw".to_string(),
            device_push_token: String::new(),
            two_factor_token: None,
            two_factor_provider: None,
        };
        let client = self.reqwest_client()?;
        let res = client
            .post(self.identity_url("/connect/token"))
            .form(&connect_req)
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        if res.status() == reqwest::StatusCode::OK {
            Ok(())
        } else {
            Err(login_error(res).await)
        }
    }

    pub async fn login(
        &self,
        email: &str,
        sso_id: Option<&str>,
        device_id: &str,
        password_hash: &crate::locked::PasswordHash,
        two_factor_token: Option<&str>,
        two_factor_provider: Option<TwoFactorProviderType>,
    ) -> Result<(String, String, String)> {
        let connect_req = match sso_id {
            Some(sso_id) => {
                let (sso_code, sso_code_verifier, callback_url) =
                    self.obtain_sso_code(sso_id).await?;

                ConnectTokenReq {
                    auth: ConnectTokenAuth::AuthCode(ConnectTokenAuthCode {
                        code: sso_code,
                        code_verifier: sso_code_verifier,
                        redirect_uri: callback_url,
                    }),
                    grant_type: "authorization_code".to_string(),
                    scope: "api offline_access".to_string(),
                    client_id: "cli".to_string(),
                    device_type: u32::from(DEVICE_TYPE),
                    device_identifier: device_id.to_string(),
                    device_name: "rbw".to_string(),
                    device_push_token: String::new(),
                    two_factor_token: two_factor_token
                        .map(std::string::ToString::to_string),
                    two_factor_provider: two_factor_provider
                        .map(|ty| ty as u32),
                }
            }
            None => ConnectTokenReq {
                auth: ConnectTokenAuth::Password(ConnectTokenPassword {
                    username: email.to_string(),
                    password: crate::base64::encode(password_hash.hash()),
                }),

                grant_type: "password".to_string(),
                scope: "api offline_access".to_string(),
                client_id: "cli".to_string(),
                device_type: 8,
                device_identifier: device_id.to_string(),
                device_name: "rbw".to_string(),
                device_push_token: String::new(),
                two_factor_token: two_factor_token
                    .map(std::string::ToString::to_string),
                two_factor_provider: two_factor_provider.map(|ty| ty as u32),
            },
        };

        let client = self.reqwest_client()?;
        let res = client
            .post(self.identity_url("/connect/token"))
            .form(&connect_req)
            .header(
                "auth-email",
                crate::base64::encode_url_safe_no_pad(email),
            )
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;

        if res.status() == reqwest::StatusCode::OK {
            let connect_res: ConnectTokenRes = res.json_with_path().await?;
            connect_res.into_parts()
        } else {
            Err(login_error(res).await)
        }
    }

    pub async fn send_email_login(
        &self,
        email: &str,
        device_id: &str,
        sso_email_2fa_session_token: &str,
    ) -> Result<()> {
        let send_email_login_req = SendEmailLoginReq {
            email: email.to_string(),
            device_identifier: device_id.to_string(),
            sso_email_2fa_session_token: sso_email_2fa_session_token
                .to_string(),
        };

        let client = self.reqwest_client()?;
        let res = client
            .post(self.api_url("/two-factor/send-email-login"))
            .json(&send_email_login_req)
            .header(
                "auth-email",
                crate::base64::encode_url_safe_no_pad(email),
            )
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;

        if res.status() == reqwest::StatusCode::OK {
            Ok(())
        } else {
            let code = res.status().as_u16();
            log::warn!("{code}: {:?}", res.text().await);
            Err(Error::RequestFailed { status: code })
        }
    }

    async fn obtain_sso_code(
        &self,
        sso_id: &str,
    ) -> Result<(String, String, String)> {
        let state =
            rand::distr::Alphanumeric.sample_string(&mut rand::rng(), 64);
        let sso_code_verifier =
            rand::distr::Alphanumeric.sample_string(&mut rand::rng(), 64);

        let mut hasher = sha2::Sha256::new();
        hasher.update(sso_code_verifier.clone());
        let code_challenge =
            crate::base64::encode_url_safe_no_pad(hasher.finalize());

        let listener = bind_free_port(8065, 8070).await?;
        let port = listener
            .local_addr()
            .map_err(|e| Error::CreateSSOCallbackServer { err: e })?
            .port();

        let callback_server =
            start_sso_callback_server(listener, state.as_str());

        let callback_url =
            "http://localhost:".to_string() + port.to_string().as_str();

        // open::that may wait for the browser and block the callback
        open::that_detached(
            self.ui_url.clone()
                + "/#/sso?clientId="
                + "cli"
                + "&redirectUri="
                + percent_encoding::utf8_percent_encode(
                    &callback_url,
                    percent_encoding::NON_ALPHANUMERIC,
                )
                .to_string()
                .as_str()
                + "&state="
                + state.as_str()
                + "&codeChallenge="
                + code_challenge.as_str()
                + "&identifier="
                + percent_encoding::utf8_percent_encode(
                    sso_id,
                    percent_encoding::NON_ALPHANUMERIC,
                )
                .to_string()
                .as_str(),
        )
        .map_err(|e| Error::FailedToOpenWebBrowser { err: e })?;
        // TODO: probably it'd be better to display the URL in the console if the automatic
        // open operation fails, instead of failing the whole process? E.g. docker container
        // case

        let sso_code = tokio::time::timeout(
            std::time::Duration::from_secs(300),
            callback_server,
        )
        .await
        .map_err(|_| Error::SsoCallbackTimeout)??;

        Ok((sso_code, sso_code_verifier, callback_url))
    }

    pub async fn sync(&self, access_token: &str) -> Result<SyncData> {
        let client = self.reqwest_client()?;
        let res = client
            .get(self.api_url("/sync"))
            .header("Authorization", format!("Bearer {access_token}"))
            // This is necessary for vaultwarden to include the ssh keys in the response
            .header("Bitwarden-Client-Version", "2024.12.0")
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let sync_res: SyncRes = res.json_with_path().await?;
                let folders = sync_res.folders.clone();
                let ciphers = sync_res
                    .ciphers
                    .iter()
                    .filter_map(|cipher| cipher.to_entry(&folders))
                    .collect();
                let org_keys = sync_res
                    .profile
                    .organizations
                    .iter()
                    .map(|org| (org.id.clone(), org.key.clone()))
                    .collect();
                let (prf_options, kdf) = match sync_res.user_decryption {
                    Some(d) => (d.web_authn_prf_options, d.kdf),
                    None => (None, None),
                };
                Ok(SyncData {
                    protected_key: sync_res.profile.key,
                    protected_private_key: sync_res.profile.private_key,
                    protected_org_keys: org_keys,
                    entries: ciphers,
                    prf_options: prf_options.unwrap_or_default(),
                    kdf,
                })
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(Error::RequestFailed {
                status: res.status().as_u16(),
            }),
        }
    }

    pub fn add(
        &self,
        access_token: &str,
        name: &str,
        data: &crate::db::EntryData,
        fields: &[crate::db::Field],
        notes: Option<&str>,
        folder_id: Option<&str>,
    ) -> Result<Option<String>> {
        let req = add_request(
            name,
            data,
            fields,
            notes,
            folder_id,
            access_token_user_id(access_token),
        )?;
        let client = self.blocking_client()?;
        let res = client
            .post(self.api_url("/ciphers"))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            // the item exists either way, so an unreadable body is not an error
            reqwest::StatusCode::OK => {
                Ok(res.text().ok().and_then(|b| added_id(&b)))
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(request_failed(res)),
        }
    }

    // the cipher as the server currently has it, as raw json, so that it
    // can be modified and sent back without losing anything rbw doesn't know
    // about
    pub fn get_cipher(
        &self,
        access_token: &str,
        id: &str,
    ) -> Result<serde_json::Value> {
        let client = self.blocking_client()?;
        let res = client
            .get(self.api_url(&format!("/ciphers/{id}")))
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => res.json_with_path(),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(request_failed(res)),
        }
    }

    pub fn update_cipher(
        &self,
        access_token: &str,
        id: &str,
        cipher: &serde_json::Value,
    ) -> Result<()> {
        let mut cipher = cipher.clone();
        if let Some(user_id) = access_token_user_id(access_token) {
            cipher["encryptedFor"] = serde_json::Value::String(user_id);
        }
        let client = self.blocking_client()?;
        let res = client
            .put(self.api_url(&format!("/ciphers/{id}")))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&cipher)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(request_failed(res)),
        }
    }

    pub fn remove(&self, access_token: &str, id: &str) -> Result<()> {
        let client = self.blocking_client()?;
        let res = client
            .put(self.api_url(&format!("/ciphers/{id}/delete")))
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => Ok(()),
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(request_failed(res)),
        }
    }

    pub fn folders(
        &self,
        access_token: &str,
    ) -> Result<Vec<(String, String)>> {
        let client = self.blocking_client()?;
        let res = client
            .get(self.api_url("/folders"))
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let folders_res: FoldersRes = res.json_with_path()?;
                Ok(folders_res
                    .data
                    .iter()
                    .map(|folder| (folder.id.clone(), folder.name.clone()))
                    .collect())
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(request_failed(res)),
        }
    }

    pub fn create_folder(
        &self,
        access_token: &str,
        name: &str,
    ) -> Result<String> {
        let req = FoldersPostReq {
            name: name.to_string(),
        };
        let client = self.blocking_client()?;
        let res = client
            .post(self.api_url("/folders"))
            .header("Authorization", format!("Bearer {access_token}"))
            .json(&req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let folders_res: FoldersResData = res.json_with_path()?;
                Ok(folders_res.id)
            }
            reqwest::StatusCode::UNAUTHORIZED => {
                Err(Error::RequestUnauthorized)
            }
            _ => Err(request_failed(res)),
        }
    }

    pub fn exchange_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<(String, Option<String>)> {
        let connect_req = ConnectRefreshTokenReq {
            grant_type: "refresh_token".to_string(),
            client_id: "cli".to_string(),
            refresh_token: refresh_token.to_string(),
        };
        let client = self.blocking_client()?;
        let res = client
            .post(self.identity_url("/connect/token"))
            .form(&connect_req)
            .send()
            .map_err(|source| Error::Reqwest { source })?;
        if !res.status().is_success() {
            return Err(classify_refresh_error(
                res.status().as_u16(),
                res.text(),
            ));
        }
        let connect_res: ConnectRefreshTokenRes = res.json_with_path()?;
        Ok((connect_res.access_token, connect_res.refresh_token))
    }

    pub async fn exchange_refresh_token_async(
        &self,
        refresh_token: &str,
    ) -> Result<(String, Option<String>)> {
        let connect_req = ConnectRefreshTokenReq {
            grant_type: "refresh_token".to_string(),
            client_id: "cli".to_string(),
            refresh_token: refresh_token.to_string(),
        };
        let client = self.reqwest_client()?;
        let res = client
            .post(self.identity_url("/connect/token"))
            .form(&connect_req)
            .send()
            .await
            .map_err(|source| Error::Reqwest { source })?;
        if !res.status().is_success() {
            let code = res.status().as_u16();
            return Err(classify_refresh_error(code, res.text().await));
        }
        let connect_res: ConnectRefreshTokenRes =
            res.json_with_path().await?;
        Ok((connect_res.access_token, connect_res.refresh_token))
    }

    fn api_url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    fn identity_url(&self, path: &str) -> String {
        format!("{}{}", self.identity_url, path)
    }
}

// no source error: its Display would include the secret's bytes
fn apikey_str(bytes: &[u8]) -> Result<String> {
    String::from_utf8(bytes.to_vec()).map_err(|_| Error::IncorrectApiKey)
}

async fn bind_free_port(
    bottom: u16,
    top: u16,
) -> Result<tokio::net::TcpListener> {
    for port in bottom..=top {
        if let Ok(listener) =
            tokio::net::TcpListener::bind(("127.0.0.1", port)).await
        {
            return Ok(listener);
        }
    }

    Err(Error::FailedToFindFreePort {
        range: format!("{bottom}-{top}"),
    })
}

const SSO_MAX_REQUEST: usize = 64 * 1024;
const SSO_READ_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(5);

/// Reads the request head; `None` if it times out, overflows or is not a
/// `GET /?...` (browsers open idle spare sockets and fetch `/favicon.ico`).
async fn read_sso_request(
    conn: &mut tokio::net::TcpStream,
) -> Option<std::collections::HashMap<String, String>> {
    use tokio::io::AsyncReadExt as _;

    let mut buf = Vec::new();
    let read = async {
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            if buf.len() > SSO_MAX_REQUEST {
                return false;
            }
            if !matches!(conn.read_buf(&mut buf).await, Ok(n) if n > 0) {
                return false;
            }
        }
        true
    };
    if !tokio::time::timeout(SSO_READ_TIMEOUT, read).await.ok()? {
        return None;
    }
    let line = buf.split(|&b| b == b'\n').next()?;
    let line = std::str::from_utf8(line).ok()?;
    let target = line.strip_prefix("GET /?")?.split(' ').next()?;
    Some(
        url::form_urlencoded::parse(target.as_bytes())
            .into_owned()
            .collect(),
    )
}

async fn start_sso_callback_server(
    listener: tokio::net::TcpListener,
    state: &str,
) -> Result<String> {
    use tokio::io::AsyncWriteExt as _;

    loop {
        let mut conn = match listener.accept().await {
            Ok((conn, _)) => conn,
            Err(e) => {
                log::warn!("failed to accept SSO callback connection: {e}");
                // without a pause, EMFILE would spin this loop
                tokio::time::sleep(std::time::Duration::from_millis(100))
                    .await;
                continue;
            }
        };
        let Some(params) = read_sso_request(&mut conn).await else {
            continue;
        };
        let result = sso_query_code(&params, state);
        let (status, title, heading) = if result.is_ok() {
            ("200 OK", "Success", "Successfully authenticated with rbw")
        } else {
            (
                "400 Bad Request",
                "Failed",
                "Something went wrong logging into the rbw",
            )
        };
        let body = format!(
            "<html><head><title>{title} | rbw</title></head><body> \
             <h1>{heading}</h1> \
             <p>You may now close this tab and return to the terminal.</p> \
             </body></html>"
        );
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        // the browser reply is best effort; the code is already in hand
        let _ = conn.write_all(resp.as_bytes()).await;
        let _ = conn.shutdown().await;
        // a stray request must not end the wait for the real callback
        if result.is_ok() {
            return result;
        }
    }
}

fn sso_query_code(
    params: &std::collections::HashMap<String, String>,
    state: &str,
) -> Result<String> {
    let sso_code =
        params
            .get("code")
            .ok_or(Error::FailedToProcessSSOCallback {
                msg: "Could not obtain code from the URL".to_string(),
            })?;

    let received_state =
        params
            .get("state")
            .ok_or(Error::FailedToProcessSSOCallback {
                msg: "Could not obtain state from the URL".to_string(),
            })?;

    if received_state.split("_identifier=").next().unwrap() != state {
        return Err(Error::FailedToProcessSSOCallback {
            msg: "SSO callback state does not match".to_string(),
        });
    }

    Ok(sso_code.clone())
}

// includes the message from the response body if there is one, since that
// is often more useful than the status (e.g. when an update is rejected
// because the cipher was changed elsewhere in the meantime)
fn request_failed(res: reqwest::blocking::Response) -> Error {
    let status = res.status().as_u16();
    let message = res
        .text()
        .ok()
        .and_then(|body| {
            serde_json::from_str::<serde_json::Value>(&body).ok()
        })
        .and_then(|json| {
            ["message", "Message"]
                .iter()
                .find_map(|key| json.get(*key)?.as_str().map(str::to_string))
        });
    message.map_or(Error::RequestFailed { status }, |message| {
        Error::RequestFailedWithMessage { status, message }
    })
}

// the id of the user that an access token was issued to. vaultwarden 1.37
// requires it as encryptedFor when creating or updating ciphers, to make sure
// they were encrypted with the right user's keys. the token is only decoded
// here, not verified, since it is only used to fill in this field.
fn access_token_user_id(access_token: &str) -> Option<String> {
    access_token_claim(access_token, "sub")
}

pub fn access_token_email(access_token: &str) -> Option<String> {
    access_token_claim(access_token, "email")
}

fn access_token_claim(access_token: &str, name: &str) -> Option<String> {
    let payload = access_token.split('.').nth(1)?;
    let payload = crate::base64::decode_url_safe_no_pad(payload).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&payload).ok()?;
    claims.get(name)?.as_str().map(str::to_string)
}

fn webauthn_token_req(
    device_id: &str,
    token: &str,
    device_response: &str,
) -> ConnectTokenReq {
    ConnectTokenReq {
        auth: ConnectTokenAuth::Webauthn(ConnectTokenWebauthn {
            token: Redacted(token.to_string()),
            device_response: Redacted(device_response.to_string()),
        }),
        grant_type: "webauthn".to_string(),
        scope: "api offline_access".to_string(),
        client_id: "cli".to_string(),
        device_type: u32::from(DEVICE_TYPE),
        device_identifier: device_id.to_string(),
        device_name: "rbw".to_string(),
        device_push_token: String::new(),
        two_factor_token: None,
        two_factor_provider: None,
    }
}

// unlike during login, invalid_grant is unambiguous here: no password or
// second factor is involved, so the server can only be rejecting the refresh
// token itself, and it will never become valid again
fn classify_refresh_error(
    code: u16,
    body: std::result::Result<String, reqwest::Error>,
) -> Error {
    let Ok(body) = body else {
        return Error::RequestFailed { status: code };
    };
    match body.clone().json_with_path::<ConnectErrorRes>() {
        Ok(json) if json.error == "invalid_grant" => {
            Error::RefreshTokenInvalid
        }
        Ok(json) => classify_login_error(&json, code),
        Err(e) => {
            log::warn!("{e}: {body}");
            Error::RequestFailed { status: code }
        }
    }
}

async fn login_error(res: reqwest::Response) -> Error {
    let code = res.status().as_u16();
    match res.text().await {
        Ok(body) => match body.clone().json_with_path() {
            Ok(json) => classify_login_error(&json, code),
            Err(e) => {
                log::warn!("{e}: {body}");
                Error::RequestFailed { status: code }
            }
        },
        Err(e) => {
            log::warn!("failed to read response body: {e}");
            Error::RequestFailed { status: code }
        }
    }
}

fn classify_login_error(error_res: &ConnectErrorRes, code: u16) -> Error {
    let error_desc = error_res.error_description.clone();
    let error_desc = error_desc.as_deref();
    match error_res.error.as_str() {
        "invalid_grant" => match error_desc {
            Some("invalid_username_or_password") => {
                if let Some(error_model) = error_res.error_model.as_ref() {
                    let message = error_model.message.as_str().to_string();
                    return Error::IncorrectPassword { message };
                }
            }
            Some("Two factor required.") => {
                if let Some(providers) = error_res.provider_types() {
                    return Error::TwoFactorRequired {
                        providers,
                        webauthn: error_res
                            .two_factor_providers2
                            .as_ref()
                            .and_then(|providers| providers.0.get("7"))
                            .filter(|value| !value.is_null())
                            .cloned()
                            .map(Redacted),
                        sso_email_2fa_session_token: error_res
                            .sso_email_2fa_session_token
                            .clone(),
                    };
                }
            }
            Some("Captcha required.") => {
                return Error::RegistrationRequired;
            }
            _ => {}
        },
        "invalid_client" => {
            return Error::IncorrectApiKey;
        }
        // bitwarden_rs returns an empty error and error_description for
        // this case, for some reason
        "" if error_desc.is_none() || error_desc == Some("") => {
            if let Some(error_model) = error_res.error_model.as_ref() {
                let message = error_model.message.as_str().to_string();
                match message.as_str() {
                    "Username or password is incorrect. Try again"
                    | "TOTP code is not a number" => {
                        return Error::IncorrectPassword { message };
                    }
                    s => {
                        if s.starts_with("Invalid TOTP code! Server time: ") {
                            return Error::IncorrectPassword { message };
                        }
                    }
                }
            }
        }
        _ => {}
    }

    log::warn!("unexpected error received during login: {error_res:?}");
    if let Some(error_model) = error_res.error_model.as_ref() {
        return Error::RequestFailedWithMessage {
            status: code,
            message: error_model.message.clone(),
        };
    }
    Error::RequestFailed { status: code }
}

#[cfg(test)]
mod test {
    use super::*;
    use base64::Engine as _;

    fn login_data() -> crate::db::EntryData {
        crate::db::EntryData::Login {
            username: Some("u".into()),
            password: Some("p".into()),
            totp: None,
            uris: vec![],
        }
    }

    #[test]
    fn test_add_request_login_with_fields() {
        let fields = [
            crate::db::Field {
                ty: Some(FieldType::Text),
                name: Some("n1".into()),
                value: Some("v1".into()),
            },
            crate::db::Field {
                ty: Some(FieldType::Boolean),
                name: Some("n2".into()),
                value: Some("true".into()),
            },
        ];
        let req = add_request("nm", &login_data(), &fields, None, None, None)
            .unwrap();
        let v = serde_json::to_value(req).unwrap();
        assert_eq!(v["type"], 1);
        assert!(v["login"].is_object());
        assert_eq!(
            v["fields"],
            serde_json::json!([
                {"Type":0,"Name":"n1","Value":"v1"},
                {"Type":2,"Name":"n2","Value":"true"},
            ])
        );
        assert!(v.get("secureNote").is_none());
    }

    #[test]
    fn test_add_request_secure_note() {
        let req = add_request(
            "nm",
            &crate::db::EntryData::SecureNote,
            &[],
            Some("body"),
            None,
            None,
        )
        .unwrap();
        let v = serde_json::to_value(req).unwrap();
        assert_eq!(v["type"], 2);
        assert_eq!(v["secureNote"], serde_json::json!({"type": 0}));
        assert!(v.get("fields").is_none());
        assert!(v["login"].is_null());
    }

    #[test]
    fn test_add_request_unsupported() {
        for data in [
            crate::db::EntryData::Card {
                cardholder_name: None,
                number: None,
                brand: None,
                exp_month: None,
                exp_year: None,
                code: None,
            },
            crate::db::EntryData::Identity {
                title: None,
                first_name: None,
                middle_name: None,
                last_name: None,
                company: None,
                address1: None,
                address2: None,
                address3: None,
                city: None,
                state: None,
                postal_code: None,
                country: None,
                phone: None,
                email: None,
                ssn: None,
                license_number: None,
                passport_number: None,
                username: None,
            },
            crate::db::EntryData::SshKey {
                private_key: None,
                public_key: None,
                fingerprint: None,
            },
        ] {
            assert!(matches!(
                add_request("n", &data, &[], None, None, None),
                Err(Error::UnsupportedEntryType)
            ));
        }
    }

    #[test]
    fn test_added_id() {
        assert_eq!(added_id(r#"{"id":"x"}"#).as_deref(), Some("x"));
        assert_eq!(added_id(r#"{"Id":"y"}"#).as_deref(), Some("y"));
        for body in ["{}", "", "not json", "[1]"] {
            assert_eq!(added_id(body), None);
        }
    }

    fn two_factor(
        body: serde_json::Value,
    ) -> (
        Vec<TwoFactorProviderType>,
        Option<Redacted<serde_json::Value>>,
    ) {
        let mut body = body;
        body["error"] = "invalid_grant".into();
        body["error_description"] = "Two factor required.".into();
        let res: ConnectErrorRes = serde_json::from_value(body).unwrap();
        let Error::TwoFactorRequired {
            providers,
            webauthn,
            ..
        } = classify_login_error(&res, 400)
        else {
            panic!("expected two-factor challenge");
        };
        (providers, webauthn)
    }

    #[test]
    fn two_factor_keeps_webauthn_challenge() {
        let challenge = serde_json::json!({"challenge": "AQID", "rpId": "vault.example.com"});
        let (providers, webauthn) = two_factor(serde_json::json!({
            "TwoFactorProviders": ["7", "0"],
            "TwoFactorProviders2": {"7": challenge, "0": null},
        }));
        assert_eq!(
            providers,
            [
                TwoFactorProviderType::WebAuthn,
                TwoFactorProviderType::Authenticator
            ]
        );
        assert_eq!(webauthn.unwrap().0, challenge);
    }

    #[test]
    fn two_factor_keeps_sso_email_session_token() {
        for key in ["SsoEmail2faSessionToken", "ssoEmail2faSessionToken"] {
            let mut body = serde_json::json!({
                "error": "invalid_grant",
                "error_description": "Two factor required.",
                "TwoFactorProviders": ["1"],
            });
            body[key] = "sso-session".into();
            let res: ConnectErrorRes = serde_json::from_value(body).unwrap();
            let Error::TwoFactorRequired {
                sso_email_2fa_session_token,
                ..
            } = classify_login_error(&res, 400)
            else {
                panic!("expected two-factor challenge");
            };
            assert_eq!(
                sso_email_2fa_session_token.map(|t| t.0).as_deref(),
                Some("sso-session")
            );
        }
    }

    #[test]
    fn two_factor_camel_case_without_legacy_list() {
        let (providers, webauthn) = two_factor(serde_json::json!({
            "twoFactorProviders2": {"7": {"challenge": "AQID"}, "0": null, "99": null},
        }));
        assert_eq!(
            providers,
            [
                TwoFactorProviderType::Authenticator,
                TwoFactorProviderType::WebAuthn
            ]
        );
        assert!(webauthn.is_some());
    }

    #[test]
    fn two_factor_legacy_list_only() {
        let (providers, webauthn) =
            two_factor(serde_json::json!({"TwoFactorProviders": [0, 1, 3]}));
        assert_eq!(
            providers,
            [
                TwoFactorProviderType::Authenticator,
                TwoFactorProviderType::Email,
                TwoFactorProviderType::Yubikey
            ]
        );
        assert!(webauthn.is_none());
    }

    #[test]
    fn two_factor_debug_hides_challenge() {
        let mut body = serde_json::json!({
            "error": "invalid_grant",
            "error_description": "Two factor required.",
            "TwoFactorProviders": ["7"],
            "TwoFactorProviders2": {"7": {"challenge": "AQID"}},
        });
        let res: ConnectErrorRes =
            serde_json::from_value(body.take()).unwrap();
        assert!(!format!("{res:?}").contains("AQID"));
        let err = classify_login_error(&res, 400);
        assert!(!format!("{err:?}").contains("AQID"));
    }

    #[test]
    fn test_login_error_unknown_message() {
        let res: ConnectErrorRes =
            serde_json::from_value(serde_json::json!({
                "error": "invalid_grant",
                "ErrorModel": {"Message": "new device verification required"},
            }))
            .unwrap();
        let Error::RequestFailedWithMessage { status, message } =
            classify_login_error(&res, 400)
        else {
            panic!("expected message error");
        };
        assert_eq!(status, 400);
        assert_eq!(message, "new device verification required");
    }

    #[test]
    fn test_two_factor_unknown_id() {
        let (providers, _) =
            two_factor(serde_json::json!({"TwoFactorProviders": ["0", "8"]}));
        assert_eq!(providers, [TwoFactorProviderType::Authenticator]);
        let (providers, _) = two_factor(serde_json::json!({
            "TwoFactorProviders": ["8"],
            "TwoFactorProviders2": {"0": null},
        }));
        assert_eq!(providers, [TwoFactorProviderType::Authenticator]);
    }

    #[test]
    fn test_token_without_key() {
        let res: ConnectTokenRes =
            serde_json::from_value(serde_json::json!({
                "access_token": "a",
                "refresh_token": "r",
            }))
            .unwrap();
        assert!(matches!(res.into_parts(), Err(Error::NoMasterPassword)));
        let res: ConnectTokenRes =
            serde_json::from_value(serde_json::json!({
                "access_token": "a",
                "refresh_token": "r",
                "Key": "k",
            }))
            .unwrap();
        assert_eq!(
            res.into_parts().unwrap(),
            ("a".into(), "r".into(), "k".into())
        );
    }

    // rustls panics here, not at compile time, if no crypto provider (or
    // more than one, without a default) is linked in
    #[test]
    fn test_tls_clients_build() {
        reqwest::Client::builder().build().unwrap();
        reqwest::blocking::Client::builder().build().unwrap();
    }

    #[test]
    fn test_access_token_user_id() {
        let enc = |s: &str| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s)
        };
        let token = |claims: &str| {
            format!("{}.{}.signature", enc(r#"{"alg":"RS256"}"#), enc(claims))
        };
        assert_eq!(
            access_token_user_id(&token(
                r#"{"sub":"4f5e1b2c-0000-4000-8000-000000000000","exp":1}"#
            ))
            .as_deref(),
            Some("4f5e1b2c-0000-4000-8000-000000000000")
        );
        assert_eq!(access_token_user_id(&token(r#"{"exp":1}"#)), None);
        assert_eq!(access_token_user_id("not a jwt"), None);
    }

    // a secure note as the cloud sends it in /sync, with `extra` spliced in
    fn sync_cipher(extra: &str) -> SyncResCipher {
        serde_json::from_str(&format!(
            r#"{{"id":"0b6a4a4e-0000-4000-8000-000000000000","name":"2.a|b|c","secureNote":{{"type":0}},"reprompt":0{extra}}}"#
        ))
        .unwrap()
    }

    #[test]
    fn test_sync_skips_unparsable_cipher() {
        let res: SyncRes = serde_json::from_str(
            r#"{"ciphers":[
            {"id":"a","login":{"uris":[]},"reprompt":0},
            {"Id":"b","name":"2.a|b|c","login":{"uris":[]},"reprompt":0}],
            "folders":[],"profile":{"key":"k","privateKey":"p","organizations":[]}}"#,
        )
        .unwrap();
        assert_eq!(res.ciphers.len(), 1);
        assert_eq!(res.ciphers[0].id, "b");
    }

    #[test]
    fn sync_keeps_items_with_unknown_numbers() {
        let item = |id: &str, rest: &str| {
            format!(r#"{{"id":"{id}","name":"2.a|b|c"{rest}}}"#)
        };
        let login = |id: &str, uri: &str| {
            item(id, &format!(r#","login":{{"uris":[{uri}]}}"#))
        };
        let note = |id: &str, rest: &str| {
            item(id, &format!(r#","secureNote":{{"type":0}}{rest}"#))
        };
        let items = [
            login("m6", r#"{"uri":"u","match":6}"#),
            login("mnone", r#"{"uri":"u"}"#),
            login("mnull", r#"{"uri":"u","match":null}"#),
            login("m1", r#"{"uri":"u","match":1}"#),
            note("r8", r#","reprompt":8"#),
            note("rstr", r#","reprompt":"1""#),
            note("rstr0", r#","reprompt":"0""#),
            note("rmissing", ""),
            note("rnull", r#","reprompt":null"#),
            note("r0", r#","reprompt":0"#),
            note("f9", r#","fields":[{"type":9,"name":"n"}]"#),
            note("fmissing", r#","fields":[{"name":"n"}]"#),
            note("fnull", r#","fields":[{"type":null,"name":"n"}]"#),
            note("f3", r#","fields":[{"type":3,"linkedId":0}]"#),
        ]
        .join(",");
        let res: SyncRes = serde_json::from_str(&format!(
            r#"{{"ciphers":[{items}],"folders":[],"profile":{{"key":"k","privateKey":"p","organizations":[]}}}}"#
        ))
        .unwrap();
        let get = |id: &str| res.ciphers.iter().find(|c| c.id == id).unwrap();
        let m = |id: &str| {
            get(id).login.as_ref().unwrap().uris.as_ref().unwrap()[0]
                .match_type
        };
        assert_eq!(res.ciphers.len(), 14);
        assert_eq!(m("m6"), None);
        assert_eq!(m("mnone"), None);
        assert_eq!(m("mnull"), None);
        assert_eq!(m("m1"), Some(UriMatchType::Host));
        for id in ["r8", "rstr", "rstr0"] {
            assert_eq!(
                get(id).reprompt,
                CipherRepromptType::Password,
                "{id}"
            );
        }
        for id in ["rmissing", "rnull", "r0"] {
            assert_eq!(get(id).reprompt, CipherRepromptType::None, "{id}");
        }
        let ty = |id: &str| get(id).fields.as_ref().unwrap()[0].ty;
        assert_eq!(ty("f9"), Some(FieldType::Hidden));
        assert_eq!(ty("fmissing"), None);
        assert_eq!(ty("fnull"), None);
        assert_eq!(ty("f3"), Some(FieldType::Linked));
    }

    fn sync_res(extra: &str) -> SyncRes {
        serde_json::from_str(&format!(
            r#"{{"ciphers":[],"folders":[],"profile":{{"key":"k","privateKey":"p","organizations":[]}}{extra}}}"#
        ))
        .unwrap()
    }

    fn sync_res_prf(user_decryption: &str) -> Vec<crate::db::PrfOption> {
        sync_res(user_decryption)
            .user_decryption
            .and_then(|d| d.web_authn_prf_options)
            .unwrap_or_default()
    }

    fn sync_res_kdf(extra: &str) -> Option<KdfSettings> {
        sync_res(extra).user_decryption.and_then(|d| d.kdf)
    }

    #[test]
    fn sync_kdf_settings() {
        let argon = KdfSettings {
            kdf: KdfType::Argon2id,
            iterations: 4,
            memory: Some(64),
            parallelism: Some(3),
        };
        for json in [
            r#","userDecryption":{"masterPasswordUnlock":{"kdf":{"kdfType":1,"iterations":4,"memory":64,"parallelism":3},"salt":"s"}}"#,
            r#","UserDecryption":{"MasterPasswordUnlock":{"Kdf":{"KdfType":1,"Iterations":4,"Memory":64,"Parallelism":3},"Salt":"s"}}"#,
        ] {
            assert_eq!(sync_res_kdf(json), Some(argon), "{json}");
        }
        let pbkdf2 = r#","userDecryption":{"masterPasswordUnlock":{"kdf":{"kdfType":0,"iterations":700000,"memory":null}}}"#;
        assert_eq!(
            sync_res_kdf(pbkdf2),
            Some(KdfSettings {
                kdf: KdfType::Pbkdf2,
                iterations: 700_000,
                memory: None,
                parallelism: None,
            })
        );
        // the rest of the reply still parses, so these only keep the old values
        for json in [
            "",
            r#","userDecryption":null"#,
            r#","userDecryption":{}"#,
            r#","userDecryption":{"masterPasswordUnlock":null}"#,
            r#","userDecryption":{"masterPasswordUnlock":{}}"#,
            r#","userDecryption":{"masterPasswordUnlock":{"kdf":null}}"#,
            r#","userDecryption":{"masterPasswordUnlock":{"kdf":{"kdfType":9,"iterations":1}}}"#,
            r#","userDecryption":{"masterPasswordUnlock":{"kdf":{"kdfType":0,"iterations":-1}}}"#,
            r#","userDecryption":{"masterPasswordUnlock":{"kdf":{"kdfType":0,"iterations":"x"}}}"#,
            r#","userDecryption":{"masterPasswordUnlock":{"kdf":{"kdfType":0,"iterations":99999999999}}}"#,
            r#","userDecryption":{"masterPasswordUnlock":"x"}"#,
        ] {
            assert_eq!(sync_res_kdf(json), None, "{json}");
        }
    }

    fn expected_prf() -> Vec<crate::db::PrfOption> {
        vec![crate::db::PrfOption {
            credential_id: "AQID".to_string(),
            encrypted_private_key: "2.a|b|c".to_string(),
            encrypted_user_key: "4.d".to_string(),
        }]
    }

    #[test]
    fn sync_prf_options_pascal() {
        let got = sync_res_prf(
            r#","UserDecryption":{"WebAuthnPrfOptions":[{"CredentialId":"AQID","EncryptedPrivateKey":"2.a|b|c","EncryptedUserKey":"4.d"}]}"#,
        );
        assert_eq!(got, expected_prf());
    }

    #[test]
    fn sync_prf_options_camel() {
        let got = sync_res_prf(
            r#","userDecryption":{"webAuthnPrfOptions":[{"credentialId":"AQID","encryptedPrivateKey":"2.a|b|c","encryptedUserKey":"4.d"}]}"#,
        );
        assert_eq!(got, expected_prf());
    }

    #[test]
    fn sync_prf_options_absent() {
        let none: Vec<crate::db::PrfOption> = vec![];
        assert_eq!(sync_res_prf(""), none);
        assert_eq!(sync_res_prf(r#","UserDecryption":{}"#), none);
        assert_eq!(
            sync_res_prf(r#","UserDecryption":{"WebAuthnPrfOptions":null}"#),
            none
        );
        assert_eq!(
            sync_res_prf(r#","UserDecryption":{"WebAuthnPrfOptions":[]}"#),
            none
        );
    }

    #[test]
    fn sync_prf_options_skips_malformed() {
        let got = sync_res_prf(
            r#","UserDecryption":{"WebAuthnPrfOptions":[{"CredentialId":"AQID","EncryptedPrivateKey":"2.a|b|c","EncryptedUserKey":"4.d"},{"CredentialId":"x","EncryptedPrivateKey":"y"}]}"#,
        );
        assert_eq!(got, expected_prf());
    }

    #[test]
    fn webauthn_token_request_form() {
        let req = webauthn_token_req("dev", "tok", r#"{"a":1}"#);
        let built = reqwest::Client::new()
            .post("http://localhost/")
            .form(&req)
            .build()
            .unwrap();
        let form = String::from_utf8(
            built.body().unwrap().as_bytes().unwrap().to_vec(),
        )
        .unwrap();
        for want in [
            "grant_type=webauthn",
            "token=tok",
            "deviceResponse=%7B%22a%22%3A1%7D",
            "scope=api+offline_access",
            "client_id=cli",
            "deviceIdentifier=dev",
            "deviceName=rbw",
            "deviceType=",
        ] {
            assert!(form.contains(want), "{want} missing in {form}");
        }
        for bad in ["twoFactor", "username", "password"] {
            assert!(!form.contains(bad), "{bad} in {form}");
        }
    }

    #[test]
    fn webauthn_token_request_debug_hides_secrets() {
        let req = webauthn_token_req("dev", "sekrettok", "sekretresp");
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("sekrettok") && !dbg.contains("sekretresp"));
    }

    #[test]
    fn assertion_options_both_casings() {
        let a: AssertionOptionsRes = serde_json::from_str(
            r#"{"options":{"challenge":"c"},"token":"t"}"#,
        )
        .unwrap();
        let b: AssertionOptionsRes = serde_json::from_str(
            r#"{"Options":{"challenge":"c"},"Token":"t"}"#,
        )
        .unwrap();
        let (ao, at) = assertion_options_from_res(a);
        let (bo, bt) = assertion_options_from_res(b);
        assert_eq!(ao.0, bo.0);
        assert_eq!(ao.0["challenge"], "c");
        assert_eq!((at.0.as_str(), bt.0.as_str()), ("t", "t"));
    }

    fn webauthn_res(json: &str) -> Result<WebauthnLogin> {
        webauthn_login_from_res(serde_json::from_str(json).unwrap(), "AQID")
    }

    #[test]
    fn token_response_without_credential_id() {
        let json = |id: &str| {
            format!(
                r#"{{"access_token":"a","refresh_token":"r","Key":"2.k","UserDecryptionOptions":{{"WebAuthnPrfOption":{{"EncryptedPrivateKey":"2.a|b|c","EncryptedUserKey":"4.d"{id}}}}}}}"#
            )
        };
        let res = |id: &str| -> WebauthnTokenRes {
            serde_json::from_str(&json(id)).unwrap()
        };
        let l = webauthn_login_from_res(res(""), "abc").unwrap();
        assert_eq!(l.prf_option.unwrap().credential_id, "abc");
        let l =
            webauthn_login_from_res(res(r#","CredentialId":"wire""#), "abc")
                .unwrap();
        assert_eq!(l.prf_option.unwrap().credential_id, "wire");
    }

    #[test]
    fn webauthn_login_response_with_prf() {
        let pascal = webauthn_res(
            r#"{"access_token":"a","refresh_token":"r","Key":"2.k","UserDecryptionOptions":{"WebAuthnPrfOption":{"EncryptedPrivateKey":"2.a|b|c","EncryptedUserKey":"4.d","CredentialId":"AQID"}}}"#,
        )
        .unwrap();
        let camel = webauthn_res(
            r#"{"access_token":"a","refresh_token":"r","key":"2.k","userDecryptionOptions":{"webAuthnPrfOption":{"encryptedPrivateKey":"2.a|b|c","encryptedUserKey":"4.d","credentialId":"AQID"}}}"#,
        )
        .unwrap();
        for l in [pascal, camel] {
            assert_eq!(l.access_token, "a");
            assert_eq!(l.refresh_token, "r");
            assert_eq!(l.protected_key, "2.k");
            assert_eq!(l.prf_option, expected_prf().pop());
        }
    }

    #[test]
    fn webauthn_login_response_without_prf() {
        let l = webauthn_res(
            r#"{"access_token":"a","refresh_token":"r","Key":"2.k"}"#,
        )
        .unwrap();
        assert_eq!(l.prf_option, None);
    }

    #[test]
    fn webauthn_login_response_without_key() {
        let r = webauthn_res(r#"{"access_token":"a","refresh_token":"r"}"#);
        assert!(matches!(r, Err(Error::NoMasterPassword)));
    }

    #[test]
    fn access_token_email_claim() {
        let enc = |s: &str| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s)
        };
        let token = |c: &str| format!("h.{}.s", enc(c));
        assert_eq!(
            access_token_email(&token(r#"{"email":"a@b.c"}"#)).as_deref(),
            Some("a@b.c")
        );
        assert_eq!(access_token_email(&token(r#"{"sub":"x"}"#)), None);
        assert_eq!(access_token_email("not.a.jwt"), None);
    }

    #[test]
    fn test_archived_date_parsed() {
        let cipher = sync_cipher(r#","archivedDate":"2026-11-01T00:00:00Z""#);
        assert!(cipher.to_entry(&[]).unwrap().is_archived());
    }

    #[test]
    fn test_archived_date_null_or_absent_is_not_archived() {
        let cipher = sync_cipher(r#","archivedDate":null"#);
        assert!(!cipher.to_entry(&[]).unwrap().is_archived());
        let cipher = sync_cipher("");
        assert!(!cipher.to_entry(&[]).unwrap().is_archived());
    }

    #[test]
    fn test_revision_date_parsed() {
        let want = Some("2024-01-02T03:04:05.123Z".to_string());
        for json in [
            r#","RevisionDate":"2024-01-02T03:04:05.123Z""#,
            r#","revisionDate":"2024-01-02T03:04:05.123Z""#,
        ] {
            let entry = sync_cipher(json).to_entry(&[]).unwrap();
            assert_eq!(entry.revision_date, want);
        }
        for json in [r#","revisionDate":null"#, ""] {
            let entry = sync_cipher(json).to_entry(&[]).unwrap();
            assert_eq!(entry.revision_date, None);
        }
    }

    #[test]
    fn test_favorite_parsed() {
        let cipher = sync_cipher(r#","favorite":true"#);
        assert!(cipher.to_entry(&[]).unwrap().favorite);
    }

    #[test]
    fn test_favorite_absent_is_false() {
        assert!(!sync_cipher("").to_entry(&[]).unwrap().favorite);
    }

    #[test]
    fn test_trashed_and_archived_is_dropped() {
        let cipher = sync_cipher(
            r#","archivedDate":"2026-11-01T00:00:00Z","deletedDate":"2026-11-02T00:00:00Z""#,
        );
        assert!(cipher.to_entry(&[]).is_none());
    }

    async fn sso_roundtrip(
        requests: &[&str],
        state: &str,
    ) -> (Result<String>, String) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = state.to_string();
        let server = tokio::spawn(async move {
            start_sso_callback_server(listener, &state).await
        });
        let mut last = String::new();
        // keep idle sockets open until the server is done
        let mut held = vec![];
        for req in requests {
            let mut conn =
                tokio::net::TcpStream::connect(addr).await.unwrap();
            if req.is_empty() {
                held.push(conn);
                continue;
            }
            conn.write_all(req.as_bytes()).await.unwrap();
            if req.contains("code=") {
                let mut buf = String::new();
                conn.read_to_string(&mut buf).await.unwrap();
                last = buf;
            }
            held.push(conn);
        }
        let res = server.await.unwrap();
        drop(held);
        (res, last)
    }

    #[tokio::test]
    async fn test_sso_callback_ok() {
        let (res, resp) = sso_roundtrip(
            &["GET /?code=XYZ&state=abc_identifier=foo HTTP/1.1\r\nHost: x\r\n\r\n"],
            "abc",
        )
        .await;
        assert_eq!(res.unwrap(), "XYZ");
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    }

    #[tokio::test]
    async fn sso_callback_ignores_a_stray_request() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            start_sso_callback_server(listener, "abc").await
        });
        let mut bad = tokio::net::TcpStream::connect(addr).await.unwrap();
        bad.write_all(
            b"GET /?code=x&state=wrong HTTP/1.1\r\nHost: x\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            bad.read_to_string(&mut resp),
        )
        .await
        .expect("no reply to the stray request")
        .unwrap();
        assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
        let mut good = tokio::net::TcpStream::connect(addr).await.unwrap();
        good.write_all(
            b"GET /?code=good&state=abc_identifier=foo HTTP/1.1\r\nHost: x\r\n\r\n",
        )
        .await
        .unwrap();
        let res =
            tokio::time::timeout(std::time::Duration::from_secs(5), server)
                .await
                .expect("server kept waiting")
                .unwrap();
        assert_eq!(res.unwrap(), "good");
    }

    #[test]
    fn connect_error_debug_hides_sso_token() {
        let res: ConnectErrorRes = serde_json::from_str(
            r#"{"error":"invalid_grant","error_description":"x","SsoEmail2faSessionToken":"s3cr3t-9f"}"#,
        )
        .unwrap();
        assert!(!format!("{res:?}").contains("s3cr3t-9f"));
    }

    #[tokio::test]
    async fn test_sso_callback_ignores_idle_and_favicon() {
        let (res, _) = sso_roundtrip(
            &[
                "",
                "GET /favicon.ico HTTP/1.1\r\nHost: x\r\n\r\n",
                "GET /?code=XYZ&state=abc_identifier=foo HTTP/1.1\r\nHost: x\r\n\r\n",
            ],
            "abc",
        )
        .await;
        assert_eq!(res.unwrap(), "XYZ");
    }

    #[test]
    fn apikey_non_utf8_is_incorrect() {
        assert!(matches!(apikey_str(&[0xE9]), Err(Error::IncorrectApiKey)));
        assert_eq!(apikey_str(b"ok").unwrap(), "ok");
    }

    #[tokio::test]
    async fn free_port_top_is_inclusive() {
        let l = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let p = l.local_addr().unwrap().port();
        assert!(bind_free_port(p, p).await.is_err());
        drop(l);
        // an exclusive p..p range would be empty, so this proves the top is inclusive
        let l = bind_free_port(p, p).await.unwrap();
        assert_eq!(l.local_addr().unwrap().port(), p);
    }

    #[test]
    fn type_codes_read_from_number_or_text() {
        fn read<T: serde::de::DeserializeOwned>(json: &str) -> Option<T> {
            serde_json::from_str(json).ok()
        }
        for json in ["7", "\"7\""] {
            let got = read::<TwoFactorProviderType>(json);
            assert_eq!(got, Some(TwoFactorProviderType::WebAuthn), "{json}");
        }
        for json in ["1", "\"1\""] {
            assert_eq!(read(json), Some(KdfType::Argon2id), "{json}");
        }
        let huge = format!("\"{}\"", "9".repeat(40));
        for json in ["8", "\"8\"", "\"x\"", "\"\"", "-1", "null", &huge] {
            assert_eq!(read::<TwoFactorProviderType>(json), None, "{json}");
            assert_eq!(read::<KdfType>(json), None, "{json}");
        }
        for kdf in [KdfType::Pbkdf2, KdfType::Argon2id] {
            let text = serde_json::to_string(&kdf).unwrap();
            assert_eq!(read(&text), Some(kdf), "{text}");
        }
        let e = "x".parse::<KdfType>().unwrap_err();
        assert!(matches!(e, Error::InvalidKdfType { ty } if ty == "x"));
        let e = "8".parse::<TwoFactorProviderType>().unwrap_err();
        assert!(
            matches!(e, Error::InvalidTwoFactorProvider { ty } if ty == "8")
        );
    }
}
