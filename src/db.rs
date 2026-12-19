use crate::prelude::*;

use std::io::{Read as _, Write as _};

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub struct Entry {
    pub id: String,
    pub org_id: Option<String>,
    pub folder: Option<String>,
    pub folder_id: Option<String>,
    pub name: String,
    pub data: EntryData,
    pub fields: Vec<Field>,
    pub notes: Option<String>,
    pub history: Vec<HistoryEntry>,
    pub key: Option<String>,
    pub master_password_reprompt: crate::api::CipherRepromptType,
    // set when the item is in the user's Bitwarden archive
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_date: Option<String>,
    // raw RFC 3339 string from the server
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision_date: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub favorite: bool,
}

impl Entry {
    pub fn master_password_reprompt(&self) -> bool {
        self.master_password_reprompt != crate::api::CipherRepromptType::None
    }

    pub fn is_archived(&self) -> bool {
        self.archived_date.is_some()
    }
}

#[derive(serde::Serialize, Debug, Clone, Eq, PartialEq)]
pub struct Uri {
    pub uri: String,
    pub match_type: Option<crate::api::UriMatchType>,
}

// backwards compatibility
impl<'de> serde::Deserialize<'de> for Uri {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct StringOrUri;
        impl<'de> serde::de::Visitor<'de> for StringOrUri {
            type Value = Uri;

            fn expecting(
                &self,
                formatter: &mut std::fmt::Formatter,
            ) -> std::fmt::Result {
                formatter.write_str("uri")
            }

            fn visit_str<E>(
                self,
                value: &str,
            ) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(Uri {
                    uri: value.to_string(),
                    match_type: None,
                })
            }

            fn visit_map<M>(
                self,
                mut map: M,
            ) -> std::result::Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let mut uri = None;
                let mut match_type = None;
                while let Some(key) = map.next_key()? {
                    match key {
                        "uri" => {
                            if uri.is_some() {
                                return Err(
                                    serde::de::Error::duplicate_field("uri"),
                                );
                            }
                            uri = Some(map.next_value()?);
                        }
                        "match_type" => {
                            if match_type.is_some() {
                                return Err(
                                    serde::de::Error::duplicate_field(
                                        "match_type",
                                    ),
                                );
                            }
                            match_type = map.next_value()?;
                        }
                        _ => {
                            return Err(serde::de::Error::unknown_field(
                                key,
                                &["uri", "match_type"],
                            ))
                        }
                    }
                }

                uri.map_or_else(
                    || Err(serde::de::Error::missing_field("uri")),
                    |uri| Ok(Self::Value { uri, match_type }),
                )
            }
        }

        deserializer.deserialize_any(StringOrUri)
    }
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub enum EntryData {
    Login {
        username: Option<String>,
        password: Option<String>,
        totp: Option<String>,
        uris: Vec<Uri>,
    },
    Card {
        cardholder_name: Option<String>,
        number: Option<String>,
        brand: Option<String>,
        exp_month: Option<String>,
        exp_year: Option<String>,
        code: Option<String>,
    },
    Identity {
        title: Option<String>,
        first_name: Option<String>,
        middle_name: Option<String>,
        last_name: Option<String>,
        company: Option<String>,
        address1: Option<String>,
        address2: Option<String>,
        address3: Option<String>,
        city: Option<String>,
        state: Option<String>,
        postal_code: Option<String>,
        country: Option<String>,
        phone: Option<String>,
        email: Option<String>,
        ssn: Option<String>,
        license_number: Option<String>,
        passport_number: Option<String>,
        username: Option<String>,
    },
    SecureNote,
    SshKey {
        private_key: Option<String>,
        public_key: Option<String>,
        fingerprint: Option<String>,
    },
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub struct Field {
    pub ty: Option<crate::api::FieldType>,
    pub name: Option<String>,
    pub value: Option<String>,
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Eq, PartialEq,
)]
pub struct HistoryEntry {
    pub last_used_date: String,
    pub password: String,
}

// a passkey the user can unlock with: the server's webauthn PRF options
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq,
)]
pub struct PrfOption {
    #[serde(rename = "CredentialId", alias = "credentialId")]
    pub credential_id: String,
    #[serde(rename = "EncryptedPrivateKey", alias = "encryptedPrivateKey")]
    pub encrypted_private_key: String,
    #[serde(rename = "EncryptedUserKey", alias = "encryptedUserKey")]
    pub encrypted_user_key: String,
}

#[derive(serde::Serialize, serde::Deserialize, Default, Debug)]
pub struct Db {
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    // set when the server rejected the refresh token. syncing then fails
    // until the next explicit `rbw login`, but the cached entries stay
    // usable, so that this doesn't require network access to read them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub refresh_token_rejected: bool,
    // set by a sync that knows about bitwarden's archive. a db without it
    // was written by an older version, so its entries carry no archive
    // state and archived ssh keys can't be told apart from active ones.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub archive_aware: bool,
    // set by a sync that stores the favorite flag. a db without it has
    // entries that all read as not favorite.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub favorites_synced: bool,

    pub kdf: Option<crate::api::KdfType>,
    pub iterations: Option<u32>,
    pub memory: Option<u32>,
    pub parallelism: Option<u32>,
    pub protected_key: Option<String>,
    pub protected_private_key: Option<String>,
    pub protected_org_keys: std::collections::HashMap<String, String>,

    pub entries: Vec<Entry>,

    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prf_options: Vec<PrfOption>,
}

impl Db {
    // the ssh key entries the agent may serve: none at all until the db has
    // been written by an archive-aware sync, and never archived ones
    pub fn ssh_key_entries(&self) -> Option<impl Iterator<Item = &Entry>> {
        self.archive_aware.then(|| {
            self.entries.iter().filter(|entry| {
                matches!(entry.data, EntryData::SshKey { .. })
                    && !entry.is_archived()
            })
        })
    }

    pub fn new() -> Self {
        Self::default()
    }

    pub fn load(server: &str, email: &str) -> Result<Self> {
        load_at(&crate::dirs::db_file(server, email))
    }

    /// Reloads the db under `<db file>.lock`, applies `f` and saves it, so a
    /// concurrent writer in another process is not undone. Never call it
    /// inside another update: a second lock on a new fd in the same process
    /// deadlocks. `f` must not do network i/o or prompt.
    pub fn update<T>(
        server: &str,
        email: &str,
        or_new: bool,
        f: impl FnOnce(&mut Self) -> Update<T>,
    ) -> Result<T> {
        update_at(&crate::dirs::db_file(server, email), or_new, f)
    }

    pub async fn update_async<T: Send + 'static>(
        server: String,
        email: String,
        or_new: bool,
        f: impl FnOnce(&mut Self) -> Update<T> + Send + 'static,
    ) -> Result<T> {
        let file = crate::dirs::db_file(&server, &email);
        tokio::task::spawn_blocking(move || {
            Self::update(&server, &email, or_new, f)
        })
        .await
        .map_err(|e| Error::SaveDbAsync {
            source: std::io::Error::other(e),
            file,
        })?
    }

    pub fn remove(server: &str, email: &str) -> Result<()> {
        remove_at(&crate::dirs::db_file(server, email))
    }

    pub fn configured() -> Result<(crate::config::Config, String)> {
        let config = crate::config::Config::load()?;
        let email = config.email.clone().ok_or(Error::ConfigMissingEmail)?;
        Ok((config, email))
    }

    pub fn load_configured() -> Result<Self> {
        let (config, email) = Self::configured()?;
        Self::load(&config.server_name(), &email)
    }

    pub fn update_configured<T>(
        or_new: bool,
        f: impl FnOnce(&mut Self) -> Update<T>,
    ) -> Result<T> {
        let (config, email) = Self::configured()?;
        Self::update(&config.server_name(), &email, or_new, f)
    }

    pub async fn update_configured_async<T: Send + 'static>(
        or_new: bool,
        f: impl FnOnce(&mut Self) -> Update<T> + Send + 'static,
    ) -> Result<T> {
        let (config, email) = Self::configured()?;
        Self::update_async(config.server_name(), email, or_new, f).await
    }

    pub fn remove_configured() -> Result<()> {
        let (config, email) = Self::configured()?;
        Self::remove(&config.server_name(), &email)
    }

    pub fn needs_login(&self) -> bool {
        self.access_token.is_none()
            || self.refresh_token.is_none()
            || self.iterations.is_none()
            || self.kdf.is_none()
            || self.protected_key.is_none()
    }
}

// what an update closure returns: `Skip` leaves the file untouched
pub enum Update<T> {
    Save(T),
    Skip(T),
}

fn load_at(file: &std::path::Path) -> Result<Db> {
    let mut fh =
        std::fs::File::open(file).map_err(|source| Error::LoadDb {
            source,
            file: file.to_path_buf(),
        })?;
    let mut json = String::new();
    fh.read_to_string(&mut json)
        .map_err(|source| Error::LoadDb {
            source,
            file: file.to_path_buf(),
        })?;
    serde_json::from_str(&json).map_err(|source| Error::LoadDbJson {
        source,
        file: file.to_path_buf(),
    })
}

fn update_at<T>(
    file: &std::path::Path,
    or_new: bool,
    f: impl FnOnce(&mut Db) -> Update<T>,
) -> Result<T> {
    let _lock = lock(file);
    let mut db = match load_at(file) {
        Err(Error::LoadDb { source, .. })
            if or_new && source.kind() == std::io::ErrorKind::NotFound =>
        {
            Db::new()
        }
        res => res?,
    };
    match f(&mut db) {
        Update::Save(t) => {
            let json = serde_json::to_string(&db).map_err(|source| {
                Error::SaveDbJson {
                    source,
                    file: file.to_path_buf(),
                }
            })?;
            write_atomic(file, json.as_bytes()).map_err(|source| {
                Error::SaveDb {
                    source,
                    file: file.to_path_buf(),
                }
            })?;
            Ok(t)
        }
        Update::Skip(t) => Ok(t),
    }
}

// the lock file stays: unlinking it would let a waiter and a newcomer lock
// different inodes
fn remove_at(file: &std::path::Path) -> Result<()> {
    let _lock = lock(file);
    match std::fs::remove_file(file) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(Error::RemoveDb {
                source: e,
                file: file.to_path_buf(),
            })
        }
        _ => Ok(()),
    }
}

// held until dropped. a filesystem without locks gets today's unlocked
// behaviour (with one warning) rather than a blocked login or save
fn lock(file: &std::path::Path) -> Option<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;

    static WARN: std::sync::Once = std::sync::Once::new();
    let mut path = file.as_os_str().to_owned();
    path.push(".lock");
    // unwrap is safe here because the db file is explicitly constructed as
    // a filename in a directory
    let res = std::fs::create_dir_all(file.parent().unwrap())
        .and_then(|()| {
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(&path)
        })
        .and_then(|fh| fh.lock().map(|()| fh));
    match res {
        Ok(fh) => Some(fh),
        Err(e) => {
            WARN.call_once(|| {
                log::warn!(
                    "failed to lock {}, saving without a lock: {e}",
                    std::path::Path::new(&path).display()
                );
            });
            None
        }
    }
}

// written to a temporary file in the same directory and renamed over the
// old one, so a concurrent load never sees a truncated or partial file
pub(crate) fn write_atomic(
    file: &std::path::Path,
    data: &[u8],
) -> std::io::Result<()> {
    // unwrap is safe here because the db file is explicitly constructed as
    // a filename in a directory
    let dir = file.parent().unwrap();
    std::fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    tmp.persist(file).map_err(|e| e.error)?;
    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;

    // a db as written by versions before the optional flags existed
    const OLD_DB_JSON: &str = r#"{"access_token":"a","refresh_token":"r","kdf":null,"iterations":null,"memory":null,"parallelism":null,"protected_key":null,"protected_private_key":null,"protected_org_keys":{},"entries":[]}"#;

    fn ssh_entry(id: &str, archived_date: Option<&str>) -> Entry {
        Entry {
            id: id.to_string(),
            org_id: None,
            folder: None,
            folder_id: None,
            name: "encrypted name".to_string(),
            data: EntryData::SshKey {
                private_key: Some("encrypted private key".to_string()),
                public_key: Some("encrypted public key".to_string()),
                fingerprint: None,
            },
            fields: vec![],
            notes: None,
            history: vec![],
            key: None,
            master_password_reprompt: crate::api::CipherRepromptType::None,
            archived_date: archived_date
                .map(std::string::ToString::to_string),
            revision_date: None,
            favorite: false,
        }
    }

    #[test]
    fn test_entry_without_revision_date_loads() {
        let entry = ssh_entry("a", None);
        let json = serde_json::to_string(&entry).unwrap();
        assert!(!json.contains("revision_date"));
        let loaded: Entry = serde_json::from_str(&json).unwrap();
        assert_eq!(loaded.revision_date, None);
    }

    #[test]
    fn test_identity_without_company_loads() {
        let data: EntryData = serde_json::from_str(
            r#"{"Identity":{"title":null,"first_name":"a","middle_name":null,"last_name":null,"address1":null,"address2":null,"address3":null,"city":null,"state":null,"postal_code":null,"country":null,"phone":null,"email":null,"ssn":null,"license_number":null,"passport_number":null,"username":null}}"#,
        )
        .unwrap();
        assert!(matches!(data, EntryData::Identity { company: None, .. }));
    }

    #[cfg(unix)]
    #[test]
    fn test_write_atomic_keeps_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.json");
        let link = dir.path().join("link.json");
        std::fs::write(&real, "old").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        write_atomic(&std::fs::canonicalize(&link).unwrap(), b"new").unwrap();
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "new");
    }

    #[test]
    fn update_serializes_writers() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("db.json");
        let threads: Vec<_> = (0..2)
            .map(|_| {
                let file = file.clone();
                std::thread::spawn(move || {
                    for _ in 0..50 {
                        update_at(&file, true, |db| {
                            db.entries.push(ssh_entry("e", None));
                            Update::Save(())
                        })
                        .unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let db =
            update_at(&file, false, |db| Update::Skip(std::mem::take(db)))
                .unwrap();
        assert_eq!(db.entries.len(), 100);
    }

    #[test]
    fn update_creates_missing_dir() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("sub").join("db.json");
        update_at(&file, true, |_| Update::Save(())).unwrap();
        assert!(file.exists());
        assert!(dir.path().join("sub").join("db.json.lock").exists());
    }

    #[test]
    fn update_skip_does_not_write() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("db.json");
        std::fs::write(&file, OLD_DB_JSON).unwrap();
        let before = std::fs::metadata(&file).unwrap().modified().unwrap();
        update_at(&file, false, |db| {
            db.access_token = Some("changed".to_string());
            Update::Skip(())
        })
        .unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), OLD_DB_JSON);
        assert_eq!(
            std::fs::metadata(&file).unwrap().modified().unwrap(),
            before
        );
    }

    #[test]
    fn remove_keeps_lock_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("db.json");
        update_at(&file, true, |_| Update::Save(())).unwrap();
        remove_at(&file).unwrap();
        assert!(!file.exists());
        assert!(dir.path().join("db.json.lock").exists());
    }

    #[test]
    fn test_old_db_is_not_archive_aware() {
        let db: Db = serde_json::from_str(OLD_DB_JSON).unwrap();
        assert!(!db.archive_aware);
        assert!(db.ssh_key_entries().is_none());
    }

    #[test]
    fn test_old_db_is_not_favorites_synced() {
        let db: Db = serde_json::from_str(OLD_DB_JSON).unwrap();
        assert!(!db.favorites_synced);
    }

    #[test]
    fn test_old_db_has_no_prf_options() {
        let db: Db = serde_json::from_str(OLD_DB_JSON).unwrap();
        assert_eq!(db.prf_options, vec![]);
        let json = serde_json::to_string(&db).unwrap();
        assert!(!json.contains("prf_options"));
    }

    #[test]
    fn test_prf_options_roundtrip() {
        let db = Db {
            prf_options: vec![PrfOption {
                credential_id: "AQID".to_string(),
                encrypted_private_key: "2.a|b|c".to_string(),
                encrypted_user_key: "4.d".to_string(),
            }],
            ..Db::default()
        };
        let back: Db =
            serde_json::from_str(&serde_json::to_string(&db).unwrap())
                .unwrap();
        assert_eq!(back.prf_options, db.prf_options);
    }

    #[test]
    fn test_ssh_key_entries_skip_archived() {
        let mut note = ssh_entry("note", None);
        note.data = EntryData::SecureNote;
        let db = Db {
            archive_aware: true,
            entries: vec![
                ssh_entry("active-key", None),
                ssh_entry("archived-key", Some("2026-11-01T00:00:00Z")),
                note,
            ],
            ..serde_json::from_str(OLD_DB_JSON).unwrap()
        };
        let ids: Vec<_> = db
            .ssh_key_entries()
            .unwrap()
            .map(|e| e.id.as_str())
            .collect();
        assert_eq!(ids, vec!["active-key"]);
    }

    #[test]
    fn test_refresh_token_rejected_serialization() {
        // dbs written before the flag existed must still load, and the flag
        // shouldn't show up in the file unless it is set
        let db: Db = serde_json::from_str(OLD_DB_JSON).unwrap();
        assert!(!db.refresh_token_rejected);
        let json = serde_json::to_string(&db).unwrap();
        assert!(!json.contains("refresh_token_rejected"));

        let db = Db {
            refresh_token_rejected: true,
            ..db
        };
        let json = serde_json::to_string(&db).unwrap();
        let db: Db = serde_json::from_str(&json).unwrap();
        assert!(db.refresh_token_rejected);
    }
}
