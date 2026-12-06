use crate::prelude::*;

use std::io::Read as _;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

#[derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct Config {
    pub email: Option<String>,
    pub sso_id: Option<String>,
    pub base_url: Option<String>,
    pub identity_url: Option<String>,
    pub ui_url: Option<String>,
    pub notifications_url: Option<String>,
    #[serde(default = "default_lock_timeout")]
    pub lock_timeout: u64,
    #[serde(default = "default_sync_interval")]
    pub sync_interval: u64,
    #[serde(default = "default_pinentry")]
    pub pinentry: String,
    pub client_cert_path: Option<std::path::PathBuf>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient_generator"
    )]
    pub password_generator: Option<crate::pwgen::Options>,
    #[serde(default)]
    pub fido2_unlock: bool,
    // backcompat, no longer generated in new configs
    #[serde(skip_serializing)]
    pub device_id: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            email: None,
            sso_id: None,
            base_url: None,
            identity_url: None,
            ui_url: None,
            notifications_url: None,
            lock_timeout: default_lock_timeout(),
            sync_interval: default_sync_interval(),
            pinentry: default_pinentry(),
            client_cert_path: None,
            password_generator: None,
            fido2_unlock: false,
            device_id: None,
        }
    }
}

// a bad hand-edited value must not stop the config from loading
fn lenient_generator<'de, D>(
    d: D,
) -> std::result::Result<Option<crate::pwgen::Options>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = <serde_json::Value as serde::Deserialize>::deserialize(d)?;
    Ok(serde_json::from_value::<crate::pwgen::Options>(v)
        .ok()
        .map(crate::pwgen::Options::normalized))
}

pub fn default_lock_timeout() -> u64 {
    3600
}

pub fn default_sync_interval() -> u64 {
    3600
}

pub fn default_pinentry() -> String {
    "pinentry".to_string()
}

impl Config {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load() -> Result<Self> {
        Self::load_from(&crate::dirs::config_file())
    }

    pub fn load_from(file: &std::path::Path) -> Result<Self> {
        let file = file.to_path_buf();
        let mut fh = std::fs::File::open(&file).map_err(|source| {
            Error::LoadConfig {
                source,
                file: file.clone(),
            }
        })?;
        let mut json = String::new();
        fh.read_to_string(&mut json)
            .map_err(|source| Error::LoadConfig {
                source,
                file: file.clone(),
            })?;
        let mut slf: Self = serde_json::from_str(&json)
            .map_err(|source| Error::LoadConfigJson { source, file })?;
        if slf.lock_timeout == 0 {
            log::warn!("lock_timeout must be greater than 0");
            slf.lock_timeout = default_lock_timeout();
        }
        Ok(slf)
    }

    pub fn save(&self) -> Result<()> {
        self.save_to(&crate::dirs::config_file())
    }

    pub fn save_to(&self, file: &std::path::Path) -> Result<()> {
        let file = file.to_path_buf();
        let json = serde_json::to_string(self).map_err(|source| {
            Error::SaveConfigJson {
                source,
                file: file.clone(),
            }
        })?;
        // write through a symlink so a dotfile-managed config stays a link
        let target =
            std::fs::canonicalize(&file).unwrap_or_else(|_| file.clone());
        crate::db::write_atomic(&target, json.as_bytes())
            .map_err(|source| Error::SaveConfig { source, file })?;
        Ok(())
    }

    pub fn validate() -> Result<()> {
        let config = Self::load()?;
        if config.email.is_none() {
            return Err(Error::ConfigMissingEmail);
        }
        Ok(())
    }

    pub fn base_url(&self) -> String {
        self.base_url.clone().map_or_else(
            || "https://api.bitwarden.com".to_string(),
            |url| {
                let clean_url = url.trim_end_matches('/');
                if clean_url == "https://api.bitwarden.eu" {
                    "https://api.bitwarden.eu".to_string()
                } else {
                    format!("{clean_url}/api")
                }
            },
        )
    }

    pub fn identity_url(&self) -> String {
        self.identity_url.clone().unwrap_or_else(|| {
            self.base_url.clone().map_or_else(
                || "https://identity.bitwarden.com".to_string(),
                |url| {
                    let clean_url = url.trim_end_matches('/');
                    if clean_url == "https://api.bitwarden.eu" {
                        "https://identity.bitwarden.eu".to_string()
                    } else {
                        format!("{clean_url}/identity")
                    }
                },
            )
        })
    }

    pub fn ui_url(&self) -> String {
        self.ui_url.clone().unwrap_or_else(|| {
            self.base_url.clone().map_or_else(
                || "https://vault.bitwarden.com".to_string(),
                |url| {
                    let clean_url = url.trim_end_matches('/');
                    if clean_url == "https://api.bitwarden.eu" {
                        "https://vault.bitwarden.eu".to_string()
                    } else if clean_url == "https://api.bitwarden.com" {
                        "https://vault.bitwarden.com".to_string()
                    } else {
                        clean_url.to_string()
                    }
                },
            )
        })
    }

    pub fn notifications_url(&self) -> String {
        self.notifications_url.clone().unwrap_or_else(|| {
            self.base_url.clone().map_or_else(
                || "https://notifications.bitwarden.com".to_string(),
                |url| {
                    let clean_url = url.trim_end_matches('/');
                    if clean_url == "https://api.bitwarden.eu" {
                        "https://notifications.bitwarden.eu".to_string()
                    } else {
                        format!("{clean_url}/notifications")
                    }
                },
            )
        })
    }

    pub fn client_cert_path(&self) -> Option<&std::path::Path> {
        self.client_cert_path.as_deref()
    }

    pub fn server_name(&self) -> String {
        self.base_url
            .clone()
            .unwrap_or_else(|| "default".to_string())
    }
}

pub async fn device_id(config: &Config) -> Result<String> {
    let file = crate::dirs::device_id_file();
    if let Ok(mut fh) = tokio::fs::File::open(&file).await {
        let mut s = String::new();
        fh.read_to_string(&mut s)
            .await
            .map_err(|e| Error::LoadDeviceId {
                source: e,
                file: file.clone(),
            })?;
        Ok(s.trim().to_string())
    } else {
        let id = config.device_id.as_ref().map_or_else(
            || uuid::Uuid::new_v4().hyphenated().to_string(),
            String::to_string,
        );
        let mut fh = tokio::fs::File::create(&file).await.map_err(|e| {
            Error::LoadDeviceId {
                source: e,
                file: file.clone(),
            }
        })?;
        fh.write_all(id.as_bytes()).await.map_err(|e| {
            Error::LoadDeviceId {
                source: e,
                file: file.clone(),
            }
        })?;
        Ok(id)
    }
}

/// Sets only `password_generator`, keeping the rest of the config. A config
/// that fails to load is an error: it is never replaced by a fresh one.
pub fn save_password_generator(opts: &crate::pwgen::Options) -> Result<()> {
    save_password_generator_at(&crate::dirs::config_file(), opts)
}

pub fn save_password_generator_at(
    file: &std::path::Path,
    opts: &crate::pwgen::Options,
) -> Result<()> {
    let mut c = Config::load_from(file)?;
    c.password_generator = Some(*opts);
    c.save_to(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pwgen::Options;

    #[test]
    fn test_generator_key_absent() {
        let cfg: Config = serde_json::from_str(r#"{"email":"a@b"}"#).unwrap();
        assert_eq!(cfg.password_generator, None);
        let v = serde_json::to_value(&cfg).unwrap();
        assert!(v.get("password_generator").is_none());
    }

    #[test]
    fn test_generator_key_partial() {
        let cfg: Config = serde_json::from_str(
            r#"{"email":"a@b","password_generator":{"length":30}}"#,
        )
        .unwrap();
        assert_eq!(
            cfg.password_generator,
            Some(Options {
                length: 30,
                ..Default::default()
            })
        );
    }

    #[test]
    fn test_bad_generator_key_loads() {
        for bad in [r#""junk""#, r#"{"mode":"nope"}"#, r#"{"length":"x"}"#] {
            let json =
                format!(r#"{{"email":"a@b","password_generator":{bad}}}"#);
            let cfg: Config = serde_json::from_str(&json).unwrap();
            assert_eq!(cfg.password_generator, None, "{bad}");
            assert_eq!(cfg.email.as_deref(), Some("a@b"));
        }
        let cfg: Config = serde_json::from_str(
            r#"{"email":"a@b","password_generator":{"length":2}}"#,
        )
        .unwrap();
        assert_eq!(cfg.password_generator.unwrap().length, 5);
    }

    #[test]
    fn test_save_generator_rereads_config() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.json");
        let opts = Options {
            length: 30,
            ..Default::default()
        };

        assert!(save_password_generator_at(&file, &opts).is_err());
        assert!(!file.exists());

        std::fs::write(&file, r#"{"email":"a@b","base_url":"https://x"}"#)
            .unwrap();
        save_password_generator_at(&file, &opts).unwrap();
        let c = Config::load_from(&file).unwrap();
        assert_eq!(c.email.as_deref(), Some("a@b"));
        assert_eq!(c.base_url.as_deref(), Some("https://x"));
        assert_eq!(c.password_generator, Some(opts));
    }

    #[test]
    fn test_save_generator_leaves_unparsable_config() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.json");
        std::fs::write(&file, r#"{"email":"#).unwrap();
        assert!(
            save_password_generator_at(&file, &Options::default()).is_err()
        );
        assert_eq!(std::fs::read(&file).unwrap(), br#"{"email":"#);
    }

    #[test]
    fn ui_url_maps_us_api_to_vault() {
        for (api, vault) in [
            ("https://api.bitwarden.com/", "https://vault.bitwarden.com"),
            ("https://api.bitwarden.com", "https://vault.bitwarden.com"),
            ("https://api.bitwarden.eu/", "https://vault.bitwarden.eu"),
        ] {
            let config = Config {
                base_url: Some(api.to_string()),
                ..Config::new()
            };
            assert_eq!(config.ui_url(), vault);
        }
    }

    #[test]
    fn fido2_unlock_defaults_off() {
        let config: Config = serde_json::from_str("{}").unwrap();
        assert!(!config.fido2_unlock);
    }
}
