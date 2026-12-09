use crate::prelude::*;

use std::io::Read as _;

use tokio::io::AsyncReadExt as _;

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
    #[serde(default, deserialize_with = "lenient_tui_icons")]
    pub tui_icons: TuiIcons,
    #[serde(default, deserialize_with = "lenient_tui_sort")]
    pub tui_sort: TuiSort,
    // backcompat, no longer generated in new configs
    #[serde(default, skip_serializing_if = "Option::is_none")]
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
            tui_icons: TuiIcons::default(),
            tui_sort: TuiSort::default(),
            device_id: None,
        }
    }
}

#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum TuiIcons {
    #[default]
    Emoji,
    Nerd,
    None,
}

impl std::str::FromStr for TuiIcons {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        match s {
            "emoji" => Ok(Self::Emoji),
            "nerd" => Ok(Self::Nerd),
            "none" => Ok(Self::None),
            _ => {
                Err(anyhow::anyhow!("tui_icons must be emoji, nerd or none"))
            }
        }
    }
}

// a bad hand-edited value must not stop the config from loading. The warning
// fires once per process: the TUI reloads the config every tick.
// shortcut: a file edited to a bad value while the TUI runs warns once over
// the alternate screen (^L redraws); upgrade if that matters.
fn lenient_tui_icons<'de, D>(d: D) -> std::result::Result<TuiIcons, D::Error>
where
    D: serde::Deserializer<'de>,
{
    static WARN: std::sync::Once = std::sync::Once::new();
    let v = <serde_json::Value as serde::Deserialize>::deserialize(d)?;
    Ok(serde_json::from_value(v).unwrap_or_else(|_| {
        WARN.call_once(|| {
            log::warn!("invalid tui_icons in config, using emoji");
        });
        TuiIcons::default()
    }))
}

#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum TuiSort {
    #[default]
    Name,
    Usage,
    Modified,
}

impl TuiSort {
    #[must_use]
    pub fn next(self) -> Self {
        match self {
            Self::Name => Self::Usage,
            Self::Usage => Self::Modified,
            Self::Modified => Self::Name,
        }
    }
}

impl std::str::FromStr for TuiSort {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        match s {
            "name" => Ok(Self::Name),
            "usage" => Ok(Self::Usage),
            "modified" => Ok(Self::Modified),
            _ => Err(anyhow::anyhow!(
                "tui_sort must be name, usage or modified"
            )),
        }
    }
}

// same leniency and once-per-process warning as lenient_tui_icons
fn lenient_tui_sort<'de, D>(d: D) -> std::result::Result<TuiSort, D::Error>
where
    D: serde::Deserializer<'de>,
{
    static WARN: std::sync::Once = std::sync::Once::new();
    let v = <serde_json::Value as serde::Deserialize>::deserialize(d)?;
    Ok(serde_json::from_value(v).unwrap_or_else(|_| {
        WARN.call_once(|| {
            log::warn!("invalid tui_sort in config, using name");
        });
        TuiSort::default()
    }))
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
            // once per process: the TUI reloads the config every tick
            static WARN: std::sync::Once = std::sync::Once::new();
            WARN.call_once(|| {
                log::warn!("lock_timeout must be greater than 0");
            });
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
                if clean_url == "https://api.bitwarden.eu"
                    || clean_url == "https://api.bitwarden.com"
                {
                    clean_url.to_string()
                } else {
                    format!("{clean_url}/api")
                }
            },
        )
    }

    pub fn identity_url(&self) -> String {
        if let Some(u) = &self.identity_url {
            return u.trim_end_matches('/').to_string();
        }
        self.base_url.clone().map_or_else(
            || "https://identity.bitwarden.com".to_string(),
            |url| {
                let clean_url = url.trim_end_matches('/');
                if clean_url == "https://api.bitwarden.eu" {
                    "https://identity.bitwarden.eu".to_string()
                } else if clean_url == "https://api.bitwarden.com" {
                    "https://identity.bitwarden.com".to_string()
                } else {
                    format!("{clean_url}/identity")
                }
            },
        )
    }

    pub fn ui_url(&self) -> String {
        if let Some(u) = &self.ui_url {
            return u.trim_end_matches('/').to_string();
        }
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
    }

    pub fn notifications_url(&self) -> String {
        if let Some(u) = &self.notifications_url {
            return u.trim_end_matches('/').to_string();
        }
        self.base_url.clone().map_or_else(
            || "https://notifications.bitwarden.com".to_string(),
            |url| {
                let clean_url = url.trim_end_matches('/');
                if clean_url == "https://api.bitwarden.eu" {
                    "https://notifications.bitwarden.eu".to_string()
                } else if clean_url == "https://api.bitwarden.com" {
                    "https://notifications.bitwarden.com".to_string()
                } else {
                    format!("{clean_url}/notifications")
                }
            },
        )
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
    device_id_at(&crate::dirs::device_id_file(), config).await
}

async fn device_id_at(
    file: &std::path::Path,
    config: &Config,
) -> Result<String> {
    match tokio::fs::File::open(file).await {
        Ok(mut fh) => {
            let mut s = String::new();
            fh.read_to_string(&mut s).await.map_err(|e| {
                Error::LoadDeviceId {
                    source: e,
                    file: file.to_path_buf(),
                }
            })?;
            // an empty file (a crashed earlier write) is treated as missing
            if !s.trim().is_empty() {
                return Ok(s.trim().to_string());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(Error::LoadDeviceId {
                source: e,
                file: file.to_path_buf(),
            })
        }
    }
    let id = config.device_id.as_ref().map_or_else(
        || uuid::Uuid::new_v4().hyphenated().to_string(),
        String::to_string,
    );
    // blocking, but the file is a few bytes
    crate::db::write_atomic(file, id.as_bytes()).map_err(|e| {
        Error::LoadDeviceId {
            source: e,
            file: file.to_path_buf(),
        }
    })?;
    Ok(id)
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
    fn test_explicit_urls_trimmed() {
        let cfg: Config = serde_json::from_str(
            r#"{"identity_url":"https://i.x/","ui_url":"https://u.x//","notifications_url":"https://n.x/"}"#,
        )
        .unwrap();
        assert_eq!(cfg.identity_url(), "https://i.x");
        assert_eq!(cfg.ui_url(), "https://u.x");
        assert_eq!(cfg.notifications_url(), "https://n.x");
    }

    #[test]
    fn test_legacy_device_id_kept() {
        let cfg: Config =
            serde_json::from_str(r#"{"device_id":"abc"}"#).unwrap();
        let v = serde_json::to_value(&cfg).unwrap();
        assert_eq!(v["device_id"], "abc");
        let back: Config = serde_json::from_value(v).unwrap();
        assert_eq!(back.device_id.as_deref(), Some("abc"));
        let v = serde_json::to_value(Config::default()).unwrap();
        assert!(v.get("device_id").is_none());
    }

    #[tokio::test]
    async fn test_device_id_other_error() {
        let dir = tempfile::tempdir().unwrap();
        let regular = dir.path().join("regular");
        std::fs::write(&regular, "x").unwrap();
        let file = regular.join("device_id");
        let err = device_id_at(&file, &Config::default()).await.unwrap_err();
        assert!(matches!(err, Error::LoadDeviceId { .. }));
        assert!(!file.exists());
        assert_eq!(std::fs::read_to_string(&regular).unwrap(), "x");
    }

    #[tokio::test]
    async fn test_device_id_empty_file_is_regenerated() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("device_id");
        std::fs::write(&file, "").unwrap();
        let id = device_id_at(&file, &Config::default()).await.unwrap();
        assert_ne!(id, "");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), id);
    }

    #[tokio::test]
    async fn test_device_id_missing_file_is_created() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("device_id");
        let id = device_id_at(&file, &Config::default()).await.unwrap();
        assert_ne!(id, "");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), id);
    }

    #[tokio::test]
    async fn test_device_id_existing_is_trimmed() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("device_id");
        std::fs::write(&file, "abc\n").unwrap();
        let id = device_id_at(&file, &Config::default()).await.unwrap();
        assert_eq!(id, "abc");
    }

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
    fn test_us_base_url() {
        let config = Config {
            base_url: Some("https://api.bitwarden.com/".to_string()),
            ..Config::new()
        };
        assert_eq!(config.base_url(), "https://api.bitwarden.com");
        assert_eq!(config.identity_url(), "https://identity.bitwarden.com");
        assert_eq!(
            config.notifications_url(),
            "https://notifications.bitwarden.com"
        );
    }

    #[test]
    fn fido2_unlock_defaults_off() {
        let config: Config = serde_json::from_str("{}").unwrap();
        assert!(!config.fido2_unlock);
    }

    #[test]
    fn test_tui_icons_parse() {
        assert_eq!("nerd".parse::<TuiIcons>().unwrap(), TuiIcons::Nerd);
        assert_eq!("none".parse::<TuiIcons>().unwrap(), TuiIcons::None);
        assert_eq!("emoji".parse::<TuiIcons>().unwrap(), TuiIcons::Emoji);
        assert!("bad".parse::<TuiIcons>().is_err());
        assert!("Nerd".parse::<TuiIcons>().is_err());
        assert_eq!(TuiIcons::default(), TuiIcons::Emoji);
    }

    #[test]
    fn test_tui_icons_lenient_load() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.json");
        let load = |json: &str| {
            std::fs::write(&file, json).unwrap();
            Config::load_from(&file).unwrap()
        };
        for bad in [r#""junk""#, "3", "null"] {
            let c = load(&format!(r#"{{"email":"a@b","tui_icons":{bad}}}"#));
            assert_eq!(c.tui_icons, TuiIcons::Emoji, "{bad}");
            assert_eq!(c.email.as_deref(), Some("a@b"));
        }
        assert_eq!(
            load(r#"{"email":"a@b","tui_icons":"nerd"}"#).tui_icons,
            TuiIcons::Nerd
        );
        assert_eq!(load(r#"{"email":"a@b"}"#).tui_icons, TuiIcons::Emoji);
    }

    #[test]
    fn test_tui_icons_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.json");
        let mut c = Config::new();
        c.tui_icons = TuiIcons::Nerd;
        c.save_to(&file).unwrap();
        assert_eq!(
            Config::load_from(&file).unwrap().tui_icons,
            TuiIcons::Nerd
        );
    }

    #[test]
    fn test_tui_icons_serialized() {
        let json = serde_json::to_string(&Config::new()).unwrap();
        assert!(json.contains(r#""tui_icons":"emoji""#));
    }

    #[test]
    fn test_tui_sort_parse() {
        assert_eq!("name".parse::<TuiSort>().unwrap(), TuiSort::Name);
        assert_eq!("usage".parse::<TuiSort>().unwrap(), TuiSort::Usage);
        assert_eq!("modified".parse::<TuiSort>().unwrap(), TuiSort::Modified);
        assert!("bogus".parse::<TuiSort>().is_err());
        assert!("Name".parse::<TuiSort>().is_err());
        assert_eq!(TuiSort::default(), TuiSort::Name);
    }

    #[test]
    fn test_tui_sort_next() {
        let s = TuiSort::Name;
        assert_eq!(s.next(), TuiSort::Usage);
        assert_eq!(s.next().next(), TuiSort::Modified);
        assert_eq!(s.next().next().next(), TuiSort::Name);
    }

    #[test]
    fn test_tui_sort_lenient_load() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.json");
        let load = |json: &str| {
            std::fs::write(&file, json).unwrap();
            Config::load_from(&file).unwrap()
        };
        for bad in [r#""junk""#, "3", "null"] {
            let c = load(&format!(r#"{{"email":"a@b","tui_sort":{bad}}}"#));
            assert_eq!(c.tui_sort, TuiSort::Name, "{bad}");
            assert_eq!(c.email.as_deref(), Some("a@b"));
        }
        assert_eq!(
            load(r#"{"email":"a@b","tui_sort":"usage"}"#).tui_sort,
            TuiSort::Usage
        );
        assert_eq!(load(r#"{"email":"a@b"}"#).tui_sort, TuiSort::Name);
    }

    #[test]
    fn test_tui_sort_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.json");
        let mut c = Config::new();
        c.tui_sort = TuiSort::Modified;
        c.save_to(&file).unwrap();
        assert_eq!(
            Config::load_from(&file).unwrap().tui_sort,
            TuiSort::Modified
        );
    }

    #[test]
    fn test_tui_sort_serialized() {
        let json = serde_json::to_string(&Config::new()).unwrap();
        assert!(json.contains(r#""tui_sort":"name""#));
    }
}
