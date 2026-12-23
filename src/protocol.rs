use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

pub const VERSION: u32 = {
    const fn unwrap(res: &Result<u32, std::num::ParseIntError>) -> u32 {
        match res {
            Ok(t) => *t,
            Err(_) => panic!("failed to parse cargo version"),
        }
    }

    let major = env!("CARGO_PKG_VERSION_MAJOR");
    let minor = env!("CARGO_PKG_VERSION_MINOR");
    let patch = env!("CARGO_PKG_VERSION_PATCH");

    unwrap(&u32::from_str_radix(major, 10)) * 1_000_000
        + unwrap(&u32::from_str_radix(minor, 10)) * 1_000
        + unwrap(&u32::from_str_radix(patch, 10))
};

#[derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct Request {
    tty: Option<String>,
    environment: Option<Environment>,
    action: Action,
}

impl Request {
    pub fn new(environment: Environment, action: Action) -> Self {
        Self {
            tty: None,
            environment: Some(environment),
            action,
        }
    }

    pub fn into_parts(self) -> (Action, Environment) {
        (
            self.action,
            self.environment.unwrap_or_else(|| Environment {
                tty: self.tty.map(|tty| SerializableOsString(tty.into())),
                env_vars: vec![],
            }),
        )
    }
}

// Taken from https://github.com/gpg/gnupg/blob/36dbca3e6944d13e75e96eace634e58a7d7e201d/common/session-env.c#L62-L91
pub const ENVIRONMENT_VARIABLES: &[&str] = &[
    // Used to set ttytype
    "TERM",
    // The X display
    "DISPLAY",
    // Xlib Authentication
    "XAUTHORITY",
    // Used by Xlib to select X input modules (e.g. "@im=SCIM")
    "XMODIFIERS",
    // For the Wayland display engine.
    "WAYLAND_DISPLAY",
    // Used by Qt and other non-GTK toolkits to check for X11 or Wayland
    "XDG_SESSION_TYPE",
    // Used by Qt to explicitly request X11 or Wayland; in particular, needed to
    // make Qt use Wayland on GNOME
    "QT_QPA_PLATFORM",
    // Used by GTK to select GTK input modules (e.g. "scim-bridge")
    "GTK_IM_MODULE",
    // Used by GNOME 3 to talk to gcr over dbus
    "DBUS_SESSION_BUS_ADDRESS",
    // Used by Qt to select Qt input modules (e.g. "xim")
    "QT_IM_MODULE",
    // Used for communication with non-standard Pinentries
    "PINENTRY_USER_DATA",
    // Used to pass window information
    "PINENTRY_GEOM_HINT",
];

pub static ENVIRONMENT_VARIABLES_OS: std::sync::LazyLock<
    Vec<std::ffi::OsString>,
> = std::sync::LazyLock::new(|| {
    ENVIRONMENT_VARIABLES
        .iter()
        .map(std::ffi::OsString::from)
        .collect()
});

#[derive(Hash, PartialEq, Eq, Debug, Clone)]
struct SerializableOsString(std::ffi::OsString);

impl serde::Serialize for SerializableOsString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&crate::base64::encode(self.0.as_bytes()))
    }
}

impl<'de> serde::Deserialize<'de> for SerializableOsString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl serde::de::Visitor<'_> for Visitor {
            type Value = SerializableOsString;

            fn expecting(
                &self,
                formatter: &mut std::fmt::Formatter,
            ) -> std::fmt::Result {
                formatter.write_str("base64 encoded os string")
            }

            fn visit_str<E>(self, s: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(SerializableOsString(std::ffi::OsString::from_vec(
                    crate::base64::decode(s).map_err(|_| {
                        E::invalid_value(serde::de::Unexpected::Str(s), &self)
                    })?,
                )))
            }
        }

        deserializer.deserialize_str(Visitor)
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
pub struct Environment {
    tty: Option<SerializableOsString>,
    env_vars: Vec<(SerializableOsString, SerializableOsString)>,
}

impl Environment {
    // the relevant environment variables of the current process
    pub fn from_process(tty: Option<std::ffi::OsString>) -> Self {
        let env_vars = std::env::vars_os()
            .filter(|(var, _)| (*ENVIRONMENT_VARIABLES_OS).contains(var))
            .collect();
        Self::new(tty, env_vars)
    }

    pub fn new(
        tty: Option<std::ffi::OsString>,
        env_vars: Vec<(std::ffi::OsString, std::ffi::OsString)>,
    ) -> Self {
        Self {
            tty: tty.map(SerializableOsString),
            env_vars: env_vars
                .into_iter()
                .map(|(k, v)| {
                    (SerializableOsString(k), SerializableOsString(v))
                })
                .collect(),
        }
    }

    pub fn tty(&self) -> Option<&std::ffi::OsStr> {
        self.tty.as_ref().map(|tty| tty.0.as_os_str())
    }

    pub fn env_vars(
        &self,
    ) -> std::collections::HashMap<std::ffi::OsString, std::ffi::OsString>
    {
        self.env_vars
            .iter()
            .map(|(var, val)| (var.0.clone(), val.0.clone()))
            .filter(|(var, _)| (*ENVIRONMENT_VARIABLES_OS).contains(var))
            .collect()
    }
}

/// The error of a `prompt: false` request that would need pinentry; the
/// client matches on it to retry with a prompt.
pub const MASTER_PASSWORD_REQUIRED: &str = "master password required";

/// The error of a CLI unlock while another client's login or unlock prompt is open.
pub const UNLOCK_PENDING: &str =
    "🔐 unlock is pending in another terminal; finish it there, then retry";

#[derive(serde::Serialize, serde::Deserialize, Debug)]
#[serde(tag = "type")]
pub enum Action {
    // explicit is set for `rbw login` itself (as opposed to the implicit
    // login before other commands), which also logs in again if the server
    // rejected the stored refresh token
    Login {
        explicit: bool,
    },
    Register,
    Unlock,
    CheckLock,
    Lock,
    Sync,
    Decrypt {
        cipherstring: String,
        entry_key: Option<String>,
        org_id: Option<String>,
    },
    // many cipherstrings in one round trip; each item fails on its own, except
    // that a cancelled or wrong re-prompt or a midway lock fails the request
    // prompt: false never opens pinentry: an item that needs the master
    // password fails with `MASTER_PASSWORD_REQUIRED`
    DecryptMany {
        items: Vec<DecryptItem>,
        prompt: bool,
    },
    Encrypt {
        plaintext: String,
        entry_key: Option<String>,
        org_id: Option<String>,
    },
    ClipboardStore {
        text: String,
    },
    // the agent copies the plaintext itself, so it never reaches the client
    CopyDecrypted {
        item: DecryptItem,
        prompt: bool,
    },
    // prompt: false never prompts and doesn't reset the lock timer (for a
    // live refresh); it fails unless no prompt is needed
    Totp {
        item: DecryptItem,
        prompt: bool,
    },
    CopyTotp {
        item: DecryptItem,
        prompt: bool,
    },
    Quit,
    Version,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct DecryptItem {
    pub cipherstring: String,
    pub entry_key: Option<String>,
    pub org_id: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug)]
#[serde(tag = "type")]
pub enum Response {
    Ack,
    Error {
        error: String,
    },
    Decrypt {
        plaintext: String,
    },
    DecryptMany {
        plaintexts: Vec<Result<String, String>>,
    },
    Encrypt {
        cipherstring: String,
    },
    Totp {
        code: String,
        remaining: u64,
    },
    Version {
        version: u32,
    },
    // interim status line; the final response follows
    Progress {
        message: String,
    },
}

impl Response {
    // for errors about a misrouted reply: never Debug-print one, it may
    // hold a plaintext or a code
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Ack => "Ack",
            Self::Error { .. } => "Error",
            Self::Decrypt { .. } => "Decrypt",
            Self::DecryptMany { .. } => "DecryptMany",
            Self::Encrypt { .. } => "Encrypt",
            Self::Totp { .. } => "Totp",
            Self::Version { .. } => "Version",
            Self::Progress { .. } => "Progress",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decrypt_many_roundtrip() {
        let action = Action::DecryptMany {
            items: vec![DecryptItem {
                cipherstring: "2.a|b|c".to_string(),
                entry_key: Some("key".to_string()),
                org_id: None,
            }],
            prompt: false,
        };
        let json = serde_json::to_string(&action).unwrap();
        let Action::DecryptMany { items, prompt } =
            serde_json::from_str(&json).unwrap()
        else {
            panic!("wrong action: {json}");
        };
        assert_eq!(items[0].cipherstring, "2.a|b|c");
        assert_eq!(items[0].entry_key.as_deref(), Some("key"));
        assert_eq!(items[0].org_id, None);
        assert!(!prompt);

        let res = Response::DecryptMany {
            plaintexts: vec![Ok("plain".to_string()), Err("bad".to_string())],
        };
        let json = serde_json::to_string(&res).unwrap();
        let Response::DecryptMany { plaintexts } =
            serde_json::from_str(&json).unwrap()
        else {
            panic!("wrong response: {json}");
        };
        assert_eq!(
            plaintexts,
            [Ok("plain".to_string()), Err("bad".to_string())]
        );
    }

    fn item() -> DecryptItem {
        DecryptItem {
            cipherstring: "2.a|b|c".to_string(),
            entry_key: None,
            org_id: Some("org".to_string()),
        }
    }

    #[test]
    fn test_copy_and_totp_roundtrip() {
        let json = serde_json::to_string(&Action::CopyDecrypted {
            item: item(),
            prompt: true,
        })
        .unwrap();
        let Action::CopyDecrypted { item: got, prompt } =
            serde_json::from_str(&json).unwrap()
        else {
            panic!("wrong action: {json}");
        };
        assert_eq!(got.cipherstring, "2.a|b|c");
        assert_eq!(got.org_id.as_deref(), Some("org"));
        assert!(prompt);

        let json = serde_json::to_string(&Action::Totp {
            item: item(),
            prompt: false,
        })
        .unwrap();
        let Action::Totp { item: got, prompt } =
            serde_json::from_str(&json).unwrap()
        else {
            panic!("wrong action: {json}");
        };
        assert_eq!(got.cipherstring, "2.a|b|c");
        assert!(!prompt);

        let json = serde_json::to_string(&Action::CopyTotp {
            item: item(),
            prompt: false,
        })
        .unwrap();
        let Action::CopyTotp { item: got, prompt } =
            serde_json::from_str(&json).unwrap()
        else {
            panic!("wrong action: {json}");
        };
        assert_eq!(got.cipherstring, "2.a|b|c");
        assert!(!prompt);

        let json = serde_json::to_string(&Response::Totp {
            code: "123456".to_string(),
            remaining: 17,
        })
        .unwrap();
        let Response::Totp { code, remaining } =
            serde_json::from_str(&json).unwrap()
        else {
            panic!("wrong response: {json}");
        };
        assert_eq!(code, "123456");
        assert_eq!(remaining, 17);
    }
}
