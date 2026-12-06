// the plaintext item a new-item form builds, and how it becomes a request
use rbw::api::{FieldType, UriMatchType};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DraftKind {
    Login,
    SecureNote,
}

#[derive(Clone)]
pub struct DraftUri {
    pub uri: Zeroizing<String>,
    pub match_type: Option<UriMatchType>,
}

// only Text, Hidden and Boolean are built
#[derive(Clone)]
pub struct DraftField {
    pub ty: FieldType,
    pub name: Zeroizing<String>,
    pub value: Zeroizing<String>,
}

#[derive(Clone)]
pub struct Draft {
    pub kind: DraftKind,
    pub name: Zeroizing<String>,
    pub username: Zeroizing<String>,
    pub password: Zeroizing<String>,
    pub totp: Zeroizing<String>,
    pub notes: Zeroizing<String>,
    pub uris: Vec<DraftUri>,
    pub fields: Vec<DraftField>,
    pub folder_id: Option<String>,
}

// no values: a draft holds secrets
impl std::fmt::Debug for Draft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Draft")
            .field("kind", &self.kind)
            .field("uris", &self.uris.len())
            .field("fields", &self.fields.len())
            .field("folder_id", &self.folder_id)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Created {
    pub id: Option<String>,
    pub warning: Option<String>,
}

// the request may have reached the server: the item may exist
#[derive(Debug)]
pub struct MayExist(pub String);

impl std::fmt::Display for MayExist {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: the item may have been created", self.0)
    }
}

impl std::error::Error for MayExist {}

pub struct Encrypted {
    pub name: String,
    pub data: rbw::db::EntryData,
    pub fields: Vec<rbw::db::Field>,
    pub notes: Option<String>,
}

pub fn encrypt_draft(
    draft: &Draft,
    encrypt: &dyn Fn(&str) -> anyhow::Result<String>,
) -> anyhow::Result<Encrypted> {
    let name = draft.name.trim();
    if name.is_empty() {
        return Err(anyhow::anyhow!("name is required"));
    }
    // empty values are absent, not empty ciphertexts
    let opt = |s: &str| (!s.is_empty()).then(|| encrypt(s)).transpose();

    let data = match draft.kind {
        DraftKind::Login => rbw::db::EntryData::Login {
            username: opt(&draft.username)?,
            password: opt(&draft.password)?,
            totp: opt(&draft.totp)?,
            uris: draft
                .uris
                .iter()
                .filter(|u| !u.uri.is_empty())
                .map(|u| {
                    Ok(rbw::db::Uri {
                        uri: encrypt(&u.uri)?,
                        match_type: u.match_type,
                    })
                })
                .collect::<anyhow::Result<_>>()?,
        },
        DraftKind::SecureNote => rbw::db::EntryData::SecureNote,
    };

    let mut fields = vec![];
    for f in &draft.fields {
        let value = if f.ty == FieldType::Boolean {
            if f.value.as_str() == "true" {
                "true"
            } else {
                "false"
            }
        } else {
            f.value.as_str()
        };
        if f.name.is_empty()
            && (f.ty == FieldType::Boolean || value.is_empty())
        {
            continue;
        }
        fields.push(rbw::db::Field {
            ty: Some(f.ty),
            name: opt(&f.name)?,
            value: opt(value)?,
            linked_id: None,
        });
    }

    Ok(Encrypted {
        name: encrypt(name)?,
        data,
        fields,
        notes: opt(&draft.notes)?,
    })
}

pub fn outcome(
    post: rbw::error::Result<Option<String>>,
    store: anyhow::Result<()>,
) -> anyhow::Result<Created> {
    match post {
        Ok(id) => Ok(Created {
            id,
            warning: store
                .err()
                .map(|e| format!("saving tokens failed: {e:#}")),
        }),
        Err(e) if may_exist(&e) => {
            // the whole chain, so a timeout says so
            let msg = format!("{:#}", anyhow::Error::new(e));
            Err(anyhow::Error::new(MayExist(msg)))
        }
        Err(e) => Err(e.into()),
    }
}

// false only when the server surely did not store the item: a connect
// error or a 4xx; any other status or transport error may follow a create
pub fn may_exist(e: &rbw::error::Error) -> bool {
    match e {
        rbw::error::Error::Reqwest { source } => !source.is_connect(),
        rbw::error::Error::RequestFailed { status }
        | rbw::error::Error::RequestFailedWithMessage { status, .. } => {
            !(400..500).contains(status)
        }
        _ => false,
    }
}

// e2e input for `rbw debug-create`; zeroize has no serde feature here, so
// a plain struct is read and moved into a Draft
#[cfg(debug_assertions)]
#[derive(serde::Deserialize)]
pub struct DebugDraft {
    kind: DebugKind,
    #[serde(default)]
    name: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    totp: String,
    #[serde(default)]
    notes: String,
    #[serde(default)]
    uris: Vec<DebugUri>,
    #[serde(default)]
    fields: Vec<DebugField>,
    folder_id: Option<String>,
}

#[cfg(debug_assertions)]
#[derive(serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum DebugKind {
    Login,
    Note,
}

#[cfg(debug_assertions)]
#[derive(serde::Deserialize)]
struct DebugUri {
    uri: String,
    #[serde(rename = "match")]
    match_type: Option<UriMatchType>,
}

#[cfg(debug_assertions)]
#[derive(serde::Deserialize)]
struct DebugField {
    #[serde(rename = "type")]
    ty: FieldType,
    #[serde(default)]
    name: String,
    #[serde(default)]
    value: String,
}

#[cfg(debug_assertions)]
impl TryFrom<DebugDraft> for Draft {
    type Error = anyhow::Error;

    fn try_from(d: DebugDraft) -> anyhow::Result<Self> {
        Ok(Self {
            kind: match d.kind {
                DebugKind::Login => DraftKind::Login,
                DebugKind::Note => DraftKind::SecureNote,
            },
            name: Zeroizing::new(d.name),
            username: Zeroizing::new(d.username),
            password: Zeroizing::new(d.password),
            totp: Zeroizing::new(d.totp),
            notes: Zeroizing::new(d.notes),
            uris: d
                .uris
                .into_iter()
                .map(|u| DraftUri {
                    uri: Zeroizing::new(u.uri),
                    match_type: u.match_type,
                })
                .collect(),
            fields: d
                .fields
                .into_iter()
                .map(|f| {
                    if f.ty == FieldType::Linked {
                        return Err(anyhow::anyhow!(
                            "linked fields are not supported"
                        ));
                    }
                    Ok(DraftField {
                        ty: f.ty,
                        name: Zeroizing::new(f.name),
                        value: Zeroizing::new(f.value),
                    })
                })
                .collect::<anyhow::Result<_>>()?,
            folder_id: d.folder_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbw::db::{EntryData, Field, Uri};
    use rbw::error::Error;

    fn z(s: &str) -> Zeroizing<String> {
        Zeroizing::new(s.to_string())
    }

    fn draft(kind: DraftKind) -> Draft {
        Draft {
            kind,
            name: z("n"),
            username: z(""),
            password: z(""),
            totp: z(""),
            notes: z(""),
            uris: vec![],
            fields: vec![],
            folder_id: None,
        }
    }

    #[allow(clippy::unnecessary_wraps)] // the shape encrypt_draft takes
    fn enc(s: &str) -> anyhow::Result<String> {
        Ok(format!("enc:{s}"))
    }

    fn field(ty: FieldType, name: &str, value: &str) -> DraftField {
        DraftField {
            ty,
            name: z(name),
            value: z(value),
        }
    }

    #[allow(clippy::unnecessary_wraps)]
    fn some(s: &str) -> Option<String> {
        Some(s.to_string())
    }

    #[test]
    fn test_encrypt_draft_login() {
        let d = Draft {
            name: z("  Bank "),
            password: z("p"),
            totp: z("t"),
            uris: vec![
                DraftUri {
                    uri: z(""),
                    match_type: None,
                },
                DraftUri {
                    uri: z("https://x"),
                    match_type: Some(UriMatchType::Exact),
                },
            ],
            fields: vec![
                field(FieldType::Text, "", ""),
                field(FieldType::Text, "n", ""),
                field(FieldType::Hidden, "", "v"),
                field(FieldType::Boolean, "", "true"),
                field(FieldType::Boolean, "b", "yes"),
                field(FieldType::Boolean, "on", "true"),
            ],
            folder_id: some("f"),
            ..draft(DraftKind::Login)
        };
        let e = encrypt_draft(&d, &enc).unwrap();
        assert_eq!(e.name, "enc:Bank");
        assert_eq!(
            e.data,
            EntryData::Login {
                username: None,
                password: some("enc:p"),
                totp: some("enc:t"),
                uris: vec![Uri {
                    uri: "enc:https://x".to_string(),
                    match_type: Some(UriMatchType::Exact),
                }],
            }
        );
        let f = |ty, name: Option<String>, value: Option<String>| Field {
            ty: Some(ty),
            name,
            value,
            linked_id: None,
        };
        assert_eq!(
            e.fields,
            vec![
                f(FieldType::Text, some("enc:n"), None),
                f(FieldType::Hidden, None, some("enc:v")),
                f(FieldType::Boolean, some("enc:b"), some("enc:false")),
                f(FieldType::Boolean, some("enc:on"), some("enc:true")),
            ]
        );
        assert_eq!(e.notes, None);
    }

    #[test]
    fn test_encrypt_draft_note() {
        let d = Draft {
            username: z("u"),
            password: z("p"),
            totp: z("t"),
            notes: z("hello"),
            uris: vec![DraftUri {
                uri: z("https://x"),
                match_type: None,
            }],
            ..draft(DraftKind::SecureNote)
        };
        let e = encrypt_draft(&d, &enc).unwrap();
        assert_eq!(e.data, EntryData::SecureNote);
        assert_eq!(e.notes, some("enc:hello"));
        assert_eq!(e.name, "enc:n");
    }

    #[test]
    fn test_encrypt_draft_name_required() {
        let d = Draft {
            name: z("   "),
            ..draft(DraftKind::Login)
        };
        let err = encrypt_draft(&d, &enc).err().unwrap();
        assert!(err.to_string().contains("name is required"));
    }

    fn connect_error() -> reqwest::Error {
        // bind then drop: nothing listens on the port
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        reqwest::blocking::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .post(format!("http://127.0.0.1:{port}/"))
            .send()
            .unwrap_err()
    }

    fn timeout_error() -> reqwest::Error {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let (_sock, _) = listener.accept().unwrap();
            // keep the socket open, never reply, until the client gave up
            let _ = rx.recv();
        });
        let err = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(std::time::Duration::from_millis(100))
            .build()
            .unwrap()
            .post(format!("http://{addr}/"))
            .send()
            .unwrap_err();
        tx.send(()).unwrap();
        server.join().unwrap();
        err
    }

    #[test]
    fn test_may_exist_classification() {
        let status = |status| Error::RequestFailed { status };
        assert!(!may_exist(&status(400)));
        assert!(!may_exist(&status(404)));
        assert!(may_exist(&status(500)));
        assert!(may_exist(&status(502)));
        assert!(may_exist(&status(201)));
        assert!(may_exist(&status(302)));
        assert!(!may_exist(&Error::RequestFailedWithMessage {
            status: 422,
            message: "bad".to_string(),
        }));
        assert!(!may_exist(&Error::UnsupportedEntryType));

        let connect = connect_error();
        assert!(connect.is_connect());
        assert!(!may_exist(&Error::Reqwest { source: connect }));

        let timeout = timeout_error();
        assert!(timeout.is_timeout());
        assert!(may_exist(&Error::Reqwest { source: timeout }));
    }

    #[test]
    fn test_outcome() {
        let created =
            outcome(Ok(some("id")), Err(anyhow::anyhow!("disk full")))
                .unwrap();
        assert_eq!(created.id, some("id"));
        assert_eq!(created.warning, some("saving tokens failed: disk full"));

        assert_eq!(
            outcome(Ok(None), Ok(())).unwrap(),
            Created {
                id: None,
                warning: None
            }
        );

        let err = outcome(
            Err(Error::RequestFailed { status: 400 }),
            Err(anyhow::anyhow!("disk full")),
        )
        .unwrap_err();
        assert!(!err.is::<MayExist>());
        assert!(err.to_string().contains("400"));

        let err = outcome(Err(Error::RequestFailed { status: 502 }), Ok(()))
            .unwrap_err();
        assert!(err.is::<MayExist>());
        assert!(err.to_string().contains("may have been created"));
    }

    #[test]
    fn test_draft_debug_hides_values() {
        let d = Draft {
            password: z("hunter2-secret"),
            ..draft(DraftKind::Login)
        };
        let s = format!("{d:?}");
        assert!(!s.contains("hunter2-secret"));
        assert!(s.contains("Login"));
    }
}
