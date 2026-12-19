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
    // index in the fetched item, None for a row added in the form
    pub origin: Option<usize>,
}

// only Text, Hidden and Boolean are built
#[derive(Clone)]
pub struct DraftField {
    pub ty: FieldType,
    pub name: Zeroizing<String>,
    pub value: Zeroizing<String>,
    pub origin: Option<usize>,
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
        let value = field_value(f);
        if drops(f) {
            continue;
        }
        fields.push(rbw::db::Field {
            ty: Some(f.ty),
            name: opt(&f.name)?,
            value: opt(value)?,
        });
    }

    Ok(Encrypted {
        name: encrypt(name)?,
        data,
        fields,
        notes: opt(&draft.notes)?,
    })
}

// a Boolean is stored as "true" or "false"
fn field_value(f: &DraftField) -> &str {
    if f.ty == FieldType::Boolean {
        if f.value.as_str() == "true" {
            "true"
        } else {
            "false"
        }
    } else {
        f.value.as_str()
    }
}

// create's rule: a field without a name and without a value is not kept
fn drops(f: &DraftField) -> bool {
    f.name.is_empty() && (f.ty == FieldType::Boolean || f.value.is_empty())
}

pub fn uri_checksum(uri: &str) -> String {
    use sha2::Digest as _;
    rbw::base64::encode(sha2::Sha256::digest(uri.as_bytes()))
}

fn origin_row<'a, T>(
    rows: &'a [T],
    origin: impl Fn(&T) -> Option<usize>,
    i: usize,
    json: &[serde_json::Value],
    used: &mut std::collections::HashSet<usize>,
) -> anyhow::Result<(&'a T, serde_json::Value)> {
    if !used.insert(i) {
        return Err(anyhow::anyhow!("row origin {i} used twice"));
    }
    let row =
        rows.iter().find(|r| origin(r) == Some(i)).ok_or_else(|| {
            anyhow::anyhow!("row origin {i} is not in the item")
        })?;
    let obj = json.get(i).filter(|o| o.is_object()).ok_or_else(|| {
        anyhow::anyhow!("row origin {i} is not in the item")
    })?;
    Ok((row, obj.clone()))
}

// writes what differs between `old` (the item as fetched) and `new` into
// the raw cipher; unchanged values keep their ciphertext
pub fn apply_edit(
    cipher: &mut serde_json::Value,
    old: &Draft,
    new: &Draft,
    encrypt: &dyn Fn(&str) -> anyhow::Result<String>,
    now: &str,
) -> anyhow::Result<bool> {
    // indexing a non-object below would panic
    anyhow::ensure!(
        cipher.is_object()
            && (cipher["login"].is_object() || cipher["login"].is_null()),
        "unexpected response from the server"
    );
    let before = cipher.clone();
    let name = new.name.trim();
    if name.is_empty() {
        return Err(anyhow::anyhow!("name is required"));
    }
    // empty values are null, not empty ciphertexts
    let opt = |s: &str| -> anyhow::Result<serde_json::Value> {
        Ok(if s.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::json!(encrypt(s)?)
        })
    };

    if name != old.name.trim() {
        cipher["name"] = serde_json::json!(encrypt(name)?);
    }
    if new.notes != old.notes {
        cipher["notes"] = opt(&new.notes)?;
    }
    if new.folder_id != old.folder_id {
        cipher["folderId"] = serde_json::json!(new.folder_id);
    }

    if new.kind == DraftKind::Login {
        if new.username != old.username {
            cipher["login"]["username"] = opt(&new.username)?;
        }
        if new.totp != old.totp {
            cipher["login"]["totp"] = opt(&new.totp)?;
        }
        if new.password != old.password {
            set_password(cipher, opt(&new.password)?, now);
        }

        let same = |a: &DraftUri, b: &DraftUri| {
            a.origin == b.origin
                && a.uri == b.uri
                && a.match_type == b.match_type
        };
        if new.uris.len() != old.uris.len()
            || !new.uris.iter().zip(&old.uris).all(|(a, b)| same(a, b))
        {
            let json = cipher["login"]["uris"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let mut used = std::collections::HashSet::new();
            let mut uris = vec![];
            for u in &new.uris {
                let Some(i) = u.origin else {
                    if !u.uri.is_empty() {
                        uris.push(serde_json::json!({
                            "uri": encrypt(&u.uri)?,
                            "match": u.match_type,
                            "uriChecksum": encrypt(&uri_checksum(&u.uri))?,
                        }));
                    }
                    continue;
                };
                let (o, mut obj) =
                    origin_row(&old.uris, |r| r.origin, i, &json, &mut used)?;
                if u.uri != o.uri {
                    if u.uri.is_empty() {
                        continue; // cleared
                    }
                    obj["uri"] = serde_json::json!(encrypt(&u.uri)?);
                    obj["uriChecksum"] =
                        serde_json::json!(encrypt(&uri_checksum(&u.uri))?);
                }
                if u.match_type != o.match_type {
                    obj["match"] = serde_json::json!(u.match_type);
                }
                uris.push(obj);
            }
            if !uris.is_empty() || cipher["login"]["uris"].is_array() {
                cipher["login"]["uri"] = uris
                    .first()
                    .map_or(serde_json::Value::Null, |u| u["uri"].clone());
                cipher["login"]["uris"] = serde_json::Value::Array(uris);
            }
        }
    }

    let same = |a: &DraftField, b: &DraftField| {
        a.ty == b.ty && a.name == b.name && a.value == b.value
    };
    if new.fields.len() != old.fields.len()
        || !new
            .fields
            .iter()
            .zip(&old.fields)
            .all(|(a, b)| a.origin == b.origin && same(a, b))
    {
        // a hidden field that is gone, changed or no longer hidden keeps
        // its old secret in the history, as the official client does
        for o in &old.fields {
            if o.ty == FieldType::Hidden
                && !o.name.is_empty()
                && !o.value.is_empty()
                && !new.fields.iter().any(|f| {
                    f.ty == FieldType::Hidden
                        && f.name == o.name
                        && f.value == o.value
                })
            {
                let text =
                    Zeroizing::new(format!("{}: {}", *o.name, *o.value));
                push_history(cipher, serde_json::json!(encrypt(&text)?), now);
            }
        }
        let json = cipher["fields"].as_array().cloned().unwrap_or_default();
        let mut used = std::collections::HashSet::new();
        let mut fields = vec![];
        for f in &new.fields {
            let Some(i) = f.origin else {
                if !drops(f) {
                    fields.push(serde_json::json!({
                        "type": f.ty,
                        "name": opt(&f.name)?,
                        "value": opt(field_value(f))?,
                        "linkedId": null,
                    }));
                }
                continue;
            };
            let (o, mut obj) =
                origin_row(&old.fields, |r| r.origin, i, &json, &mut used)?;
            if shown_type(&obj).is_none() {
                return Err(anyhow::anyhow!("row origin {i} is not shown"));
            }
            if same(f, o) {
                fields.push(obj);
                continue;
            }
            let cleared = (f.name.is_empty() && !o.name.is_empty())
                || (f.value.is_empty() && !o.value.is_empty());
            if cleared && drops(f) {
                continue;
            }
            if f.ty != o.ty {
                obj["type"] = serde_json::json!(f.ty);
            }
            if f.name != o.name {
                obj["name"] = opt(&f.name)?;
            }
            if f.value != o.value
                || (f.ty != o.ty && f.ty == FieldType::Boolean)
            {
                obj["value"] = opt(field_value(f))?;
            }
            fields.push(obj);
        }
        // the form does not show Linked or untyped fields: keep them last
        fields.extend(
            json.iter()
                .filter(|f| f["type"].as_u64().is_none_or(|t| t > 2))
                .cloned(),
        );
        if !fields.is_empty() || cipher["fields"].is_array() {
            cipher["fields"] = serde_json::Value::Array(fields);
        }
    }

    Ok(*cipher != before)
}

pub fn outcome(
    post: rbw::error::Result<Option<String>>,
) -> anyhow::Result<Created> {
    match post {
        Ok(id) => Ok(Created { id }),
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

// an item fetched for editing: the raw JSON every save starts from, and
// the form's values
#[derive(Clone)]
pub struct Opened {
    pub cipher: serde_json::Value,
    pub draft: Draft,
}

// no values: the draft holds secrets
impl std::fmt::Debug for Opened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opened")
            .field("draft", &self.draft)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Updated {
    pub changed: bool,
}

// the server refused the update: the item changed since it was fetched
#[derive(Debug)]
pub struct Stale;

impl std::fmt::Display for Stale {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the item changed on the server")
    }
}

impl std::error::Error for Stale {}

// Vaultwarden and Bitwarden: "The client copy of this cipher is out of
// date. Resync the client and try again."
pub fn is_stale(e: &rbw::error::Error) -> bool {
    matches!(
        e,
        rbw::error::Error::RequestFailedWithMessage { status: 400, message }
            if message.to_lowercase().contains("out of date")
    )
}

pub fn kind_refusal(ty: u64) -> Option<&'static str> {
    match ty {
        3 => Some("editing cards is not supported: use the web vault"),
        4 => Some("editing identities is not supported: use the web vault"),
        5 => Some("editing SSH keys is not supported: use the web vault"),
        _ => None,
    }
}

// the ciphertexts a reprompt protects, to compare the fetched item with the
// agent's last sync
fn protected(
    cipher: &serde_json::Value,
) -> (Option<&str>, Option<&str>, Option<&str>, Vec<Option<&str>>) {
    let fields = cipher["fields"]
        .as_array()
        .map(|f| f.iter().map(|f| f["value"].as_str()).collect())
        .unwrap_or_default();
    (
        cipher["login"]["password"].as_str(),
        cipher["login"]["totp"].as_str(),
        cipher["notes"].as_str(),
        fields,
    )
}

fn local_protected(
    e: &rbw::db::Entry,
) -> (Option<&str>, Option<&str>, Option<&str>, Vec<Option<&str>>) {
    let (password, totp) = match &e.data {
        rbw::db::EntryData::Login { password, totp, .. } => {
            (password.as_deref(), totp.as_deref())
        }
        _ => (None, None),
    };
    (
        password,
        totp,
        e.notes.as_deref(),
        e.fields.iter().map(|f| f.value.as_deref()).collect(),
    )
}

// refuses an item the edit form must not open; nothing is decrypted yet
pub fn check_open(
    cipher: &serde_json::Value,
    local: Option<&rbw::db::Entry>,
    sync_hint: &str,
) -> anyhow::Result<()> {
    if !cipher.is_object() {
        return Err(anyhow::anyhow!("unexpected response from the server"));
    }
    // first: a blob item has no structured `login` to check
    if blob_encrypted(cipher) {
        return Err(anyhow::anyhow!(BLOB_REFUSAL));
    }
    let ty = cipher["type"]
        .as_u64()
        .filter(|t| (1..=5).contains(t))
        .ok_or_else(|| anyhow::anyhow!("unsupported item type"))?;
    if let Some(msg) = kind_refusal(ty) {
        return Err(anyhow::anyhow!(msg));
    }
    if ty == 1 && !cipher["login"].is_object() {
        return Err(anyhow::anyhow!("unexpected response from the server"));
    }
    if cipher["edit"] == false {
        return Err(anyhow::anyhow!("read-only: you cannot edit this item"));
    }
    if cipher["viewPassword"] == false {
        return Err(anyhow::anyhow!(
            "hidden password: you cannot edit this item"
        ));
    }
    // the agent prompts only for ciphertexts it saw at its last sync
    let reprompt = &cipher["reprompt"];
    let fetched = !(reprompt.is_null() || reprompt.as_u64() == Some(0));
    if fetched || local.is_some_and(rbw::db::Entry::master_password_reprompt)
    {
        let fresh = local.is_some_and(|l| {
            (!fetched || l.master_password_reprompt())
                && local_protected(l) == protected(cipher)
        });
        if !fresh {
            return Err(anyhow::anyhow!(
                "item changed on the server: {sync_hint}"
            ));
        }
    }
    Ok(())
}

pub const BLOB_REFUSAL: &str =
    "this item uses a newer format: edit it in the web vault";

// the server's Cipher.IsDataBlobEncrypted: all content sits in `data`, which
// a structured update (see prepare_cipher_update) would wipe
pub fn blob_encrypted(cipher: &serde_json::Value) -> bool {
    cipher["data"]
        .as_str()
        .and_then(|d| serde_json::from_str::<serde_json::Value>(d).ok())
        .is_some_and(|d| d.get("format_version").is_some())
}

// the only place the item's own key and organization are read
pub fn cipher_keys(
    cipher: &serde_json::Value,
) -> (Option<String>, Option<String>) {
    let s = |k: &str| cipher[k].as_str().map(str::to_string);
    (s("key"), s("organizationId"))
}

// Text, Hidden and Boolean: the fields the form shows
fn shown_type(field: &serde_json::Value) -> Option<FieldType> {
    match field["type"].as_u64()? {
        0 => Some(FieldType::Text),
        1 => Some(FieldType::Hidden),
        2 => Some(FieldType::Boolean),
        _ => None,
    }
}

// every value slot the form shows, in the order decrypt_items sends them
fn slots(cipher: &serde_json::Value) -> Vec<&serde_json::Value> {
    let mut v = vec![&cipher["name"], &cipher["notes"]];
    if cipher["type"] == 1 {
        let login = &cipher["login"];
        v.extend([&login["username"], &login["password"], &login["totp"]]);
        if let Some(uris) = login["uris"].as_array() {
            v.extend(uris.iter().map(|u| &u["uri"]));
        }
    }
    if let Some(fields) = cipher["fields"].as_array() {
        for f in fields.iter().filter(|f| shown_type(f).is_some()) {
            v.extend([&f["name"], &f["value"]]);
        }
    }
    v
}

pub fn decrypt_items(
    cipher: &serde_json::Value,
) -> Vec<rbw::protocol::DecryptItem> {
    let (entry_key, org_id) = cipher_keys(cipher);
    slots(cipher)
        .into_iter()
        .filter_map(serde_json::Value::as_str)
        .map(|s| rbw::protocol::DecryptItem {
            cipherstring: s.to_string(),
            entry_key: entry_key.clone(),
            org_id: org_id.clone(),
        })
        .collect()
}

// the inverse of decrypt_items: `plain` holds one result per item
pub fn draft_from(
    cipher: &serde_json::Value,
    plain: Vec<Result<String, String>>,
) -> anyhow::Result<Draft> {
    let mp = rbw::protocol::MASTER_PASSWORD_REQUIRED;
    if plain
        .iter()
        .any(|p| p.as_ref().is_err_and(|e| e.contains(mp)))
    {
        return Err(anyhow::anyhow!(mp));
    }
    let mut plain = plain.into_iter();
    let mut values = vec![];
    for slot in slots(cipher) {
        values.push(Zeroizing::new(if slot.is_string() {
            plain
                .next()
                .ok_or_else(|| anyhow::anyhow!("missing decrypted value"))?
                .map_err(|e| anyhow::anyhow!(e))?
        } else {
            String::new()
        }));
    }
    if plain.next().is_some() {
        return Err(anyhow::anyhow!("too many decrypted values"));
    }

    let mut values = values.into_iter();
    // unwrap is safe: slots gave one value per take below
    let mut take = || values.next().unwrap();
    let kind = match cipher["type"].as_u64() {
        Some(1) => DraftKind::Login,
        Some(2) => DraftKind::SecureNote,
        _ => return Err(anyhow::anyhow!("unsupported item type")),
    };
    let name = take();
    let notes = take();
    let mut d = Draft {
        kind,
        name,
        username: Zeroizing::default(),
        password: Zeroizing::default(),
        totp: Zeroizing::default(),
        notes,
        uris: vec![],
        fields: vec![],
        folder_id: cipher["folderId"].as_str().map(str::to_string),
    };
    if kind == DraftKind::Login {
        d.username = take();
        d.password = take();
        d.totp = take();
        if let Some(uris) = cipher["login"]["uris"].as_array() {
            for (i, u) in uris.iter().enumerate() {
                d.uris.push(DraftUri {
                    uri: take(),
                    // outside the form's choices: None here, kept in the JSON
                    match_type: serde_json::from_value(u["match"].clone())
                        .ok()
                        .flatten(),
                    origin: Some(i),
                });
            }
        }
    }
    if let Some(fields) = cipher["fields"].as_array() {
        for (i, f) in fields.iter().enumerate() {
            if let Some(ty) = shown_type(f) {
                d.fields.push(DraftField {
                    ty,
                    name: take(),
                    value: take(),
                    origin: Some(i),
                });
            }
        }
    }
    Ok(d)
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
    #[serde(default)]
    origin: Option<usize>,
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
    #[serde(default)]
    origin: Option<usize>,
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
                    origin: u.origin,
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
                        origin: f.origin,
                    })
                })
                .collect::<anyhow::Result<_>>()?,
            folder_id: d.folder_id,
        })
    }
}

// writes a new password and keeps the old one in the history
pub fn set_password(
    cipher: &mut serde_json::Value,
    new: serde_json::Value,
    now: &str,
) {
    let old = cipher["login"]["password"].take();
    cipher["login"]["password"] = new;
    cipher["login"]["passwordRevisionDate"] = serde_json::json!(now);
    if !old.is_null() {
        push_history(cipher, old, now);
    }
}

// puts `password` at the front of the history, creating the list if needed
fn push_history(
    cipher: &mut serde_json::Value,
    password: serde_json::Value,
    now: &str,
) {
    let history = &mut cipher["passwordHistory"];
    if !history.is_array() {
        *history = serde_json::Value::Array(vec![]);
    }
    let mut entry = serde_json::json!({"lastUsedDate": now});
    entry["password"] = password;
    // unwrap is safe because of the check above
    history.as_array_mut().unwrap().insert(0, entry);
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
            origin: None,
        }
    }

    #[allow(clippy::unnecessary_wraps)]
    fn some(s: &str) -> Option<String> {
        Some(s.to_string())
    }

    #[test]
    fn test_set_password_pushes_history() {
        let mut c = serde_json::json!({"login":{"password":"old"},"passwordHistory":null});
        set_password(&mut c, serde_json::json!("new"), "T");
        assert_eq!(c["login"]["password"], "new");
        assert_eq!(c["login"]["passwordRevisionDate"], "T");
        assert_eq!(
            c["passwordHistory"],
            serde_json::json!([{"lastUsedDate":"T","password":"old"}])
        );
    }

    #[test]
    fn test_set_password_from_null() {
        let mut c = serde_json::json!({"login":{"password":null}});
        set_password(&mut c, serde_json::json!("new"), "T");
        assert_eq!(c["login"]["password"], "new");
        assert_eq!(c["login"]["passwordRevisionDate"], "T");
        assert!(c.get("passwordHistory").is_none());
    }

    #[test]
    fn test_set_password_prepends() {
        let mut c = serde_json::json!({"login":{"password":"b"},"passwordHistory":[{"lastUsedDate":"S","password":"a"}]});
        set_password(&mut c, serde_json::json!("c"), "T");
        let h = c["passwordHistory"].as_array().unwrap();
        assert_eq!(h.len(), 2);
        assert_eq!(h[0]["password"], "b");
        assert_eq!(h[1]["password"], "a");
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
                    origin: None,
                },
                DraftUri {
                    uri: z("https://x"),
                    match_type: Some(UriMatchType::Exact),
                    origin: None,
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
                origin: None,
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
        let created = outcome(Ok(some("id"))).unwrap();
        assert_eq!(created.id, some("id"));

        assert_eq!(outcome(Ok(None)).unwrap(), Created { id: None });

        let err =
            outcome(Err(Error::RequestFailed { status: 400 })).unwrap_err();
        assert!(!err.is::<MayExist>());
        assert!(err.to_string().contains("400"));

        let err =
            outcome(Err(Error::RequestFailed { status: 502 })).unwrap_err();
        assert!(err.is::<MayExist>());
        assert!(err.to_string().contains("may have been created"));
    }

    #[allow(clippy::unnecessary_wraps)] // the shape apply_edit takes
    fn fake(s: &str) -> anyhow::Result<String> {
        Ok(format!("E({s})"))
    }

    fn duri(uri: &str, origin: Option<usize>) -> DraftUri {
        DraftUri {
            uri: z(uri),
            match_type: None,
            origin,
        }
    }

    fn ofield(
        ty: FieldType,
        name: &str,
        value: &str,
        origin: usize,
    ) -> DraftField {
        DraftField {
            origin: Some(origin),
            ..field(ty, name, value)
        }
    }

    fn fixture() -> (serde_json::Value, Draft) {
        let c = serde_json::json!({
            "type": 1,
            "name": "E(n)",
            "notes": "E(no)",
            "folderId": "f1",
            "login": {
                "username": "E(u)",
                "password": "E(p)",
                "totp": null,
                "uri": "E(https://a)",
                "uris": [
                    {"uri": "E(https://a)", "match": null, "uriChecksum": "C", "x": 1},
                    {"uri": "E()", "match": 7}
                ]
            },
            "fields": [
                {"type": 0, "name": "E(t)", "value": "E(tv)", "y": 1},
                {"type": 1, "name": "E(h)", "value": "E(hv)"},
                {"type": 2, "name": null, "value": "E(yes)"},
                {"type": 0, "name": "E(s)", "value": "E(sv)"},
                {"type": 3, "name": "E(l)", "value": null, "linkedId": 100},
                {"type": null, "name": "E(q)", "value": "E(qv)"}
            ],
            "passwordHistory": null
        });
        let old = Draft {
            kind: DraftKind::Login,
            name: z("n"),
            username: z("u"),
            password: z("p"),
            totp: z(""),
            notes: z("no"),
            uris: vec![duri("https://a", Some(0)), duri("", Some(1))],
            fields: vec![
                ofield(FieldType::Text, "t", "tv", 0),
                ofield(FieldType::Hidden, "h", "hv", 1),
                ofield(FieldType::Boolean, "", "yes", 2),
                ofield(FieldType::Text, "s", "sv", 3),
            ],
            folder_id: some("f1"),
        };
        (c, old)
    }

    fn apply(
        c: &serde_json::Value,
        old: &Draft,
        new: &Draft,
    ) -> anyhow::Result<(bool, serde_json::Value)> {
        let mut c = c.clone();
        let changed = apply_edit(&mut c, old, new, &fake, "T")?;
        Ok((changed, c))
    }

    #[test]
    fn test_uri_checksum_vector() {
        assert_eq!(
            uri_checksum("https://test.com"),
            "OWk2vQvwYD1nhLZdA+ltrpBWbDa2JmHyjUEWxRZSS8w="
        );
    }

    #[test]
    fn test_apply_unchanged() {
        let (c, old) = fixture();
        let (changed, after) = apply(&c, &old, &old.clone()).unwrap();
        assert!(!changed);
        assert_eq!(after, c);
    }

    #[test]
    fn test_apply_single_values() {
        let (c, old) = fixture();
        let mut new = old.clone();
        new.username = z("u2");
        let (changed, after) = apply(&c, &old, &new).unwrap();
        assert!(changed);
        let mut want = c.clone();
        want["login"]["username"] = serde_json::json!("E(u2)");
        assert_eq!(after, want);

        let mut new = old.clone();
        new.notes = z("");
        let (_, after) = apply(&c, &old, &new).unwrap();
        assert_eq!(after["notes"], serde_json::Value::Null);

        let mut new = old.clone();
        new.name = z("  n2 ");
        let (_, after) = apply(&c, &old, &new).unwrap();
        assert_eq!(after["name"], "E(n2)");

        let mut new = old.clone();
        new.name = z("  ");
        let err = apply(&c, &old, &new).unwrap_err();
        assert!(err.to_string().contains("name is required"));
    }

    #[test]
    fn test_apply_password_history() {
        let (c, old) = fixture();
        let mut new = old.clone();
        new.password = z("p2");
        let (_, after) = apply(&c, &old, &new).unwrap();
        assert_eq!(after["login"]["password"], "E(p2)");
        assert_eq!(
            after["passwordHistory"],
            serde_json::json!([{"lastUsedDate": "T", "password": "E(p)"}])
        );
        assert_eq!(after["login"]["passwordRevisionDate"], "T");

        // no password change: the date is not touched
        let mut new = old.clone();
        new.username = z("u2");
        let (_, after) = apply(&c, &old, &new).unwrap();
        assert!(after["login"].get("passwordRevisionDate").is_none());
    }

    #[test]
    fn test_apply_folder() {
        let (c, old) = fixture();
        let mut new = old.clone();
        new.folder_id = some("f2");
        let (_, after) = apply(&c, &old, &new).unwrap();
        assert_eq!(after["folderId"], "f2");
        new.folder_id = None;
        let (_, after) = apply(&c, &old, &new).unwrap();
        assert_eq!(after["folderId"], serde_json::Value::Null);
    }

    #[test]
    fn test_apply_uri_edit() {
        let (c, old) = fixture();
        let mut new = old.clone();
        new.uris[0].uri = z("https://b");
        let (_, after) = apply(&c, &old, &new).unwrap();
        let u = &after["login"]["uris"];
        assert_eq!(u[0]["uri"], "E(https://b)");
        assert_eq!(
            u[0]["uriChecksum"],
            format!("E({})", uri_checksum("https://b"))
        );
        assert_eq!(u[0]["x"], 1);
        assert_eq!(after["login"]["uri"], "E(https://b)");
        assert_eq!(u[1], c["login"]["uris"][1]);
        assert_eq!(u[1]["match"], 7);
    }

    #[test]
    fn test_apply_uri_add_remove_reorder() {
        let (c, old) = fixture();
        let orig = &c["login"]["uris"];

        let mut new = old.clone();
        new.uris = vec![
            DraftUri {
                match_type: Some(UriMatchType::Exact),
                ..duri("https://n", None)
            },
            old.uris[1].clone(),
        ];
        let (_, after) = apply(&c, &old, &new).unwrap();
        assert_eq!(
            after["login"]["uris"],
            serde_json::json!([
                {
                    "uri": "E(https://n)",
                    "match": 3,
                    "uriChecksum": format!("E({})", uri_checksum("https://n"))
                },
                orig[1]
            ])
        );
        assert_eq!(after["login"]["uri"], "E(https://n)");

        let mut new = old.clone();
        new.uris = vec![];
        let (_, after) = apply(&c, &old, &new).unwrap();
        assert_eq!(after["login"]["uris"], serde_json::json!([]));
        assert_eq!(after["login"]["uri"], serde_json::Value::Null);

        let mut new = old.clone();
        new.uris.swap(0, 1);
        let (_, after) = apply(&c, &old, &new).unwrap();
        assert_eq!(
            after["login"]["uris"],
            serde_json::json!([orig[1], orig[0]])
        );

        let mut new = old.clone();
        new.uris[0].uri = z("");
        let (_, after) = apply(&c, &old, &new).unwrap();
        assert_eq!(after["login"]["uris"], serde_json::json!([orig[1]]));
    }

    #[test]
    fn test_apply_match_only() {
        let (c, old) = fixture();
        let mut new = old.clone();
        new.uris[0].match_type = Some(UriMatchType::Host);
        let (_, after) = apply(&c, &old, &new).unwrap();
        let u = &after["login"]["uris"][0];
        assert_eq!(u["uri"], "E(https://a)");
        assert_eq!(u["uriChecksum"], "C");
        assert_eq!(u["match"], 1);
    }

    #[test]
    fn test_apply_keeps_untouched_rows() {
        let (c, old) = fixture();
        let mut new = old.clone();
        new.fields[0].value = z("tv2");
        let (_, after) = apply(&c, &old, &new).unwrap();
        assert_eq!(after["fields"][2], c["fields"][2]);
        assert_eq!(after["login"]["uris"], c["login"]["uris"]);
    }

    #[test]
    fn test_apply_keeps_hidden_fields() {
        let (c, old) = fixture();
        let mut new = old.clone();
        new.fields.push(field(FieldType::Text, "new", "nv"));
        let (_, after) = apply(&c, &old, &new).unwrap();
        let f = &c["fields"];
        assert_eq!(
            after["fields"],
            serde_json::json!([
                f[0],
                f[1],
                f[2],
                f[3],
                {"type": 0, "name": "E(new)", "value": "E(nv)", "linkedId": null},
                f[4],
                f[5]
            ])
        );
    }

    fn hist(c: &serde_json::Value) -> Vec<String> {
        c["passwordHistory"].as_array().map_or(vec![], |a| {
            a.iter()
                .map(|e| e["password"].as_str().unwrap().into())
                .collect()
        })
    }

    #[test]
    fn hidden_change_goes_to_history() {
        let (c, old) = fixture();
        let mut new = old.clone();
        new.fields[1].value = z("hv2");
        let (_, after) = apply(&c, &old, &new).unwrap();
        assert_eq!(hist(&after), ["E(h: hv)"]);
        assert_eq!(after["passwordHistory"][0]["lastUsedDate"], "T");
    }

    #[test]
    fn hidden_removal_goes_to_history() {
        let (c, old) = fixture();
        let mut new = old.clone();
        new.fields.remove(1);
        let (_, after) = apply(&c, &old, &new).unwrap();
        assert_eq!(hist(&after), ["E(h: hv)"]);
        assert_eq!(after["passwordHistory"][0]["lastUsedDate"], "T");
    }

    #[test]
    fn hidden_rename_goes_to_history() {
        let (c, old) = fixture();
        let mut new = old.clone();
        new.fields[1].name = z("k");
        let (_, after) = apply(&c, &old, &new).unwrap();
        assert_eq!(hist(&after), ["E(h: hv)"]);
    }

    #[test]
    fn hidden_to_text_goes_to_history() {
        let (c, old) = fixture();
        let mut new = old.clone();
        new.fields[1].ty = FieldType::Text;
        let (_, after) = apply(&c, &old, &new).unwrap();
        assert_eq!(hist(&after), ["E(h: hv)"]);
    }

    #[test]
    fn hidden_reorder_adds_no_history() {
        let (mut c, mut old) = fixture();
        c["fields"] = serde_json::json!([
            {"type": 1, "name": "E(h)", "value": "E(hv)"},
            {"type": 1, "name": "E(g)", "value": "E(gv)"}
        ]);
        old.fields = vec![
            ofield(FieldType::Hidden, "h", "hv", 0),
            ofield(FieldType::Hidden, "g", "gv", 1),
        ];
        let mut new = old.clone();
        new.fields.swap(0, 1);
        let (changed, after) = apply(&c, &old, &new).unwrap();
        assert!(changed);
        assert!(after["passwordHistory"].is_null());
    }

    #[test]
    fn text_change_adds_no_history() {
        let (c, old) = fixture();
        let mut new = old.clone();
        new.fields[0].value = z("tv2");
        let (_, after) = apply(&c, &old, &new).unwrap();
        assert!(after["passwordHistory"].is_null());
    }

    #[test]
    fn password_and_hidden_change() {
        let (c, old) = fixture();
        let mut new = old.clone();
        new.password = z("p2");
        new.fields[1].value = z("hv2");
        let (_, after) = apply(&c, &old, &new).unwrap();
        assert_eq!(hist(&after), ["E(h: hv)", "E(p)"]);
    }

    #[test]
    fn test_apply_field_type_to_boolean() {
        let (c, old) = fixture();
        let mut new = old.clone();
        new.fields[0].ty = FieldType::Boolean;
        let (_, after) = apply(&c, &old, &new).unwrap();
        assert_eq!(after["fields"][0]["type"], 2);
        assert_eq!(after["fields"][0]["value"], "E(false)");
        assert_eq!(after["fields"][0]["name"], "E(t)");
    }

    #[test]
    fn test_apply_toggle_unnamed_boolean() {
        let (c, old) = fixture();
        let mut new = old.clone();
        new.fields[2].value = z("true");
        let (_, after) = apply(&c, &old, &new).unwrap();
        assert_eq!(after["fields"][2]["value"], "E(true)");
        assert_eq!(after["fields"][2]["name"], serde_json::Value::Null);

        let mut new = old.clone();
        new.fields[0].name = z("");
        new.fields[0].value = z("");
        let (_, after) = apply(&c, &old, &new).unwrap();
        let f = &c["fields"];
        assert_eq!(
            after["fields"],
            serde_json::json!([f[1], f[2], f[3], f[4], f[5]])
        );
    }

    #[test]
    fn test_apply_untouched_newline_value() {
        let (mut c, mut old) = fixture();
        c["fields"][3]["value"] = serde_json::json!("E(a\nb)");
        old.fields[3].value = z("a\nb");
        let mut new = old.clone();
        new.fields[0].value = z("tv2");
        let (_, after) = apply(&c, &old, &new).unwrap();
        assert_eq!(after["fields"][3], c["fields"][3]);
    }

    #[test]
    fn test_apply_creates_containers() {
        let c = serde_json::json!({
            "type": 1,
            "name": "E(n)",
            "login": {"username": null, "password": null},
            "fields": null
        });
        let old = Draft {
            folder_id: None,
            ..draft(DraftKind::Login)
        };
        let mut new = old.clone();
        new.fields.push(field(FieldType::Hidden, "k", "v"));
        new.uris.push(duri("https://n", None));
        let (changed, after) = apply(&c, &old, &new).unwrap();
        assert!(changed);
        assert_eq!(after["fields"].as_array().unwrap().len(), 1);
        assert_eq!(after["login"]["uris"].as_array().unwrap().len(), 1);
        assert_eq!(after["login"]["uri"], "E(https://n)");
    }

    #[test]
    fn test_apply_bad_origin() {
        let (c, old) = fixture();
        let mut new = old.clone();
        new.fields[0].origin = Some(99);
        assert!(apply(&c, &old, &new).is_err());

        let mut new = old.clone();
        new.fields[1].origin = Some(0);
        assert!(apply(&c, &old, &new).is_err());

        let mut new = old.clone();
        new.fields.push(ofield(FieldType::Text, "l", "", 4));
        assert!(apply(&c, &old, &new).is_err());

        let mut new = old.clone();
        new.uris[1].origin = Some(0);
        assert!(apply(&c, &old, &new).is_err());
    }

    #[test]
    fn test_apply_note_ignores_login() {
        let c = serde_json::json!({"type": 2, "name": "E(n)", "notes": null});
        let old = draft(DraftKind::SecureNote);
        let mut new = old.clone();
        new.notes = z("hi");
        new.username = z("u");
        new.password = z("p");
        new.uris.push(duri("https://n", None));
        let (changed, after) = apply(&c, &old, &new).unwrap();
        assert!(changed);
        assert_eq!(after["notes"], "E(hi)");
        assert!(after.get("login").is_none());
        assert!(after.get("passwordHistory").is_none());
    }

    #[test]
    fn test_apply_field_extra_keys() {
        let (c, old) = fixture();
        let mut new = old.clone();
        new.fields[0].value = z("tv2");
        let (_, after) = apply(&c, &old, &new).unwrap();
        assert_eq!(after["fields"][0]["value"], "E(tv2)");
        assert_eq!(after["fields"][0]["y"], 1);
    }

    #[test]
    fn test_apply_boolean_yes_untouched() {
        let (c, old) = fixture();
        let mut new = old.clone();
        new.fields[1].value = z("hv2");
        let (_, after) = apply(&c, &old, &new).unwrap();
        assert_eq!(after["fields"][2]["value"], "E(yes)");
    }

    #[test]
    fn test_apply_field_removed() {
        let (c, old) = fixture();
        let mut new = old.clone();
        new.fields.remove(3);
        let (_, after) = apply(&c, &old, &new).unwrap();
        let f = &c["fields"];
        assert_eq!(
            after["fields"],
            serde_json::json!([f[0], f[1], f[2], f[4], f[5]])
        );
    }

    #[test]
    fn test_apply_uri_text_keeps_odd_match() {
        let (c, old) = fixture();
        let mut new = old.clone();
        new.uris[1].uri = z("https://c");
        let (_, after) = apply(&c, &old, &new).unwrap();
        let u = &after["login"]["uris"][1];
        assert_eq!(u["uri"], "E(https://c)");
        assert_eq!(u["match"], 7);
        assert_eq!(after["login"]["uri"], "E(https://a)");
    }

    #[test]
    fn test_apply_swap_origins() {
        let (c, old) = fixture();
        let mut new = old.clone();
        new.fields.swap(0, 1);
        let (_, after) = apply(&c, &old, &new).unwrap();
        let f = &c["fields"];
        assert_eq!(
            after["fields"],
            serde_json::json!([f[1], f[0], f[2], f[3], f[4], f[5]])
        );
    }

    #[test]
    fn test_apply_twice_from_same_json() {
        let (c, old) = fixture();
        let mut new = old.clone();
        new.password = z("p2");
        for _ in 0..2 {
            let (_, after) = apply(&c, &old, &new).unwrap();
            assert_eq!(after["passwordHistory"].as_array().unwrap().len(), 1);
        }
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

    #[test]
    fn test_apply_rejects_bad_shapes() {
        let (_, old) = fixture();
        let mut new = old.clone();
        new.name = z("n2");
        let mut c = serde_json::json!("str");
        assert!(apply_edit(&mut c, &old, &new, &fake, "T").is_err());
        let mut c =
            serde_json::json!({"type": 1, "name": "E(n)", "login": 5});
        assert!(apply_edit(&mut c, &old, &new, &fake, "T").is_err());
    }

    #[test]
    fn test_apply_origin_on_hidden_field() {
        let (c, mut old) = fixture();
        for i in [4, 5] {
            old.fields[3].origin = Some(i);
            let mut new = old.clone();
            new.fields[3].value = z("x");
            assert!(apply(&c, &old, &new).is_err());
        }
    }

    #[test]
    fn test_is_stale() {
        let msg = |status, m: &str| Error::RequestFailedWithMessage {
            status,
            message: m.to_string(),
        };
        assert!(is_stale(&msg(
            400,
            "The client copy of this cipher is out of date. Resync the client and try again."
        )));
        assert!(!is_stale(&msg(400, "Invalid data")));
        assert!(!is_stale(&Error::RequestFailed { status: 500 }));
        assert!(!is_stale(&Error::Reqwest {
            source: connect_error()
        }));
    }

    fn open_err(c: &serde_json::Value) -> String {
        check_open(c, None, "x").unwrap_err().to_string()
    }

    #[test]
    fn test_blob_encrypted() {
        let data = |d: serde_json::Value| serde_json::json!({ "data": d });
        assert!(blob_encrypted(&data(r#"{"format_version":2}"#.into())));
        assert!(!blob_encrypted(&data(r#"{"name":"2.a|b|c"}"#.into())));
        assert!(!blob_encrypted(&data(
            r#"{"x":{"format_version":2}}"#.into()
        )));
        assert!(!blob_encrypted(&data("not json".into())));
        assert!(!blob_encrypted(&data(
            serde_json::json!({"format_version": 2})
        )));
        assert!(!blob_encrypted(&serde_json::json!({})));
    }

    #[test]
    fn test_check_open_refusals() {
        let refusals = [
            (3, "editing cards is not supported: use the web vault"),
            (4, "editing identities is not supported: use the web vault"),
            (5, "editing SSH keys is not supported: use the web vault"),
        ];
        for (ty, msg) in refusals {
            assert_eq!(kind_refusal(ty), Some(msg));
            assert_eq!(open_err(&serde_json::json!({"type": ty})), msg);
        }
        assert_eq!(kind_refusal(1), None);
        assert_eq!(
            open_err(&serde_json::json!({"type": 9})),
            "unsupported item type"
        );
        assert_eq!(open_err(&serde_json::json!({})), "unsupported item type");
        assert_eq!(
            open_err(&serde_json::json!({"type": 2, "edit": false})),
            "read-only: you cannot edit this item"
        );
        assert_eq!(
            open_err(&serde_json::json!({"type": 2, "viewPassword": false})),
            "hidden password: you cannot edit this item"
        );
        assert_eq!(
            open_err(&serde_json::json!({
                "type": 1,
                "data": r#"{"format_version":2,"blob":"2.x|y|z"}"#
            })),
            BLOB_REFUSAL
        );
        // legacy field-level data is editable
        assert!(check_open(
            &serde_json::json!({"type": 2, "data": r#"{"name":"2.a|b|c"}"#}),
            None,
            "x"
        )
        .is_ok());
        assert!(
            check_open(&serde_json::json!({"type": 2}), None, "x").is_ok()
        );
        assert!(check_open(
            &serde_json::json!({"type": 2, "edit": true, "viewPassword": true}),
            None, "x")
        .is_ok());
        let e = check_open(
            &serde_json::json!({"type": 1, "login": null}),
            None,
            "x",
        )
        .unwrap_err();
        assert_eq!(e.to_string(), "unexpected response from the server");
        assert!(check_open(
            &serde_json::json!({"type": 1, "login": {}}),
            None,
            "x"
        )
        .is_ok());
        assert_eq!(
            open_err(&serde_json::json!("oops")),
            "unexpected response from the server"
        );
    }

    fn local(reprompt: bool, password: &str) -> rbw::db::Entry {
        rbw::db::Entry {
            id: "id".to_string(),
            org_id: None,
            folder: None,
            folder_id: None,
            name: "N".to_string(),
            data: EntryData::Login {
                username: None,
                password: some(password),
                totp: None,
                uris: vec![],
            },
            fields: vec![Field {
                ty: Some(FieldType::Text),
                name: None,
                value: some("V"),
            }],
            notes: some("NO"),
            history: vec![],
            key: None,
            master_password_reprompt: if reprompt {
                rbw::api::CipherRepromptType::Password
            } else {
                rbw::api::CipherRepromptType::None
            },
            archived_date: None,
            revision_date: None,
            favorite: false,
        }
    }

    #[test]
    fn test_check_open_stale_protected() {
        const HINT: &str = "run `rbw sync`, then edit again";
        let fetched = |reprompt, password: &str| {
            serde_json::json!({
                "type": 1,
                "reprompt": reprompt,
                "notes": "NO",
                "login": {"password": password, "totp": null},
                "fields": [{"type": 0, "name": null, "value": "V"}]
            })
        };
        let stale =
            "item changed on the server: run `rbw sync`, then edit again";
        let err = |c: &serde_json::Value, l: Option<&rbw::db::Entry>| {
            check_open(c, l, HINT).unwrap_err().to_string()
        };
        assert!(check_open(&fetched(1, "P"), Some(&local(true, "P")), "x")
            .is_ok());
        assert_eq!(err(&fetched(1, "P2"), Some(&local(true, "P"))), stale);
        assert_eq!(err(&fetched(1, "P"), Some(&local(false, "P"))), stale);
        assert_eq!(err(&fetched(1, "P"), None), stale);
        assert!(check_open(
            &serde_json::json!({"type": 1, "login": {}, "reprompt": 0}),
            None,
            "x"
        )
        .is_ok());
        assert!(check_open(
            &fetched(0, "P2"),
            Some(&local(false, "P")),
            HINT
        )
        .is_ok());
        assert_eq!(err(&fetched(0, "P2"), Some(&local(true, "P"))), stale);

        let mut c = fetched(1, "P");
        c["fields"][0]["value"] = serde_json::json!("V2");
        assert_eq!(err(&c, Some(&local(true, "P"))), stale);
        let mut c = fetched(1, "P");
        c["notes"] = serde_json::Value::Null;
        assert_eq!(err(&c, Some(&local(true, "P"))), stale);
    }

    #[test]
    fn test_cipher_keys() {
        assert_eq!(
            cipher_keys(
                &serde_json::json!({"key": "K", "organizationId": "O"})
            ),
            (some("K"), some("O"))
        );
        assert_eq!(
            cipher_keys(
                &serde_json::json!({"key": null, "organizationId": null})
            ),
            (None, None)
        );
        assert_eq!(cipher_keys(&serde_json::json!({})), (None, None));
    }

    #[test]
    fn test_decrypt_items_carry_keys() {
        let (mut c, _) = fixture();
        c["key"] = serde_json::json!("K");
        c["organizationId"] = serde_json::json!("O");
        let items = decrypt_items(&c);
        let strings: Vec<&str> =
            items.iter().map(|i| i.cipherstring.as_str()).collect();
        assert_eq!(
            strings,
            [
                "E(n)",
                "E(no)",
                "E(u)",
                "E(p)",
                "E(https://a)",
                "E()",
                "E(t)",
                "E(tv)",
                "E(h)",
                "E(hv)",
                "E(yes)",
                "E(s)",
                "E(sv)"
            ]
        );
        assert!(!strings.contains(&"E(l)"));
        for i in &items {
            assert_eq!(i.entry_key, some("K"));
            assert_eq!(i.org_id, some("O"));
        }
    }

    fn plain(c: &serde_json::Value) -> Vec<Result<String, String>> {
        decrypt_items(c)
            .into_iter()
            .map(|i| {
                Ok(i.cipherstring
                    .strip_prefix("E(")
                    .and_then(|s| s.strip_suffix(')'))
                    .unwrap()
                    .to_string())
            })
            .collect()
    }

    fn shape(d: &Draft) -> String {
        let uris: Vec<_> = d
            .uris
            .iter()
            .map(|u| (u.uri.as_str(), u.match_type, u.origin))
            .collect();
        let fields: Vec<_> = d
            .fields
            .iter()
            .map(|f| (f.ty, f.name.as_str(), f.value.as_str(), f.origin))
            .collect();
        format!(
            "{:?} {} {} {} {} {} {uris:?} {fields:?} {:?}",
            d.kind,
            d.name.as_str(),
            d.username.as_str(),
            d.password.as_str(),
            d.totp.as_str(),
            d.notes.as_str(),
            d.folder_id
        )
    }

    #[test]
    fn test_draft_from_round_trip() {
        let (c, old) = fixture();
        let d = draft_from(&c, plain(&c)).unwrap();
        assert_eq!(shape(&d), shape(&old));

        let note = serde_json::json!({"type": 2, "name": "E(x)", "notes": null,
            "login": {"username": "E(u)"}});
        let d = draft_from(&note, plain(&note)).unwrap();
        assert_eq!(d.kind, DraftKind::SecureNote);
        assert_eq!(d.name.as_str(), "x");
        assert!(d.username.is_empty());

        let mut p = plain(&c);
        p[1] = Err("bad mac".to_string());
        p[3] = Err(rbw::protocol::MASTER_PASSWORD_REQUIRED.to_string());
        let e = draft_from(&c, p).unwrap_err().to_string();
        assert!(e.contains(rbw::protocol::MASTER_PASSWORD_REQUIRED));

        let mut p = plain(&c);
        p[2] = Err("bad mac".to_string());
        let e = draft_from(&c, p).unwrap_err().to_string();
        assert!(e.contains("bad mac"));

        let mut c2 = c;
        c2["login"]["uris"][0]["match"] = serde_json::json!(3);
        let d = draft_from(&c2, plain(&c2)).unwrap();
        assert_eq!(d.uris[0].match_type, Some(UriMatchType::Exact));
        assert_eq!(d.uris[1].match_type, None); // match 7
    }
}
