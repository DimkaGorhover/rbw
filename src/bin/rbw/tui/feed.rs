use rbw::protocol::DecryptItem;
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Login,
    Card,
    Identity,
    Note,
    SshKey,
}

#[derive(Clone, Debug)]
pub struct ListEntry {
    pub id: String,
    pub name: String,
    pub user: Option<String>,
    pub folder: Option<String>,
    pub uris: Vec<String>,
    /// names of the custom fields that have a value; never the values
    pub field_names: Vec<String>,
    pub modified: Option<std::time::SystemTime>,
    pub kind: Kind,
    pub favorite: bool,
    pub reprompt: bool,
    pub has_totp: bool,
}

// production passes a closure over `crate::actions::decrypt_many`; tests
// pass a fake
pub type DecryptFn<'a> =
    &'a dyn Fn(
        Vec<DecryptItem>,
    ) -> anyhow::Result<Vec<Result<String, String>>>;

pub struct Field {
    pub label: String,
    pub value: FieldValue,
    /// the label is vault text (a custom field's name), never an icon name
    pub custom: bool,
}

#[derive(Clone)]
pub enum FieldValue {
    Plain(String),
    Secret(DecryptItem),
}

const UNDECRYPTABLE: &str = "<undecryptable>";

// vault text drawn in a single-line cell: no control chars, no line breaks
pub(super) fn one_line(s: &str) -> String {
    crate::commands::strip_unprintable(s).replace(['\n', '\t'], " ")
}

// folder names always decrypt with the user key: folders belong to the
// user's vault, not to an organization
pub(super) fn folder_item(cipherstring: &str) -> DecryptItem {
    DecryptItem {
        cipherstring: cipherstring.to_string(),
        entry_key: None,
        org_id: None,
    }
}

// one agent round trip, checked to answer each item
fn decrypt_all(
    items: Vec<DecryptItem>,
    decrypt: DecryptFn,
) -> anyhow::Result<Vec<Result<String, String>>> {
    if items.is_empty() {
        return Ok(vec![]);
    }
    let len = items.len();
    let out = decrypt(items)?;
    anyhow::ensure!(
        out.len() == len,
        "expected {len} decrypted values, got {}",
        out.len()
    );
    Ok(out)
}

fn kind(data: &rbw::db::EntryData) -> Kind {
    match data {
        rbw::db::EntryData::Login { .. } => Kind::Login,
        rbw::db::EntryData::Card { .. } => Kind::Card,
        rbw::db::EntryData::Identity { .. } => Kind::Identity,
        rbw::db::EntryData::SecureNote => Kind::Note,
        rbw::db::EntryData::SshKey { .. } => Kind::SshKey,
    }
}

// the list's encrypted cells, decrypted per entry in this order: name,
// then username, folder, uris and custom field names when present
fn list_items(entry: &rbw::db::Entry) -> Vec<DecryptItem> {
    let item = |s: &str| crate::commands::entry_item(entry, s);
    let mut items = vec![item(&entry.name)];
    if let rbw::db::EntryData::Login {
        username: Some(username),
        ..
    } = &entry.data
    {
        items.push(item(username));
    }
    items.extend(entry.folder.as_deref().map(folder_item));
    if let rbw::db::EntryData::Login { uris, .. } = &entry.data {
        items.extend(uris.iter().map(|uri| item(&uri.uri)));
    }
    items.extend(named_fields(entry).map(item));
    items
}

// the names of the fields `details` shows with a value
fn named_fields(entry: &rbw::db::Entry) -> impl Iterator<Item = &str> {
    entry
        .fields
        .iter()
        .filter(|f| f.value.is_some())
        .filter_map(|f| f.name.as_deref())
}

/// The unarchived entries, in db order.
pub fn entries(
    db: &rbw::db::Db,
    decrypt: DecryptFn,
) -> anyhow::Result<Vec<ListEntry>> {
    let active: Vec<_> =
        db.entries.iter().filter(|e| !e.is_archived()).collect();
    let batch = active.iter().flat_map(|e| list_items(e)).collect();
    let mut plain = decrypt_all(batch, decrypt)?.into_iter();
    // an undecryptable cell reads as None; the name has a placeholder
    let mut next = || plain.next().and_then(Result::ok).map(|s| one_line(&s));

    Ok(active
        .into_iter()
        .map(|entry| {
            // same order as list_items
            let name = next().unwrap_or_else(|| UNDECRYPTABLE.to_string());
            let (user, uris, has_totp) = match &entry.data {
                rbw::db::EntryData::Login {
                    username,
                    uris,
                    totp,
                    ..
                } => (
                    username.as_ref().and_then(|_| next()),
                    uris.len(),
                    totp.is_some(),
                ),
                _ => (None, 0, false),
            };
            let folder = entry.folder.as_ref().and_then(|_| next());
            let uris = (0..uris).filter_map(|_| next()).collect();
            let field_names =
                named_fields(entry).filter_map(|_| next()).collect();
            ListEntry {
                id: entry.id.clone(),
                name,
                user,
                folder,
                uris,
                field_names,
                // an unparseable date reads as undated
                modified: entry
                    .revision_date
                    .as_deref()
                    .and_then(|d| humantime::parse_rfc3339(d).ok()),
                kind: kind(&entry.data),
                favorite: entry.favorite,
                reprompt: entry.master_password_reprompt(),
                has_totp,
            }
        })
        .collect())
}

fn find<'a>(db: &'a rbw::db::Db, id: &str) -> Option<&'a rbw::db::Entry> {
    db.entries.iter().find(|e| e.id == id)
}

enum Label {
    Fixed(&'static str),
    // a custom field's name, decrypted with the plain values
    Encrypted(DecryptItem),
}

enum Value {
    Plain(DecryptItem),
    Secret(DecryptItem),
}

pub fn details(
    db: &rbw::db::Db,
    id: &str,
    decrypt: DecryptFn,
) -> anyhow::Result<Vec<Field>> {
    let entry = find(db, id)
        .ok_or_else(|| anyhow::anyhow!("no entry with id {id}"))?;
    let item = |s: &str| crate::commands::entry_item(entry, s);
    let mut specs = vec![];
    let mut add = |label: &'static str, s: &Option<String>, secret: bool| {
        if let Some(s) = s {
            let value = if secret {
                Value::Secret(item(s))
            } else {
                Value::Plain(item(s))
            };
            specs.push((Label::Fixed(label), value));
        }
    };
    match &entry.data {
        // the totp seed is never shown: only totp_item hands it out
        rbw::db::EntryData::Login {
            username, password, ..
        } => {
            add("Username", username, false);
            add("Password", password, true);
        }
        rbw::db::EntryData::Card {
            cardholder_name,
            number,
            brand,
            exp_month,
            exp_year,
            code,
        } => {
            add("Cardholder name", cardholder_name, false);
            add("Brand", brand, false);
            add("Expiry month", exp_month, false);
            add("Expiry year", exp_year, false);
            add("Number", number, true);
            add("Security code", code, true);
        }
        rbw::db::EntryData::Identity {
            title,
            first_name,
            middle_name,
            last_name,
            company,
            address1,
            address2,
            address3,
            city,
            state,
            postal_code,
            country,
            phone,
            email,
            ssn,
            license_number,
            passport_number,
            username,
        } => {
            add("Title", title, false);
            add("First name", first_name, false);
            add("Middle name", middle_name, false);
            add("Last name", last_name, false);
            add("Username", username, false);
            add("Email", email, false);
            add("Phone", phone, false);
            add("Company", company, false);
            add("Address", address1, false);
            add("Address", address2, false);
            add("Address", address3, false);
            add("City", city, false);
            add("State", state, false);
            add("Postal code", postal_code, false);
            add("Country", country, false);
            add("SSN", ssn, true);
            add("Passport number", passport_number, true);
            add("License number", license_number, true);
        }
        rbw::db::EntryData::SecureNote => {}
        rbw::db::EntryData::SshKey {
            private_key,
            public_key,
            fingerprint,
        } => {
            add("Public key", public_key, false);
            add("Fingerprint", fingerprint, false);
            add("Private key", private_key, true);
        }
    }
    if let rbw::db::EntryData::Login { uris, .. } = &entry.data {
        specs.extend(
            uris.iter().map(|uri| {
                (Label::Fixed("URI"), Value::Plain(item(&uri.uri)))
            }),
        );
    }
    // every custom field value is a secret, whatever its type; a linked
    // field has no value of its own
    for field in &entry.fields {
        if let Some(value) = &field.value {
            let label = field
                .name
                .as_ref()
                .map_or(Label::Fixed("Custom field"), |n| {
                    Label::Encrypted(item(n))
                });
            specs.push((label, Value::Secret(item(value))));
        }
    }
    if let Some(notes) = &entry.notes {
        specs.push((Label::Fixed("Notes"), Value::Secret(item(notes))));
    }

    // name and folder first, then every encrypted label and plain value
    let mut batch = vec![item(&entry.name)];
    batch.extend(entry.folder.as_deref().map(folder_item));
    for (label, value) in &specs {
        if let Label::Encrypted(i) = label {
            batch.push(i.clone());
        }
        if let Value::Plain(i) = value {
            batch.push(i.clone());
        }
    }
    let mut plain = decrypt_all(batch, decrypt)?.into_iter();
    let mut next = || plain.next().and_then(Result::ok).map(|s| one_line(&s));

    let mut fields = vec![Field {
        label: "Name".to_string(),
        custom: false,
        value: FieldValue::Plain(
            next().unwrap_or_else(|| UNDECRYPTABLE.to_string()),
        ),
    }];
    if entry.folder.is_some() {
        if let Some(folder) = next() {
            fields.push(Field {
                label: "Folder".to_string(),
                custom: false,
                value: FieldValue::Plain(folder),
            });
        }
    }
    for (label, value) in specs {
        let (label, custom) = match label {
            Label::Fixed(l) => (l.to_string(), false),
            Label::Encrypted(_) => {
                (next().unwrap_or_else(|| UNDECRYPTABLE.to_string()), true)
            }
        };
        let value = match value {
            // an undecryptable plain value is left out
            Value::Plain(_) => match next() {
                Some(v) => FieldValue::Plain(v),
                None => continue,
            },
            Value::Secret(i) => FieldValue::Secret(i),
        };
        fields.push(Field {
            label,
            value,
            custom,
        });
    }
    Ok(fields)
}

// for display only: control chars are neutralised, line breaks kept
pub fn reveal(
    items: &[DecryptItem],
    decrypt: DecryptFn,
) -> anyhow::Result<Vec<Zeroizing<String>>> {
    // wrap every plaintext before anything can fail, so an early return
    // wipes the rest too: the collect is what makes that happen
    #[allow(clippy::needless_collect)]
    let raw: Vec<_> = decrypt_all(items.to_vec(), decrypt)?
        .into_iter()
        .map(|res| res.map(Zeroizing::new))
        .collect();
    if !raw.is_empty() && raw.iter().all(Result::is_err) {
        let first = raw.into_iter().next().and_then(Result::err);
        return Err(crate::actions::DecryptRejected(
            first.unwrap_or_default(),
        )
        .into());
    }
    raw.into_iter()
        .map(|res| {
            let Ok(raw) = res else {
                return Ok(Zeroizing::new(UNDECRYPTABLE.to_string()));
            };
            let mut clean = Zeroizing::new(String::new());
            crate::commands::strip_unprintable_into(&raw, &mut clean);
            // one byte each way, so the exact capacity never reallocates
            let mut out = Zeroizing::new(String::with_capacity(clean.len()));
            out.extend(
                clean.chars().map(|c| if c == '\t' { ' ' } else { c }),
            );
            Ok(out)
        })
        .collect()
}

pub fn totp_item(db: &rbw::db::Db, id: &str) -> Option<DecryptItem> {
    let entry = find(db, id)?;
    match &entry.data {
        rbw::db::EntryData::Login {
            totp: Some(totp), ..
        } => Some(crate::commands::entry_item(entry, totp)),
        _ => None,
    }
}

// the login's own password, never a custom field named "Password"
pub fn password_item(db: &rbw::db::Db, id: &str) -> Option<DecryptItem> {
    let entry = find(db, id)?;
    match &entry.data {
        rbw::db::EntryData::Login {
            password: Some(password),
            ..
        } => Some(crate::commands::entry_item(entry, password)),
        _ => None,
    }
}

#[cfg(test)]
mod test {
    use super::*;

    fn login(id: &str, name: &str) -> rbw::db::Entry {
        rbw::db::Entry {
            id: id.to_string(),
            org_id: None,
            folder: None,
            folder_id: None,
            name: name.to_string(),
            data: rbw::db::EntryData::Login {
                username: Some(format!("{id}-user")),
                password: Some(format!("{id}-password")),
                totp: Some(format!("{id}-totp")),
                uris: vec![rbw::db::Uri {
                    uri: format!("{id}-uri"),
                    match_type: None,
                }],
            },
            fields: vec![],
            notes: None,
            history: vec![],
            key: None,
            master_password_reprompt: rbw::api::CipherRepromptType::None,
            archived_date: None,
            revision_date: None,
            favorite: false,
        }
    }

    fn db(entries: Vec<rbw::db::Entry>) -> rbw::db::Db {
        rbw::db::Db {
            entries,
            ..rbw::db::Db::default()
        }
    }

    // echoes each cipherstring as its plaintext and records every request
    fn echo(
        log: &std::cell::RefCell<Vec<Vec<String>>>,
    ) -> impl Fn(Vec<DecryptItem>) -> anyhow::Result<Vec<Result<String, String>>>
           + '_ {
        move |items| {
            log.borrow_mut()
                .push(items.iter().map(|i| i.cipherstring.clone()).collect());
            Ok(items.into_iter().map(|i| Ok(i.cipherstring)).collect())
        }
    }

    #[test]
    fn test_entries_skip_archived() {
        let mut archived = login("b", "archived");
        archived.archived_date = Some("2026-01-01T00:00:00Z".to_string());
        let db = db(vec![login("a", "kept"), archived]);
        let log = std::cell::RefCell::new(vec![]);
        let list = entries(&db, &echo(&log)).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "kept");
        assert_eq!(list[0].user.as_deref(), Some("a-user"));
        assert_eq!(list[0].uris, vec!["a-uri".to_string()]);
        assert!(list[0].has_totp);
        // one round trip, and never a password or totp seed
        assert_eq!(log.borrow().len(), 1);
        assert!(!log.borrow()[0]
            .iter()
            .any(|s| s.contains("password") || s.contains("totp")));
    }

    #[test]
    fn test_entries_keep_db_order() {
        let db = db(vec![
            login("a", "zeta"),
            login("b", "beta"),
            login("c", "gamma"),
        ]);
        let log = std::cell::RefCell::new(vec![]);
        let names: Vec<_> = entries(&db, &echo(&log))
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(names, ["zeta", "beta", "gamma"]);
    }

    fn field(name: Option<&str>, value: Option<&str>) -> rbw::db::Field {
        rbw::db::Field {
            ty: Some(rbw::api::FieldType::Text),
            name: name.map(str::to_string),
            value: value.map(str::to_string),
        }
    }

    #[test]
    fn test_entries_field_names() {
        let mut entry = login("a", "name");
        entry.fields = vec![
            field(Some("api"), Some("api-value")),
            field(Some("linked"), None),
            field(None, Some("anon-value")),
        ];
        let db = db(vec![entry]);
        let log = std::cell::RefCell::new(vec![]);
        let list = entries(&db, &echo(&log)).unwrap();
        assert_eq!(list[0].field_names, ["api"]);
        assert!(!log.borrow()[0].iter().any(|s| s.contains("value")));
    }

    #[test]
    fn test_entries_undecryptable_field_name() {
        let mut first = login("a", "first");
        first.fields = vec![
            field(Some("bad"), Some("v1")),
            field(Some("good"), Some("v2")),
        ];
        let mut second = login("b", "second");
        second.fields = vec![field(Some("other"), Some("v3"))];
        let db = db(vec![first, second]);
        let fake = |items: Vec<DecryptItem>| {
            Ok(items
                .into_iter()
                .map(|i| {
                    if i.cipherstring == "bad" {
                        Err("nope".to_string())
                    } else {
                        Ok(i.cipherstring)
                    }
                })
                .collect())
        };
        let list = entries(&db, &fake).unwrap();
        assert_eq!(list[0].field_names, ["good"]);
        assert_eq!(list[1].name, "second");
        assert_eq!(list[1].user.as_deref(), Some("b-user"));
        assert_eq!(list[1].field_names, ["other"]);
    }

    #[test]
    fn test_entries_modified() {
        let mut dated = login("a", "a");
        dated.revision_date =
            Some("2024-01-02T03:04:05.1234567Z".to_string());
        let mut garbage = login("b", "b");
        garbage.revision_date = Some("garbage".to_string());
        let db = db(vec![dated, garbage, login("c", "c")]);
        let log = std::cell::RefCell::new(vec![]);
        let list = entries(&db, &echo(&log)).unwrap();
        assert_eq!(
            list[0].modified,
            Some(
                std::time::UNIX_EPOCH
                    + std::time::Duration::new(1_704_164_645, 123_456_700)
            )
        );
        assert_eq!(list[1].modified, None);
        assert_eq!(list[2].modified, None);
    }

    #[test]
    fn test_entries_undecryptable_name() {
        let db = db(vec![login("a", "bad")]);
        let fake = |items: Vec<DecryptItem>| {
            Ok(items
                .into_iter()
                .map(|i| {
                    if i.cipherstring == "bad" {
                        Err("nope".to_string())
                    } else {
                        Ok(i.cipherstring)
                    }
                })
                .collect())
        };
        let list = entries(&db, &fake).unwrap();
        assert_eq!(list[0].name, "<undecryptable>");
    }

    #[test]
    fn test_details_secrets_not_decrypted() {
        let mut entry = login("a", "name");
        entry.notes = Some("a-notes".to_string());
        entry.folder = Some("a-folder".to_string());
        entry.fields = vec![rbw::db::Field {
            ty: Some(rbw::api::FieldType::Text),
            name: Some("a-fieldname".to_string()),
            value: Some("a-fieldvalue".to_string()),
        }];
        let db = db(vec![entry]);
        let log = std::cell::RefCell::new(vec![]);
        let fields = details(&db, "a", &echo(&log)).unwrap();

        assert_eq!(log.borrow().len(), 1);
        for s in &log.borrow()[0] {
            assert!(
                !["password", "totp", "notes", "fieldvalue"]
                    .iter()
                    .any(|secret| s.contains(secret)),
                "{s} was decrypted"
            );
        }
        let secrets: Vec<_> = fields
            .iter()
            .filter_map(|f| match &f.value {
                FieldValue::Secret(item) => {
                    Some((f.label.as_str(), item.cipherstring.as_str()))
                }
                FieldValue::Plain(_) => None,
            })
            .collect();
        assert_eq!(
            secrets,
            [
                ("Password", "a-password"),
                ("a-fieldname", "a-fieldvalue"),
                ("Notes", "a-notes"),
            ]
        );
        let plain: Vec<_> = fields
            .iter()
            .filter_map(|f| match &f.value {
                FieldValue::Plain(v) => Some((f.label.as_str(), v.as_str())),
                FieldValue::Secret(_) => None,
            })
            .collect();
        assert_eq!(
            plain,
            [
                ("Name", "name"),
                ("Folder", "a-folder"),
                ("Username", "a-user"),
                ("URI", "a-uri"),
            ]
        );
        assert_eq!(totp_item(&db, "a").unwrap().cipherstring, "a-totp");
        let custom: Vec<_> = fields
            .iter()
            .filter(|f| f.custom)
            .map(|f| f.label.as_str())
            .collect();
        assert_eq!(custom, ["a-fieldname"]);
    }

    #[test]
    fn test_details_card_and_identity_secrets() {
        let s = |v: &str| Some(v.to_string());
        let mut card = login("c", "card");
        card.data = rbw::db::EntryData::Card {
            cardholder_name: s("c-holder"),
            number: s("c-number"),
            brand: s("c-brand"),
            exp_month: None,
            exp_year: None,
            code: s("c-code"),
        };
        let mut ident = login("i", "ident");
        ident.data = rbw::db::EntryData::Identity {
            title: None,
            first_name: s("i-first"),
            middle_name: None,
            last_name: s("i-last"),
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
            ssn: s("i-ssn"),
            license_number: s("i-license"),
            passport_number: s("i-passport"),
            username: None,
        };
        let db = db(vec![card, ident]);
        for (id, plain, secret) in [
            ("c", &["c-holder"][..], &["c-number", "c-code"][..]),
            (
                "i",
                &["i-first", "i-last"][..],
                &["i-ssn", "i-passport", "i-license"][..],
            ),
        ] {
            let log = std::cell::RefCell::new(vec![]);
            let fields = details(&db, id, &echo(&log)).unwrap();
            for cs in secret {
                assert!(!log.borrow()[0].iter().any(|s| s == cs));
                assert!(fields.iter().any(|f| matches!(
                    &f.value,
                    FieldValue::Secret(i) if i.cipherstring == *cs
                )));
            }
            for v in plain {
                assert!(fields.iter().any(
                    |f| matches!(&f.value, FieldValue::Plain(p) if p == v)
                ));
            }
        }
    }

    #[test]
    fn test_reveal() {
        let log = std::cell::RefCell::new(vec![]);
        let items = vec![DecryptItem {
            cipherstring: "x\x1by".to_string(),
            entry_key: None,
            org_id: None,
        }];
        let out = reveal(&items, &echo(&log)).unwrap();
        assert_eq!(out[0].as_str(), "x\u{fffd}y");
        let fail = |_: Vec<DecryptItem>| Ok(vec![Err("nope".to_string())]);
        assert!(reveal(&items, &fail).is_err());
    }

    #[test]
    fn reveal_shows_tab_as_space() {
        let log = std::cell::RefCell::new(vec![]);
        let items = vec![DecryptItem {
            cipherstring: "root\thunter2\nx".to_string(),
            entry_key: None,
            org_id: None,
        }];
        let out = reveal(&items, &echo(&log)).unwrap();
        assert_eq!(out[0].as_str(), "root hunter2\nx");
    }

    #[test]
    fn test_reveal_partial() {
        let item = |s: &str| DecryptItem {
            cipherstring: s.to_string(),
            entry_key: None,
            org_id: None,
        };
        let items = vec![item("a"), item("b"), item("c")];
        let some = |items: Vec<DecryptItem>| {
            Ok(items
                .into_iter()
                .map(|i| {
                    if i.cipherstring == "b" {
                        Err("nope".to_string())
                    } else {
                        Ok(i.cipherstring)
                    }
                })
                .collect())
        };
        let out = reveal(&items, &some).unwrap();
        let out: Vec<_> = out.iter().map(|s| s.as_str()).collect();
        assert_eq!(out, ["a", UNDECRYPTABLE, "c"]);
        let all = |items: Vec<DecryptItem>| {
            Ok(items.iter().map(|_| Err("nope".to_string())).collect())
        };
        assert!(reveal(&items, &all).is_err());
        assert_eq!(reveal(&[], &all).unwrap().len(), 0);
    }

    #[test]
    fn test_feed_neutralises_control_chars() {
        let db = db(vec![login("a", "a\x1b[2J\nb")]);
        let log = std::cell::RefCell::new(vec![]);
        let list = entries(&db, &echo(&log)).unwrap();
        assert_eq!(list[0].name, "a\u{fffd}[2J b");
        let fields = details(&db, "a", &echo(&log)).unwrap();
        assert!(matches!(
            &fields[0].value,
            FieldValue::Plain(v) if v == "a\u{fffd}[2J b"
        ));
    }
}
