use std::{fmt::Write as _, io::Write as _, os::unix::ffi::OsStrExt as _};

use anyhow::Context as _;

const MISSING_CONFIG_HELP: &str =
    "Before using rbw, you must configure the email address you would like to \
    use to log in to the server by running:\n\n    \
        rbw config set email <email>\n\n\
    Additionally, if you are using a self-hosted installation, you should \
    run:\n\n    \
        rbw config set base_url <url>\n\n\
    and, if your server has a non-default identity url:\n\n    \
        rbw config set identity_url <url>\n";

#[derive(Debug, Clone)]
pub enum Needle {
    Name(String),
    Uri(url::Url),
    Uuid(uuid::Uuid, String),
}

impl std::fmt::Display for Needle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let value = match &self {
            Self::Name(name) => name.clone(),
            Self::Uri(uri) => uri.to_string(),
            Self::Uuid(_, s) => s.clone(),
        };
        write!(f, "{value}")
    }
}

#[allow(clippy::unnecessary_wraps)]
pub fn parse_needle(arg: &str) -> Result<Needle, std::convert::Infallible> {
    if let Ok(uuid) = uuid::Uuid::parse_str(arg) {
        return Ok(Needle::Uuid(uuid, arg.to_string()));
    }
    if let Ok(url) = url::Url::parse(arg) {
        if url.is_special() {
            return Ok(Needle::Uri(url));
        }
    }

    Ok(Needle::Name(arg.to_string()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Field {
    Notes,
    Username,
    Password,
    Totp,
    Uris,
    City,
    State,
    PostalCode,
    Country,
    Phone,
    Ssn,
    License,
    Passport,
    CardNumber,
    Expiration,
    ExpMonth,
    ExpYear,
    Cvv,
    Cardholder,
    Brand,
    Name,
    Email,
    Address,
    Address1,
    Address2,
    Address3,
    Fingerprint,
    PublicKey,
    PrivateKey,
    Title,
    FirstName,
    MiddleName,
    LastName,
}

impl std::str::FromStr for Field {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.to_lowercase().as_str() {
            "notes" | "note" => Self::Notes,
            "username" | "user" => Self::Username,
            "password" => Self::Password,
            "totp" | "code" => Self::Totp,
            "uris" | "urls" | "sites" => Self::Uris,
            "city" => Self::City,
            "state" => Self::State,
            "postcode" | "zipcode" | "zip" => Self::PostalCode,
            "country" => Self::Country,
            "phone" => Self::Phone,
            "ssn" => Self::Ssn,
            "license" => Self::License,
            "passport" => Self::Passport,
            "number" | "card" => Self::CardNumber,
            "exp" => Self::Expiration,
            "exp_month" | "month" => Self::ExpMonth,
            "exp_year" | "year" => Self::ExpYear,
            // the word "code" got preceeded by Totp
            "cvv" => Self::Cvv,
            "cardholder" | "cardholder_name" => Self::Cardholder,
            "brand" | "type" => Self::Brand,
            "name" => Self::Name,
            "email" => Self::Email,
            "address1" => Self::Address1,
            "address2" => Self::Address2,
            "address3" => Self::Address3,
            "address" => Self::Address,
            "fingerprint" => Self::Fingerprint,
            "public_key" => Self::PublicKey,
            "private_key" => Self::PrivateKey,
            "title" => Self::Title,
            "first_name" => Self::FirstName,
            "middle_name" => Self::MiddleName,
            "last_name" => Self::LastName,
            _ => anyhow::bail!("unknown field {s}"),
        })
    }
}

impl Field {
    fn as_str(&self) -> &str {
        match self {
            Self::Notes => "notes",
            Self::Username => "username",
            Self::Password => "password",
            Self::Totp => "totp",
            Self::Uris => "uris",
            Self::City => "city",
            Self::State => "state",
            Self::PostalCode => "postcode",
            Self::Country => "country",
            Self::Phone => "phone",
            Self::Ssn => "ssn",
            Self::License => "license",
            Self::Passport => "passport",
            Self::CardNumber => "number",
            Self::Expiration => "exp",
            Self::ExpMonth => "exp_month",
            Self::ExpYear => "exp_year",
            Self::Cvv => "cvv",
            Self::Cardholder => "cardholder",
            Self::Brand => "brand",
            Self::Name => "name",
            Self::Email => "email",
            Self::Address1 => "address1",
            Self::Address2 => "address2",
            Self::Address3 => "address3",
            Self::Address => "address",
            Self::Fingerprint => "fingerprint",
            Self::PublicKey => "public_key",
            Self::PrivateKey => "private_key",
            Self::Title => "title",
            Self::FirstName => "first_name",
            Self::MiddleName => "middle_name",
            Self::LastName => "last_name",
        }
    }
}

impl std::fmt::Display for Field {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, serde::Serialize)]
struct DecryptedListCipher {
    id: String,
    name: Option<String>,
    user: Option<String>,
    folder: Option<String>,
    uris: Option<Vec<String>>,
    #[serde(rename = "type")]
    entry_type: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(test, derive(Eq, PartialEq))]
struct DecryptedSearchCipher {
    id: String,
    #[serde(rename = "type")]
    entry_type: String,
    folder: Option<String>,
    name: String,
    user: Option<String>,
    uris: Vec<(String, Option<rbw::api::UriMatchType>)>,
    // notes and searchable field values, only filled for `search`
    text: Vec<String>,
}

fn match_str(
    field: &str,
    term: &str,
    ignore_case: bool,
    exact: bool,
) -> bool {
    match (ignore_case, exact) {
        (true, true) => field.to_lowercase() == term.to_lowercase(),
        (true, false) => field.to_lowercase().contains(&term.to_lowercase()),
        (false, true) => field == term,
        (false, false) => field.contains(term),
    }
}

impl DecryptedSearchCipher {
    fn display_name(&self) -> String {
        self.user.as_ref().map_or_else(
            || self.name.clone(),
            |user| format!("{user}@{}", self.name),
        )
    }

    fn matches(
        &self,
        needle: &Needle,
        username: Option<&str>,
        folder: Option<&str>,
        ignore_case: bool,
        strict_username: bool,
        strict_folder: bool,
        exact: bool,
    ) -> bool {
        if strict_folder && folder.is_none() && self.folder.is_some() {
            return false;
        }
        if strict_username && username.is_none() && self.user.is_some() {
            return false;
        }
        if !self.matches_owner(username, folder, ignore_case, exact) {
            return false;
        }

        match needle {
            // an id is looked up by find_by_uuid; here it is only a name
            Needle::Name(name) | Needle::Uuid(_, name) => {
                if !match_str(&self.name, name, ignore_case, exact) {
                    return false;
                }
            }
            Needle::Uri(given_uri) => {
                if self.uris.iter().all(|(uri, match_type)| {
                    !matches_url(uri, *match_type, given_uri)
                }) {
                    return false;
                }
            }
        }

        true
    }

    // the given user and folder must match the entry's; a missing one
    // matches anything here, `matches` applies the strict rules itself
    fn matches_owner(
        &self,
        username: Option<&str>,
        folder: Option<&str>,
        ignore_case: bool,
        exact: bool,
    ) -> bool {
        let field_ok = |field: Option<&str>, given: Option<&str>| {
            given.is_none_or(|given| {
                field.is_some_and(|field| {
                    match_str(field, given, ignore_case, exact)
                })
            })
        };
        field_ok(self.folder.as_deref(), folder)
            && field_ok(self.user.as_deref(), username)
    }

    fn search_match(&self, term: &str, folder: Option<&str>) -> bool {
        if let Some(folder) = folder {
            if self.folder.as_deref() != Some(folder) {
                return false;
            }
        }

        let mut fields = vec![self.name.clone()];
        if let Some(user) = &self.user {
            fields.push(user.clone());
        }
        fields.extend(self.uris.iter().map(|(uri, _)| uri).cloned());
        fields.extend(self.text.iter().cloned());

        for field in fields {
            if field.to_lowercase().contains(&term.to_lowercase()) {
                return true;
            }
        }

        false
    }
}

impl From<DecryptedSearchCipher> for DecryptedListCipher {
    fn from(value: DecryptedSearchCipher) -> Self {
        Self {
            id: value.id,
            entry_type: Some(value.entry_type),
            name: Some(value.name),
            user: value.user,
            folder: value.folder,
            uris: Some(value.uris.into_iter().map(|(s, _)| s).collect()),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(test, derive(Eq, PartialEq))]
struct DecryptedCipher {
    id: String,
    folder: Option<String>,
    name: String,
    data: DecryptedData,
    fields: Vec<DecryptedField>,
    notes: Option<String>,
    history: Vec<DecryptedHistoryEntry>,
}

impl DecryptedCipher {
    fn display_short(&self, desc: &str, clipboard: bool) -> bool {
        match &self.data {
            DecryptedData::Login { password, .. } => {
                password.as_ref().map_or_else(
                    || {
                        eprintln!("entry for '{desc}' had no password");
                        false
                    },
                    |password| val_display_or_store(clipboard, password),
                )
            }
            DecryptedData::Card { number, .. } => {
                number.as_ref().map_or_else(
                    || {
                        eprintln!("entry for '{desc}' had no card number");
                        false
                    },
                    |number| val_display_or_store(clipboard, number),
                )
            }
            DecryptedData::Identity {
                title,
                first_name,
                middle_name,
                last_name,
                ..
            } => {
                let names: Vec<_> =
                    [title, first_name, middle_name, last_name]
                        .iter()
                        .copied()
                        .flatten()
                        .cloned()
                        .collect();
                if names.is_empty() {
                    eprintln!("entry for '{desc}' had no name");
                    false
                } else {
                    val_display_or_store(clipboard, &names.join(" "))
                }
            }
            DecryptedData::SecureNote => self.notes.as_ref().map_or_else(
                || {
                    eprintln!("entry for '{desc}' had no notes");
                    false
                },
                |notes| val_display_or_store(clipboard, notes),
            ),
            DecryptedData::SshKey { public_key, .. } => {
                public_key.as_ref().map_or_else(
                    || {
                        eprintln!("entry for '{desc}' had no public key");
                        false
                    },
                    |public_key| val_display_or_store(clipboard, public_key),
                )
            }
        }
    }

    /// Custom field by name: an exact (case-insensitive) match wins over the
    /// first substring match.
    fn custom_field(&self, field: &str) -> Option<&str> {
        let field = field.to_lowercase();
        let named =
            |f: &&DecryptedField| f.name.as_deref().map(str::to_lowercase);
        let f = self
            .fields
            .iter()
            .find(|f| named(f).is_some_and(|n| n == field))
            .or_else(|| {
                self.fields
                    .iter()
                    .find(|f| named(f).is_some_and(|n| n.contains(&field)))
            })?;
        Some(f.value.as_deref().unwrap_or(""))
    }

    /// `Ok(false)`: no such field. `Ok(true)`: shown or copied. `Err`: the
    /// totp code couldn't be generated or the copy failed.
    fn display_field(
        &self,
        field: &str,
        clipboard: bool,
    ) -> anyhow::Result<bool> {
        let field = field.to_lowercase();
        let field = field.as_str();
        let value: Option<String> = match &self.data {
            DecryptedData::Login {
                username,
                password,
                totp,
                uris,
                ..
            } => match field.parse() {
                Ok(Field::Notes) => self.notes.clone(),
                Ok(Field::Username) => username.clone(),
                Ok(Field::Totp) => {
                    let Some(totp) = totp else { return Ok(false) };
                    Some(rbw::totp::generate(totp)?)
                }
                Ok(Field::Uris) => uris.as_ref().map(|uris| {
                    let uri_strs: Vec<_> =
                        uris.iter().map(|uri| uri.uri.clone()).collect();
                    uri_strs.join("\n")
                }),
                Ok(Field::Password) => password.clone(),
                _ => self.custom_field(field).map(str::to_string),
            },
            DecryptedData::Card {
                number,
                cardholder_name,
                brand,
                exp_month,
                exp_year,
                code,
                ..
            } => match field.parse() {
                Ok(Field::CardNumber) => number.clone(),
                Ok(Field::Expiration) => {
                    if let (Some(month), Some(year)) = (exp_month, exp_year) {
                        Some(format!("{month}/{year}"))
                    } else {
                        None
                    }
                }
                Ok(Field::ExpMonth) => exp_month.clone(),
                Ok(Field::ExpYear) => exp_year.clone(),
                Ok(Field::Cvv) => code.clone(),
                Ok(Field::Name | Field::Cardholder) => {
                    cardholder_name.clone()
                }
                Ok(Field::Brand) => brand.clone(),
                Ok(Field::Notes) => self.notes.clone(),
                _ => self.custom_field(field).map(str::to_string),
            },
            DecryptedData::Identity {
                title,
                first_name,
                middle_name,
                last_name,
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
                ..
            } => match field.parse() {
                Ok(Field::Name) => {
                    let names: Vec<_> =
                        [title, first_name, middle_name, last_name]
                            .iter()
                            .copied()
                            .flatten()
                            .cloned()
                            .collect();
                    (!names.is_empty()).then(|| names.join(" "))
                }
                Ok(Field::Title) => title.clone(),
                Ok(Field::FirstName) => first_name.clone(),
                Ok(Field::MiddleName) => middle_name.clone(),
                Ok(Field::LastName) => last_name.clone(),
                Ok(Field::Address1) => address1.clone(),
                Ok(Field::Address2) => address2.clone(),
                Ok(Field::Address3) => address3.clone(),
                Ok(Field::Email) => email.clone(),
                Ok(Field::Address) => {
                    let strs: Vec<_> = [address1, address2, address3]
                        .iter()
                        .copied()
                        .flatten()
                        .cloned()
                        .collect();
                    if strs.is_empty() {
                        None
                    } else {
                        Some(strs.join("\n"))
                    }
                }
                Ok(Field::City) => city.clone(),
                Ok(Field::State) => state.clone(),
                Ok(Field::PostalCode) => postal_code.clone(),
                Ok(Field::Country) => country.clone(),
                Ok(Field::Phone) => phone.clone(),
                Ok(Field::Ssn) => ssn.clone(),
                Ok(Field::License) => license_number.clone(),
                Ok(Field::Passport) => passport_number.clone(),
                Ok(Field::Username) => username.clone(),
                Ok(Field::Notes) => self.notes.clone(),
                _ => self.custom_field(field).map(str::to_string),
            },
            DecryptedData::SecureNote => match field.parse() {
                Ok(Field::Notes) => self.notes.clone(),
                _ => self.custom_field(field).map(str::to_string),
            },
            DecryptedData::SshKey {
                public_key,
                fingerprint,
                private_key,
                ..
            } => match field.parse() {
                Ok(Field::Fingerprint) => fingerprint.clone(),
                Ok(Field::PublicKey) => public_key.clone(),
                Ok(Field::PrivateKey) => private_key.clone(),
                Ok(Field::Notes) => self.notes.clone(),
                _ => self.custom_field(field).map(str::to_string),
            },
        };
        match value {
            None => Ok(false),
            Some(v) if !val_display_or_store(clipboard, &v) => {
                Err(anyhow::anyhow!("couldn't copy field '{field}'"))
            }
            Some(_) => Ok(true),
        }
    }

    fn display_long(&self, desc: &str, clipboard: bool) {
        let mut displayed = match &self.data {
            DecryptedData::Login {
                username,
                totp,
                uris,
                ..
            } => {
                let mut displayed = self.display_short(desc, clipboard);
                displayed |=
                    display_field("Username", username.as_deref(), false);
                displayed |=
                    display_field("TOTP Secret", totp.as_deref(), false);

                if let Some(uris) = uris {
                    for uri in uris {
                        displayed |=
                            display_field("URI", Some(&uri.uri), false);
                        let match_type =
                            uri.match_type.map(|ty| format!("{ty}"));
                        displayed |= display_field(
                            "Match type",
                            match_type.as_deref(),
                            false,
                        );
                    }
                }

                displayed
            }
            DecryptedData::Card {
                cardholder_name,
                brand,
                exp_month,
                exp_year,
                code,
                ..
            } => {
                let mut displayed = false;

                displayed |= self.display_short(desc, clipboard);
                if let (Some(exp_month), Some(exp_year)) =
                    (exp_month, exp_year)
                {
                    println!(
                        "Expiration: {}",
                        for_terminal(&format!("{exp_month}/{exp_year}"))
                    );
                    displayed = true;
                }
                displayed |= display_field("CVV", code.as_deref(), false);
                displayed |=
                    display_field("Name", cardholder_name.as_deref(), false);
                displayed |= display_field("Brand", brand.as_deref(), false);

                displayed
            }
            DecryptedData::Identity {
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
                ..
            } => {
                let mut displayed = self.display_short(desc, clipboard);

                displayed |=
                    display_field("Address", address1.as_deref(), false);
                displayed |=
                    display_field("Address", address2.as_deref(), false);
                displayed |=
                    display_field("Address", address3.as_deref(), false);
                displayed |= display_field("City", city.as_deref(), false);
                displayed |= display_field("State", state.as_deref(), false);
                displayed |=
                    display_field("Postcode", postal_code.as_deref(), false);
                displayed |=
                    display_field("Country", country.as_deref(), false);
                displayed |= display_field("Phone", phone.as_deref(), false);
                displayed |= display_field("Email", email.as_deref(), false);
                displayed |= display_field("SSN", ssn.as_deref(), false);
                displayed |= display_field(
                    "License",
                    license_number.as_deref(),
                    false,
                );
                displayed |= display_field(
                    "Passport",
                    passport_number.as_deref(),
                    false,
                );
                displayed |=
                    display_field("Username", username.as_deref(), false);

                displayed
            }
            DecryptedData::SecureNote => self.display_short(desc, clipboard),
            DecryptedData::SshKey { fingerprint, .. } => {
                let mut displayed = self.display_short(desc, clipboard);
                displayed |= display_field(
                    "Fingerprint",
                    fingerprint.as_deref(),
                    false,
                );

                displayed
            }
        };

        for field in &self.fields {
            displayed |= display_field(
                field.name.as_deref().unwrap_or("(null)"),
                Some(field.value.as_deref().unwrap_or("")),
                false,
            );
        }

        // a secure note's display_short already printed the notes
        if !matches!(self.data, DecryptedData::SecureNote) {
            if let Some(notes) = &self.notes {
                if displayed {
                    println!();
                }
                println!("{}", for_terminal(notes));
            }
        }
    }

    /// This implementation mirror the `fn display_fied` method on which field to list
    fn display_fields_list(&self) {
        match &self.data {
            DecryptedData::Login {
                username,
                password,
                totp,
                uris,
                ..
            } => {
                if username.is_some() {
                    println!("{}", Field::Username);
                }
                if totp.is_some() {
                    println!("{}", Field::Totp);
                }
                if uris.is_some() {
                    println!("{}", Field::Uris);
                }
                if password.is_some() {
                    println!("{}", Field::Password);
                }
            }
            DecryptedData::Card {
                cardholder_name,
                number,
                brand,
                exp_month,
                exp_year,
                code,
                ..
            } => {
                if number.is_some() {
                    println!("{}", Field::CardNumber);
                }
                if exp_month.is_some() {
                    println!("{}", Field::ExpMonth);
                }
                if exp_year.is_some() {
                    println!("{}", Field::ExpYear);
                }
                if code.is_some() {
                    println!("{}", Field::Cvv);
                }
                if cardholder_name.is_some() {
                    println!("{}", Field::Cardholder);
                }
                if brand.is_some() {
                    println!("{}", Field::Brand);
                }
            }

            DecryptedData::Identity {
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
                title,
                first_name,
                middle_name,
                last_name,
                ..
            } => {
                if [title, first_name, middle_name, last_name]
                    .iter()
                    .any(|f| f.is_some())
                {
                    // the display_field combines all these fields together.
                    println!("name");
                }
                for (set, f) in [
                    (title.is_some(), Field::Title),
                    (first_name.is_some(), Field::FirstName),
                    (middle_name.is_some(), Field::MiddleName),
                    (last_name.is_some(), Field::LastName),
                    (address1.is_some(), Field::Address1),
                    (address2.is_some(), Field::Address2),
                    (address3.is_some(), Field::Address3),
                ] {
                    if set {
                        println!("{f}");
                    }
                }
                if email.is_some() {
                    println!("{}", Field::Email);
                }
                if [address1, address2, address3].iter().any(|f| f.is_some())
                {
                    // the display_field combines all these fields together.
                    println!("address");
                }
                if city.is_some() {
                    println!("{}", Field::City);
                }
                if state.is_some() {
                    println!("{}", Field::State);
                }
                if postal_code.is_some() {
                    println!("{}", Field::PostalCode);
                }
                if country.is_some() {
                    println!("{}", Field::Country);
                }
                if phone.is_some() {
                    println!("{}", Field::Phone);
                }
                if ssn.is_some() {
                    println!("{}", Field::Ssn);
                }
                if license_number.is_some() {
                    println!("{}", Field::License);
                }
                if passport_number.is_some() {
                    println!("{}", Field::Passport);
                }
                if username.is_some() {
                    println!("{}", Field::Username);
                }
            }

            DecryptedData::SecureNote => (), // handled at the end
            DecryptedData::SshKey {
                fingerprint,
                public_key,
                ..
            } => {
                if fingerprint.is_some() {
                    println!("{}", Field::Fingerprint);
                }
                if public_key.is_some() {
                    println!("{}", Field::PublicKey);
                }
            }
        }

        if self.notes.is_some() {
            println!("{}", Field::Notes);
        }
        for f in &self.fields {
            if let Some(name) = &f.name {
                println!("{}", for_terminal(name));
            }
        }
    }

    fn display_json(&self, desc: &str) -> anyhow::Result<()> {
        let json = serde_json::to_string_pretty(&self)
            .context(format!("failed to write entry '{desc}' to stdout"))?;
        println!("{}", raw_json(&json, stdout_is_terminal()));

        Ok(())
    }
}

fn val_display_or_store(clipboard: bool, password: &str) -> bool {
    if clipboard {
        match clipboard_store(password) {
            Ok(()) => true,
            Err(e) => {
                eprintln!("{}", strip_unprintable(&e.to_string()));
                false
            }
        }
    } else {
        println!("{}", for_terminal(password));
        true
    }
}

// vault data can contain escape sequences, which a terminal would interpret,
// and bidi overrides, which make text display differently from what it is,
// so control characters (other than newlines and tabs) and bidi overrides
// are replaced when printing to one. other output is left alone, since
// scripts may rely on it.
fn for_terminal(s: &str) -> std::borrow::Cow<'_, str> {
    use std::io::IsTerminal as _;

    if s.chars().any(is_unprintable) && std::io::stdout().is_terminal() {
        std::borrow::Cow::Owned(strip_unprintable(s))
    } else {
        std::borrow::Cow::Borrowed(s)
    }
}

fn stdout_is_terminal() -> bool {
    use std::io::IsTerminal as _;
    std::io::stdout().is_terminal()
}

// escapes (rather than replaces) so the output stays valid json that
// decodes to the same text. serde_json already escapes U+0000-U+001F, and
// the other matches only occur inside strings.
fn json_for_terminal(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if is_unprintable(c) {
            let _ = write!(out, "\\u{:04x}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

fn raw_json(json: &str, tty: bool) -> std::borrow::Cow<'_, str> {
    if tty {
        std::borrow::Cow::Owned(json_for_terminal(json))
    } else {
        std::borrow::Cow::Borrowed(json)
    }
}

fn is_unprintable(c: char) -> bool {
    (c.is_control() && c != '\n' && c != '\t')
        || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

pub fn strip_unprintable(s: &str) -> String {
    let mut out = String::new();
    strip_unprintable_into(s, &mut out);
    out
}

// reserves the exact size before pushing, so `dst` never reallocates
// while holding text: a secret leaves no unwiped copies behind
pub fn strip_unprintable_into(src: &str, dst: &mut String) {
    let map = |c| if is_unprintable(c) { '\u{fffd}' } else { c };
    dst.reserve(src.chars().map(|c| map(c).len_utf8()).sum());
    dst.extend(src.chars().map(map));
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(untagged)]
#[cfg_attr(test, derive(Eq, PartialEq))]
enum DecryptedData {
    Login {
        username: Option<String>,
        password: Option<String>,
        totp: Option<String>,
        uris: Option<Vec<DecryptedUri>>,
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
        public_key: Option<String>,
        fingerprint: Option<String>,
        private_key: Option<String>,
    },
}

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(test, derive(Eq, PartialEq))]
struct DecryptedField {
    name: Option<String>,
    value: Option<String>,
    #[serde(serialize_with = "serialize_field_type", rename = "type")]
    ty: Option<rbw::api::FieldType>,
}

#[allow(clippy::trivially_copy_pass_by_ref, clippy::ref_option)]
fn serialize_field_type<S>(
    ty: &Option<rbw::api::FieldType>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match ty {
        Some(ty) => {
            let s = match ty {
                rbw::api::FieldType::Text => "text",
                rbw::api::FieldType::Hidden => "hidden",
                rbw::api::FieldType::Boolean => "boolean",
                rbw::api::FieldType::Linked => "linked",
            };
            serializer.serialize_some(&Some(s))
        }
        None => serializer.serialize_none(),
    }
}

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(test, derive(Eq, PartialEq))]
struct DecryptedHistoryEntry {
    last_used_date: String,
    password: String,
}

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(test, derive(Eq, PartialEq))]
struct DecryptedUri {
    uri: String,
    match_type: Option<rbw::api::UriMatchType>,
}

fn matches_url(
    url: &str,
    match_type: Option<rbw::api::UriMatchType>,
    given_url: &url::Url,
) -> bool {
    match match_type.unwrap_or(rbw::api::UriMatchType::Domain) {
        rbw::api::UriMatchType::Domain => {
            let Some(given_host_port) = host_port(given_url) else {
                return false;
            };
            if let Ok(self_url) = url::Url::parse(url) {
                if let Some(self_host_port) = host_port(&self_url) {
                    if self_url.scheme() == given_url.scheme()
                        && (self_host_port == given_host_port
                            || given_host_port
                                .ends_with(&format!(".{self_host_port}")))
                    {
                        return true;
                    }
                }
            }
            url == given_host_port
                || given_host_port.ends_with(&format!(".{url}"))
        }
        rbw::api::UriMatchType::Host => {
            let Some(given_host_port) = host_port(given_url) else {
                return false;
            };
            if let Ok(self_url) = url::Url::parse(url) {
                if let Some(self_host_port) = host_port(&self_url) {
                    if self_url.scheme() == given_url.scheme()
                        && self_host_port == given_host_port
                    {
                        return true;
                    }
                }
            }
            url == given_host_port
        }
        rbw::api::UriMatchType::StartsWith => {
            given_url.to_string().starts_with(url)
        }
        rbw::api::UriMatchType::Exact => {
            if given_url.path() == "/" {
                given_url.to_string().trim_end_matches('/')
                    == url.trim_end_matches('/')
            } else {
                given_url.to_string() == url
            }
        }
        rbw::api::UriMatchType::RegularExpression => {
            let Ok(rx) = regex::Regex::new(url) else {
                return false;
            };
            rx.is_match(given_url.as_ref())
        }
        rbw::api::UriMatchType::Never => false,
    }
}

fn host_port(url: &url::Url) -> Option<String> {
    let host = url.host_str()?;
    Some(
        url.port().map_or_else(
            || host.to_string(),
            |port| format!("{host}:{port}"),
        ),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListField {
    Id,
    Name,
    User,
    Folder,
    Uri,
    EntryType,
}

impl ListField {
    fn all() -> Vec<Self> {
        vec![
            Self::Id,
            Self::Name,
            Self::User,
            Self::Folder,
            Self::Uri,
            Self::EntryType,
        ]
    }
}

impl std::convert::TryFrom<&String> for ListField {
    type Error = anyhow::Error;

    fn try_from(s: &String) -> anyhow::Result<Self> {
        Ok(match s.as_str() {
            "name" => Self::Name,
            "id" => Self::Id,
            "user" => Self::User,
            "folder" => Self::Folder,
            "type" => Self::EntryType,
            _ => return Err(anyhow::anyhow!("unknown field {s}")),
        })
    }
}

const HELP_PW: &str = r"
# The first line of this file will be the password, and the remainder of the
# file (after any blank lines after the password) will be stored as a note.
# These help lines will be removed.
";

const HELP_NOTES: &str = r"
# The content of this file will be stored as a note.
# These help lines will be removed.
";

pub fn config_show() -> anyhow::Result<()> {
    let config = rbw::config::Config::load()?;
    serde_json::to_writer_pretty(std::io::stdout(), &config)
        .context("failed to write config to stdout")?;
    println!();

    Ok(())
}

// tui_icons and tui_sort are display-only, so changing them must not lock
// the vault
fn stops_agent(key: &str) -> bool {
    !matches!(key, "tui_icons" | "tui_sort")
}

// only a missing file means "start fresh"; a config that fails to read or
// parse must not be overwritten with defaults
fn config_or_new(
    res: rbw::error::Result<rbw::config::Config>,
) -> anyhow::Result<rbw::config::Config> {
    match res {
        Err(rbw::error::Error::LoadConfig { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(rbw::config::Config::new())
        }
        res => Ok(res?),
    }
}

pub fn config_set(key: &str, value: &str) -> anyhow::Result<()> {
    let mut config = config_or_new(rbw::config::Config::load())?;
    match key {
        "email" => config.email = Some(value.to_string()),
        "sso_id" => config.sso_id = Some(value.to_string()),
        "base_url" => config.base_url = Some(value.to_string()),
        "identity_url" => config.identity_url = Some(value.to_string()),
        "ui_url" => config.ui_url = Some(value.to_string()),
        "notifications_url" => {
            config.notifications_url = Some(value.to_string());
        }
        "client_cert_path" => {
            config.client_cert_path =
                Some(std::path::PathBuf::from(value.to_string()));
        }
        "lock_timeout" => {
            let timeout = value
                .parse()
                .context("failed to parse value for lock_timeout")?;
            if timeout == 0 {
                log::error!("lock_timeout must be greater than 0");
            } else {
                config.lock_timeout = timeout;
            }
        }
        "sync_interval" => {
            let interval = value
                .parse()
                .context("failed to parse value for sync_interval")?;
            config.sync_interval = interval;
        }
        "pinentry" => config.pinentry = value.to_string(),
        "fido2_unlock" => {
            config.fido2_unlock = value
                .parse()
                .context("failed to parse value for fido2_unlock")?;
        }
        "tui_icons" => {
            config.tui_icons = value
                .parse()
                .context("failed to parse value for tui_icons")?;
        }
        "tui_sort" => {
            config.tui_sort = value
                .parse()
                .context("failed to parse value for tui_sort")?;
        }
        _ => return Err(anyhow::anyhow!("invalid config key: {key}")),
    }
    config.save()?;

    // drop in-memory keys, since they will be different if the email or url
    // changed. not using lock() because we don't want to require the agent to
    // be running (since this may be the user running `rbw config set
    // base_url` as the first operation), and stop_agent() already handles the
    // agent not running case gracefully.
    if stops_agent(key) {
        stop_agent()?;
    }

    Ok(())
}

pub fn config_unset(key: &str) -> anyhow::Result<()> {
    let mut config = config_or_new(rbw::config::Config::load())?;
    match key {
        "email" => config.email = None,
        "sso_id" => config.sso_id = None,
        "base_url" => config.base_url = None,
        "identity_url" => config.identity_url = None,
        "ui_url" => config.ui_url = None,
        "notifications_url" => config.notifications_url = None,
        "client_cert_path" => config.client_cert_path = None,
        "lock_timeout" => {
            config.lock_timeout = rbw::config::default_lock_timeout();
        }
        "pinentry" => config.pinentry = rbw::config::default_pinentry(),
        "fido2_unlock" => config.fido2_unlock = false,
        "tui_icons" => config.tui_icons = rbw::config::TuiIcons::default(),
        "tui_sort" => config.tui_sort = rbw::config::TuiSort::default(),
        _ => return Err(anyhow::anyhow!("invalid config key: {key}")),
    }
    config.save()?;

    // drop in-memory keys, since they will be different if the email or url
    // changed. not using lock() because we don't want to require the agent to
    // be running (since this may be the user running `rbw config set
    // base_url` as the first operation), and stop_agent() already handles the
    // agent not running case gracefully.
    if stops_agent(key) {
        stop_agent()?;
    }

    Ok(())
}

fn clipboard_store(val: &str) -> anyhow::Result<()> {
    ensure_agent()?;
    crate::actions::clipboard_store(val)?;

    Ok(())
}

pub fn register() -> anyhow::Result<()> {
    ensure_agent()?;
    crate::actions::register()?;

    Ok(())
}

pub fn login() -> anyhow::Result<()> {
    ensure_agent()?;
    crate::actions::login(true)?;

    Ok(())
}

pub fn unlock() -> anyhow::Result<()> {
    ensure_agent()?;
    crate::actions::login(false)?;
    crate::actions::unlock()?;

    Ok(())
}

pub fn unlocked() -> anyhow::Result<()> {
    // not ensure_agent, because we don't want `rbw unlocked` to start the
    // agent if it's not running
    let _ = check_agent_version();
    crate::actions::unlocked()?;

    Ok(())
}

pub fn sync() -> anyhow::Result<()> {
    ensure_agent()?;
    crate::actions::login(false)?;
    crate::actions::sync()?;

    Ok(())
}

pub fn list(
    fields: &[String],
    raw: bool,
    archived: bool,
) -> anyhow::Result<()> {
    let fields: Vec<ListField> = if raw {
        ListField::all()
    } else {
        fields
            .iter()
            .map(std::convert::TryFrom::try_from)
            .collect::<anyhow::Result<_>>()?
    };

    unlock()?;

    let db = load_db()?;
    let mut entries: Vec<DecryptedListCipher> = decrypt_entries(
        db.entries
            .iter()
            .filter(|entry| archive_visible(entry, archived)),
        |entry| list_items(entry, &fields),
        |entry, parts| list_cipher(entry, &fields, parts),
    )?
    .into_iter()
    .map(|(_, cipher)| cipher)
    .collect();
    entries.sort_unstable_by(|a, b| a.name.cmp(&b.name));

    print_entry_list(&entries, &fields, raw)?;

    Ok(())
}

#[allow(clippy::fn_params_excessive_bools)]
pub fn get(
    needle: Needle,
    user: Option<&str>,
    folder: Option<&str>,
    field: Option<&str>,
    full: bool,
    raw: bool,
    clipboard: bool,
    ignore_case: bool,
    list_fields: bool,
    archived: bool,
) -> anyhow::Result<()> {
    unlock()?;

    let db = load_db()?;

    let desc = entry_desc(&needle, user);

    let (entry, decrypted) =
        find_entry(&db, needle, user, folder, ignore_case, archived)
            .with_context(|| format!("couldn't find entry for '{desc}'"))?;
    if list_fields {
        decrypted.display_fields_list();
    } else if raw {
        decrypted.display_json(&desc)?;
    } else if full {
        decrypted.display_long(&desc, clipboard);
    } else if let Some(field) = field {
        if !decrypted.display_field(field, clipboard)? {
            return Err(anyhow::anyhow!(
                "no field '{field}' on entry '{desc}'"
            ));
        }
    } else if !decrypted.display_short(&desc, clipboard) {
        return Err(anyhow::anyhow!("couldn't show or copy '{desc}'"));
    }

    rbw::usage::Usage::record(&entry.id);
    Ok(())
}

fn print_entry_list(
    entries: &[DecryptedListCipher],
    fields: &[ListField],
    raw: bool,
) -> anyhow::Result<()> {
    if raw {
        let json = serde_json::to_string_pretty(&entries)
            .context("failed to write entries to stdout".to_string())?;
        println!("{}", raw_json(&json, stdout_is_terminal()));
    } else {
        for entry in entries {
            let values: Vec<String> = fields
                .iter()
                .map(|field| match field {
                    ListField::Id => entry.id.clone(),
                    ListField::Name => entry.name.as_ref().map_or_else(
                        String::new,
                        std::string::ToString::to_string,
                    ),
                    ListField::User => entry.user.as_ref().map_or_else(
                        String::new,
                        std::string::ToString::to_string,
                    ),
                    ListField::Folder => entry.folder.as_ref().map_or_else(
                        String::new,
                        std::string::ToString::to_string,
                    ),
                    ListField::Uri => {
                        // "uri" is not listed in the TryFrom
                        // implementation, so there's no way to try to
                        // print it (and it's not clear what that would
                        // look like, since it's a list and not a single
                        // string)
                        unreachable!()
                    }
                    ListField::EntryType => {
                        entry.entry_type.as_ref().map_or_else(
                            String::new,
                            std::string::ToString::to_string,
                        )
                    }
                })
                .collect();

            // write to stdout but don't panic when pipe get's closed
            // this happens when piping stdout in a shell
            match writeln!(
                &mut std::io::stdout(),
                "{}",
                for_terminal(&values.join("\t"))
            ) {
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                    Ok(())
                }
                res => res,
            }?;
        }
    }

    Ok(())
}

pub fn search(
    term: &str,
    fields: &[String],
    folder: Option<&str>,
    raw: bool,
    archived: bool,
) -> anyhow::Result<()> {
    let fields: Vec<ListField> = if raw {
        ListField::all()
    } else {
        fields
            .iter()
            .map(std::convert::TryFrom::try_from)
            .collect::<anyhow::Result<_>>()?
    };

    unlock()?;

    let db = load_db()?;

    let mut entries: Vec<DecryptedListCipher> = decrypt_entries(
        db.entries
            .iter()
            .filter(|entry| archive_visible(entry, archived)),
        |entry| search_items(entry, true),
        search_cipher,
    )?
    .into_iter()
    .map(|(_, cipher)| cipher)
    .filter(|entry| entry.search_match(term, folder))
    .map(std::convert::Into::into)
    .collect();
    entries.sort_unstable_by(|a, b| a.name.cmp(&b.name));

    print_entry_list(&entries, &fields, raw)?;

    Ok(())
}

pub fn code(
    needle: Needle,
    user: Option<&str>,
    folder: Option<&str>,
    clipboard: bool,
    ignore_case: bool,
) -> anyhow::Result<()> {
    unlock()?;

    let db = load_db()?;

    let desc = entry_desc(&needle, user);

    let (entry, decrypted) =
        find_entry(&db, needle, user, folder, ignore_case, false)
            .with_context(|| format!("couldn't find entry for '{desc}'"))?;

    if let DecryptedData::Login { totp, .. } = decrypted.data {
        if let Some(totp) = totp {
            if clipboard {
                // the agent copies the code: it never comes back here
                let rbw::db::EntryData::Login {
                    totp: Some(encrypted),
                    ..
                } = &entry.data
                else {
                    return Err(anyhow::anyhow!(
                        "entry does not contain a totp secret"
                    ));
                };
                if let Err(e) = crate::actions::copy_totp(
                    entry_item(&entry, encrypted),
                    true,
                ) {
                    eprintln!("{}", strip_unprintable(&e.to_string()));
                    return Err(anyhow::anyhow!(
                        "couldn't copy the totp code"
                    ));
                }
            } else {
                println!("{}", for_terminal(&rbw::totp::generate(&totp)?));
            }
        } else {
            return Err(anyhow::anyhow!(
                "entry does not contain a totp secret"
            ));
        }
    } else {
        return Err(anyhow::anyhow!("not a login entry"));
    }

    rbw::usage::Usage::record(&entry.id);
    Ok(())
}

fn folder_id(
    db: &mut rbw::db::Db,
    folder_name: &str,
) -> anyhow::Result<String> {
    let (access_token, refresh_token) = api_tokens(db);
    let (tokens, res) =
        rbw::actions::list_folders(access_token, refresh_token);
    store_tokens(db, tokens)?;
    let folders = res?;

    let mut found = None;
    for (id, name) in folders {
        if crate::actions::decrypt(&name, None, None)? == folder_name {
            found = Some(id);
        }
    }
    if let Some(id) = found {
        return Ok(id);
    }

    let (access_token, refresh_token) = api_tokens(db);
    let (tokens, res) = rbw::actions::create_folder(
        access_token,
        refresh_token,
        &crate::actions::encrypt(folder_name, None)?,
    );
    store_tokens(db, tokens)?;
    Ok(res?)
}

fn entry_desc(needle: &Needle, user: Option<&str>) -> String {
    format!(
        "{}{}",
        user.map_or_else(String::new, |s| format!("{s}@")),
        needle
    )
}

// `secrets` runs after the name and username are encrypted and returns the
// already encrypted (password, notes)
fn add_login(
    name: &str,
    username: Option<&str>,
    uris: &[(String, Option<rbw::api::UriMatchType>)],
    folder: Option<&str>,
    secrets: impl FnOnce() -> anyhow::Result<(Option<String>, Option<String>)>,
) -> anyhow::Result<()> {
    unlock()?;

    let mut db = load_db()?;

    let name = crate::actions::encrypt(name, None)?;

    let username = username
        .map(|username| crate::actions::encrypt(username, None))
        .transpose()?;

    let (password, notes) = secrets()?;
    let uris: Vec<_> = uris
        .iter()
        .map(|uri| {
            Ok(rbw::db::Uri {
                uri: crate::actions::encrypt(&uri.0, None)?,
                match_type: uri.1,
            })
        })
        .collect::<anyhow::Result<_>>()?;

    let folder_id = folder.map(|f| folder_id(&mut db, f)).transpose()?;

    let (access_token, refresh_token) = api_tokens(&db);
    let (tokens, res) = rbw::actions::add(
        access_token,
        refresh_token,
        &name,
        &rbw::db::EntryData::Login {
            username,
            password,
            uris,
            totp: None,
        },
        &[],
        notes.as_deref(),
        folder_id.as_deref(),
    );
    store_tokens(&mut db, tokens)?;
    res?;

    crate::actions::sync()?;

    Ok(())
}

fn check_not_empty(
    password: Option<&str>,
    notes: Option<&str>,
) -> anyhow::Result<()> {
    if password.is_none() && notes.is_none() {
        anyhow::bail!("aborting: empty password and notes");
    }
    Ok(())
}

pub fn add(
    name: &str,
    username: Option<&str>,
    uris: &[(String, Option<rbw::api::UriMatchType>)],
    folder: Option<&str>,
) -> anyhow::Result<()> {
    add_login(name, username, uris, folder, || {
        let contents = rbw::edit::edit("", HELP_PW, false)?;

        let (password, notes) = parse_editor(&contents, HELP_PW);
        check_not_empty(password.as_deref(), notes.as_deref())?;
        let password = password
            .map(|password| crate::actions::encrypt(&password, None))
            .transpose()?;
        let notes = notes
            .map(|notes| crate::actions::encrypt(&notes, None))
            .transpose()?;
        Ok((password, notes))
    })
}

// creates the item as drafted; never prompts (no unlock, no folder lookup
// that could create folders) and does not sync
pub fn create(
    draft: &crate::draft::Draft,
) -> anyhow::Result<crate::draft::Created> {
    let mut db = load_db()?;
    let enc = crate::draft::encrypt_draft(draft, &|s| {
        crate::actions::encrypt(s, None)
    })?;
    let (access_token, refresh_token) = logged_in_tokens(&db)?;
    let (tokens, post) = rbw::actions::add(
        access_token,
        refresh_token,
        &enc.name,
        &enc.data,
        &enc.fields,
        enc.notes.as_deref(),
        draft.folder_id.as_deref(),
    );
    // a rotated refresh token must be kept whatever the POST did
    let store = store_tokens(&mut db, tokens);
    crate::draft::outcome(post, store)
}

// (id, encrypted name) of every folder
pub fn folders() -> anyhow::Result<Vec<(String, String)>> {
    let mut db = load_db()?;
    let (access_token, refresh_token) = logged_in_tokens(&db)?;
    let (tokens, res) =
        rbw::actions::list_folders(access_token, refresh_token);
    let store = store_tokens(&mut db, tokens);
    let folders = res?;
    store?;
    Ok(folders)
}

// fetches an item for the edit form and decrypts what it shows; never
// unlocks and does not sync
pub fn edit_open(
    id: &str,
    prompt: bool,
) -> anyhow::Result<crate::draft::Opened> {
    let mut db = load_db()?;
    let (access_token, refresh_token) = logged_in_tokens(&db)?;
    let (tokens, res) =
        rbw::actions::get_cipher(access_token, refresh_token, id);
    // a rotated refresh token must be kept whatever the GET did
    let store = store_tokens(&mut db, tokens);
    let cipher = res?;
    store?;
    // the on-disk db is what the agent's last sync wrote
    crate::draft::check_open(
        &cipher,
        db.entries.iter().find(|e| e.id == id),
        "Ctrl+S to sync, then F2",
    )?;
    let plain = crate::actions::decrypt_many(
        crate::draft::decrypt_items(&cipher),
        prompt,
    )?;
    let draft = crate::draft::draft_from(&cipher, plain)?;
    Ok(crate::draft::Opened { cipher, draft })
}

// saves the form's changes onto the JSON fetched on open; never unlocks and
// does not sync
pub fn update(
    id: &str,
    cipher: &serde_json::Value,
    old: &crate::draft::Draft,
    new: &crate::draft::Draft,
) -> anyhow::Result<crate::draft::Updated> {
    let mut db = load_db()?;
    let (key, org) = crate::draft::cipher_keys(cipher);
    let mut cipher = cipher.clone();
    let now =
        humantime::format_rfc3339(std::time::SystemTime::now()).to_string();
    let changed = crate::draft::apply_edit(
        &mut cipher,
        old,
        new,
        &|s| {
            crate::actions::encrypt_with_key(
                s,
                key.as_deref(),
                org.as_deref(),
            )
        },
        &now,
    )?;
    if !changed {
        return Ok(crate::draft::Updated {
            changed: false,
            warning: None,
        });
    }
    prepare_cipher_update(&mut cipher);

    let (access_token, refresh_token) = logged_in_tokens(&db)?;
    let (tokens, res) =
        rbw::actions::update_cipher(access_token, refresh_token, id, &cipher);
    let store = store_tokens(&mut db, tokens);
    match res {
        Ok(()) => Ok(crate::draft::Updated {
            changed: true,
            warning: store
                .err()
                .map(|e| format!("saving tokens failed: {e:#}")),
        }),
        Err(e) if crate::draft::is_stale(&e) => {
            Err(anyhow::Error::new(crate::draft::Stale))
        }
        Err(e) => Err(e.into()),
    }
}

pub fn generate(
    name: Option<&str>,
    username: Option<&str>,
    uris: &[(String, Option<rbw::api::UriMatchType>)],
    folder: Option<&str>,
    len: usize,
    ty: rbw::pwgen::Type,
) -> anyhow::Result<()> {
    let password = rbw::pwgen::pwgen(ty, len)?;
    println!("{}", *password);

    if let Some(name) = name {
        add_login(name, username, uris, folder, || {
            Ok((Some(crate::actions::encrypt(&password, None)?), None))
        })?;
    }

    Ok(())
}

pub fn edit(
    name: Needle,
    username: Option<&str>,
    folder: Option<&str>,
    ignore_case: bool,
) -> anyhow::Result<()> {
    unlock()?;

    let mut db = load_db()?;

    let desc = entry_desc(&name, username);

    let entry = find_entry_undecrypted(
        &db,
        name,
        username,
        folder,
        ignore_case,
        false,
        true,
    )
    .with_context(|| format!("couldn't find entry for '{desc}'"))?;

    // edit the entry as the server currently has it, and only change the
    // values that were edited, so that everything else (including anything
    // rbw doesn't know about, like passkeys or attachments) is sent back
    // untouched
    let (access_token, refresh_token) = api_tokens(&db);
    let (tokens, res) =
        rbw::actions::get_cipher(access_token, refresh_token, &entry.id);
    store_tokens(&mut db, tokens)?;
    let mut cipher = res?;
    if !cipher.is_object() {
        return Err(anyhow::anyhow!("unexpected response from the server"));
    }
    crate::draft::check_open(
        &cipher,
        Some(&entry),
        "run `rbw sync`, then edit again",
    )?;

    let entry_key = cipher["key"].as_str().map(str::to_string);
    let org_id = cipher["organizationId"].as_str().map(str::to_string);
    let decrypt = |cipherstring: &serde_json::Value| {
        cipherstring
            .as_str()
            .map(|cipherstring| {
                crate::actions::decrypt(
                    cipherstring,
                    entry_key.as_deref(),
                    org_id.as_deref(),
                )
            })
            .transpose()
    };
    let encrypt = |plaintext: Option<String>| {
        plaintext.map_or(Ok(serde_json::Value::Null), |plaintext| {
            crate::actions::encrypt_with_key(
                &plaintext,
                entry_key.as_deref(),
                org_id.as_deref(),
            )
            .map(serde_json::Value::String)
        })
    };

    let old_notes = decrypt(&cipher["notes"])?;
    let new_notes = match cipher["type"].as_u64() {
        Some(1) => {
            let old_password = decrypt(&cipher["login"]["password"])?;
            check_editable_password(old_password.as_deref().unwrap_or(""))?;
            let sent =
                edit_contents(old_password.as_deref(), old_notes.as_deref());

            let contents = rbw::edit::edit(&sent, HELP_PW, true)?;
            if unchanged(&sent, HELP_PW, &contents) {
                eprintln!("no changes");
                return Ok(());
            }
            let (new_password, new_notes) = parse_editor(&contents, HELP_PW);

            // an empty and a missing password are the same here
            if new_password.as_deref().unwrap_or("")
                != old_password.as_deref().unwrap_or("")
            {
                crate::draft::set_password(
                    &mut cipher,
                    encrypt(new_password)?,
                    &humantime::format_rfc3339(std::time::SystemTime::now())
                        .to_string(),
                );
            }
            new_notes
        }
        Some(2) => {
            let editor_content = old_notes.as_ref().map_or_else(
                || "\n".to_string(),
                |notes| format!("{notes}\n"),
            );
            let contents =
                rbw::edit::edit(&editor_content, HELP_NOTES, true)?;
            if unchanged(&editor_content, HELP_NOTES, &contents) {
                eprintln!("no changes");
                return Ok(());
            }

            // prepend blank line to be parsed as pw by `parse_editor`
            let (_, notes) =
                parse_editor(&format!("\n{contents}\n"), HELP_NOTES);
            notes
        }
        Some(_) => {
            return Err(anyhow::anyhow!(
                "modifications are only supported for login and note entries"
            ));
        }
        None => {
            return Err(anyhow::anyhow!(
                "failed to find the type of the entry in the server response"
            ));
        }
    };
    if new_notes != old_notes {
        cipher["notes"] = encrypt(new_notes)?;
    }

    prepare_cipher_update(&mut cipher);

    let (access_token, refresh_token) = api_tokens(&db);
    let (tokens, res) = rbw::actions::update_cipher(
        access_token,
        refresh_token,
        &entry.id,
        &cipher,
    );
    store_tokens(&mut db, tokens)?;
    res?;

    crate::actions::sync()?;
    Ok(())
}

pub fn remove(
    name: Needle,
    username: Option<&str>,
    folder: Option<&str>,
    ignore_case: bool,
) -> anyhow::Result<()> {
    unlock()?;

    let mut db = load_db()?;

    let desc = entry_desc(&name, username);

    let entry = find_entry_undecrypted(
        &db,
        name,
        username,
        folder,
        ignore_case,
        false,
        true,
    )
    .with_context(|| format!("couldn't find entry for '{desc}'"))?;

    let (access_token, refresh_token) = api_tokens(&db);
    let (tokens, res) =
        rbw::actions::remove(access_token, refresh_token, &entry.id);
    store_tokens(&mut db, tokens)?;
    res?;

    crate::actions::sync()?;

    Ok(())
}

pub fn history(
    name: Needle,
    username: Option<&str>,
    folder: Option<&str>,
    ignore_case: bool,
) -> anyhow::Result<()> {
    unlock()?;

    let db = load_db()?;

    let desc = entry_desc(&name, username);

    let (_, decrypted) =
        find_entry(&db, name, username, folder, ignore_case, false)
            .with_context(|| format!("couldn't find entry for '{desc}'"))?;
    for history in decrypted.history {
        println!(
            "{}: {}",
            history.last_used_date,
            for_terminal(&history.password)
        );
    }

    Ok(())
}

pub fn lock() -> anyhow::Result<()> {
    ensure_agent()?;
    crate::actions::lock()?;

    Ok(())
}

pub fn purge() -> anyhow::Result<()> {
    stop_agent()?;

    remove_db()?;

    Ok(())
}

pub fn stop_agent() -> anyhow::Result<()> {
    crate::actions::quit()?;

    Ok(())
}

fn ensure_agent() -> anyhow::Result<()> {
    check_config()?;
    if matches!(check_agent_version(), Ok(())) {
        return Ok(());
    }
    run_agent()?;
    check_agent_version()?;
    Ok(())
}

fn run_agent() -> anyhow::Result<()> {
    let agent_path = std::env::var_os("RBW_AGENT");
    let agent_path = agent_path
        .as_deref()
        .unwrap_or_else(|| std::ffi::OsStr::from_bytes(b"rbw-agent"));
    let status = std::process::Command::new(agent_path)
        .status()
        .context("failed to run rbw-agent")?;
    if !status.success() {
        if let Some(code) = status.code() {
            if code != 23 {
                return Err(anyhow::anyhow!(
                    "failed to run rbw-agent: {status}"
                ));
            }
        }
    }

    Ok(())
}

fn check_config() -> anyhow::Result<()> {
    rbw::config::Config::validate().map_err(|e| {
        log::error!("{MISSING_CONFIG_HELP}");
        anyhow::Error::new(e)
    })
}

fn check_agent_version() -> anyhow::Result<()> {
    let client_version = rbw::protocol::VERSION;
    let agent_version = version_or_quit()?;
    if agent_version != client_version {
        crate::actions::quit()?;
        return Err(anyhow::anyhow!(
            "client protocol version is {client_version} but agent protocol version is {agent_version}"
        ));
    }
    Ok(())
}

fn version_or_quit() -> anyhow::Result<u32> {
    crate::actions::version().inspect_err(|_| {
        let _ = crate::actions::quit();
    })
}

fn find_entry(
    db: &rbw::db::Db,
    needle: Needle,
    username: Option<&str>,
    folder: Option<&str>,
    ignore_case: bool,
    archived: bool,
) -> anyhow::Result<(rbw::db::Entry, DecryptedCipher)> {
    let entry = find_entry_undecrypted(
        db,
        needle,
        username,
        folder,
        ignore_case,
        archived,
        false,
    )?;
    let decrypted_entry = decrypt_cipher(&entry)?;
    Ok((entry, decrypted_entry))
}

// like find_entry, but without decrypting the secrets of the entry
fn find_entry_undecrypted(
    db: &rbw::db::Db,
    mut needle: Needle,
    username: Option<&str>,
    folder: Option<&str>,
    ignore_case: bool,
    archived: bool,
    exact_only: bool,
) -> anyhow::Result<rbw::db::Entry> {
    // an exact id is a deliberate pick, so it finds archived entries too
    if let Needle::Uuid(uuid, s) = needle {
        if let Some(entry) = find_by_uuid(&db.entries, uuid) {
            return uuid_pick(
                entry,
                username,
                folder,
                ignore_case,
                exact_only,
                || {
                    Ok(decrypt_entries(
                        std::iter::once(entry),
                        |entry| search_items(entry, false),
                        search_cipher,
                    )?
                    .into_iter()
                    .next()
                    .map(|(_, cipher)| cipher))
                },
            );
        }
        needle = Needle::Name(s);
    }

    let ciphers: Vec<(rbw::db::Entry, DecryptedSearchCipher)> =
        decrypt_entries(
            db.entries
                .iter()
                .filter(|entry| archive_visible(entry, archived)),
            |entry| search_items(entry, false),
            search_cipher,
        )?
        .into_iter()
        .map(|(entry, cipher)| (entry.clone(), cipher))
        .collect();
    let (entry, _) = find_entry_raw(
        &ciphers,
        &needle,
        username,
        folder,
        ignore_case,
        exact_only,
    )?;
    Ok(entry)
}

// turns the cipher json fetched from the server into an update request. every
// other field is sent back as is: the server clears `archivedDate` and
// `favorite` when an update leaves them out.
fn prepare_cipher_update(cipher: &mut serde_json::Value) {
    // the server rejects the update if the entry was changed elsewhere since
    // it was fetched
    if let Some(revision_date) = cipher.get("revisionDate").cloned() {
        cipher["lastKnownRevisionDate"] = revision_date;
    }
    // attachments are returned as a list, but updates take a map from id to
    // file name, and don't need it to keep the attachments.
    // `data` is the stored copy of name, notes, login and fields: the server
    // takes it over those when sent, so echoing it back drops every edit
    if let Some(cipher) = cipher.as_object_mut() {
        cipher.remove("attachments");
        cipher.remove("data");
    }
}

// archived entries are only shown when asked for, and then only them,
// like `bw list items --archived`
fn archive_visible(entry: &rbw::db::Entry, archived: bool) -> bool {
    entry.is_archived() == archived
}

fn find_by_uuid(
    entries: &[rbw::db::Entry],
    uuid: uuid::Uuid,
) -> Option<&rbw::db::Entry> {
    entries
        .iter()
        .find(|entry| uuid::Uuid::parse_str(&entry.id) == Ok(uuid))
}

// an id found in the db is the pick; a user or folder given with it must
// match too, and only then is the entry decrypted to check them
fn uuid_pick(
    entry: &rbw::db::Entry,
    username: Option<&str>,
    folder: Option<&str>,
    ignore_case: bool,
    exact_only: bool,
    cipher: impl FnOnce() -> anyhow::Result<Option<DecryptedSearchCipher>>,
) -> anyhow::Result<rbw::db::Entry> {
    if username.is_none() && folder.is_none() {
        return Ok(entry.clone());
    }
    match cipher()? {
        Some(cipher)
            if cipher.matches_owner(
                username,
                folder,
                ignore_case,
                exact_only,
            ) =>
        {
            Ok(entry.clone())
        }
        _ => Err(anyhow::anyhow!("no entry found")),
    }
}

fn find_entry_raw(
    entries: &[(rbw::db::Entry, DecryptedSearchCipher)],
    needle: &Needle,
    username: Option<&str>,
    folder: Option<&str>,
    ignore_case: bool,
    exact_only: bool,
) -> anyhow::Result<(rbw::db::Entry, DecryptedSearchCipher)> {
    let mut matches: Vec<(rbw::db::Entry, DecryptedSearchCipher)> = vec![];

    let find_matches = |strict_username, strict_folder, exact| {
        entries
            .iter()
            .filter(|&(_, decrypted_cipher)| {
                decrypted_cipher.matches(
                    needle,
                    username,
                    folder,
                    ignore_case,
                    strict_username,
                    strict_folder,
                    exact,
                )
            })
            .cloned()
            .collect()
    };

    // rm and edit take only an exact match: the tie-breaks below prefer an
    // entry with no user or folder, which would pick one of two silently
    if exact_only {
        matches = find_matches(false, false, true);
        if matches.len() == 1 {
            return Ok(matches[0].clone());
        }
    } else {
        for exact in [true, false] {
            matches = find_matches(true, true, exact);
            if matches.len() == 1 {
                return Ok(matches[0].clone());
            }

            let strict_folder_matches = find_matches(false, true, exact);
            let strict_username_matches = find_matches(true, false, exact);
            if strict_folder_matches.len() == 1
                && strict_username_matches.len() != 1
            {
                return Ok(strict_folder_matches[0].clone());
            } else if strict_folder_matches.len() != 1
                && strict_username_matches.len() == 1
            {
                return Ok(strict_username_matches[0].clone());
            }

            matches = find_matches(false, false, exact);
            if matches.len() == 1 {
                return Ok(matches[0].clone());
            }
        }
    }

    if matches.is_empty() {
        Err(anyhow::anyhow!("no entry found"))
    } else {
        let entries: Vec<String> = matches
            .iter()
            // errors end up on the terminal, so the names are always stripped
            // here, regardless of where stdout goes
            .map(|(_, decrypted)| {
                // rm and edit can only tell two exact matches apart by id
                if exact_only {
                    strip_unprintable(&format!(
                        "{} ({})",
                        decrypted.display_name(),
                        decrypted.id
                    ))
                } else {
                    strip_unprintable(&decrypted.display_name())
                }
            })
            .collect();
        let entries = entries.join(", ");
        Err(anyhow::anyhow!("multiple entries found: {entries}"))
    }
}

fn decrypt_field(
    name: Field,
    field: Option<&str>,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> Option<String> {
    let field = field
        .as_ref()
        .map(|field| crate::actions::decrypt(field, entry_key, org_id))
        .transpose();
    match field {
        Ok(field) => field,
        Err(e) => {
            log::warn!("failed to decrypt {name}: {e}");
            None
        }
    }
}

// an entry the agent rejects is skipped with a warning; any other error
// (agent gone, socket broken) aborts
fn skip_undecryptable<T>(
    id: &str,
    res: anyhow::Result<T>,
) -> Option<anyhow::Result<T>> {
    match res {
        Err(e) if e.is::<crate::actions::DecryptRejected>() => {
            log::warn!("skipping entry {id}: {e:#}");
            None
        }
        res => Some(res),
    }
}

// a field the agent rejects is dropped with a warning; any other error
// aborts
fn keep_decrypted<T>(
    id: &str,
    items: Vec<anyhow::Result<T>>,
) -> anyhow::Result<Vec<T>> {
    let mut out = vec![];
    for item in items {
        match item {
            Err(e) if e.is::<crate::actions::DecryptRejected>() => {
                log::warn!("skipping a field of {id}: {e:#}");
            }
            item => out.push(item?),
        }
    }
    Ok(out)
}

// which value of an entry a `DecryptItem` holds, so its plaintext lands in
// the right place and fails the way that value always has
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    // a failure skips the entry
    Name,
    Folder,
    // a failure drops the value with a warning
    User,
    Uri(Option<rbw::api::UriMatchType>),
    Notes,
    FieldValue,
}

pub fn entry_item(
    entry: &rbw::db::Entry,
    cipherstring: &str,
) -> rbw::protocol::DecryptItem {
    rbw::protocol::DecryptItem {
        cipherstring: cipherstring.to_string(),
        entry_key: entry.key.clone(),
        org_id: entry.org_id.clone(),
    }
}

fn list_items(
    entry: &rbw::db::Entry,
    fields: &[ListField],
) -> Vec<(Part, rbw::protocol::DecryptItem)> {
    let mut items = vec![];
    if fields.contains(&ListField::Name) {
        items.push((Part::Name, entry_item(entry, &entry.name)));
    }
    if let rbw::db::EntryData::Login {
        username: Some(username),
        ..
    } = &entry.data
    {
        if fields.contains(&ListField::User) {
            items.push((Part::User, entry_item(entry, username)));
        }
    }
    if let Some(folder) = &entry.folder {
        if fields.contains(&ListField::Folder) {
            // folder name should always be decrypted with the local key
            // because folders are local to a specific user's vault, not the
            // organization
            items.push((
                Part::Folder,
                rbw::protocol::DecryptItem {
                    cipherstring: folder.clone(),
                    entry_key: None,
                    org_id: None,
                },
            ));
        }
    }
    if let rbw::db::EntryData::Login { uris, .. } = &entry.data {
        if fields.contains(&ListField::Uri) {
            items.extend(uris.iter().map(|uri| {
                (Part::Uri(uri.match_type), entry_item(entry, &uri.uri))
            }));
        }
    }
    items
}

fn search_items(
    entry: &rbw::db::Entry,
    with_text: bool,
) -> Vec<(Part, rbw::protocol::DecryptItem)> {
    let mut items = list_items(
        entry,
        &[
            ListField::Name,
            ListField::User,
            ListField::Folder,
            ListField::Uri,
        ],
    );
    // notes and custom fields are only needed by `search`
    if with_text {
        items.extend(
            search_text_cipherstrings(entry)
                .into_iter()
                .map(|(part, s)| (part, entry_item(entry, s))),
        );
    }
    items
}

#[derive(Default)]
struct DecryptedParts {
    name: Option<String>,
    user: Option<String>,
    folder: Option<String>,
    uris: Vec<(String, Option<rbw::api::UriMatchType>)>,
    text: Vec<String>,
}

fn assemble_parts(
    parts: Vec<(Part, Result<String, String>)>,
) -> anyhow::Result<DecryptedParts> {
    let mut out = DecryptedParts::default();
    let mut notes = None;
    for (part, res) in parts {
        let res = res.map_err(crate::actions::DecryptRejected);
        match part {
            Part::Name => out.name = Some(res?),
            Part::Folder => out.folder = Some(res?),
            Part::User => {
                out.user = res
                    .map_err(|e| {
                        log::warn!(
                            "failed to decrypt {}: {e}",
                            Field::Username
                        );
                    })
                    .ok();
            }
            Part::Uri(match_type) => match res {
                Ok(uri) => out.uris.push((uri, match_type)),
                Err(e) => {
                    log::warn!("failed to decrypt {}: {e}", Field::Uris);
                }
            },
            Part::Notes => match res {
                Ok(n) => notes = Some(n),
                Err(e) => log::warn!("failed to decrypt notes: {e}"),
            },
            Part::FieldValue => match res {
                Ok(v) => out.text.push(v),
                Err(e) => {
                    log::warn!("failed to decrypt a custom field: {e}");
                }
            },
        }
    }
    out.text.extend(notes);
    Ok(out)
}

fn entry_type_name(entry: &rbw::db::Entry) -> String {
    match &entry.data {
        rbw::db::EntryData::Login { .. } => "Login",
        rbw::db::EntryData::Identity { .. } => "Identity",
        rbw::db::EntryData::SshKey { .. } => "SSH Key",
        rbw::db::EntryData::SecureNote => "Note",
        rbw::db::EntryData::Card { .. } => "Card",
    }
    .to_string()
}

fn list_cipher(
    entry: &rbw::db::Entry,
    fields: &[ListField],
    parts: Vec<(Part, Result<String, String>)>,
) -> anyhow::Result<DecryptedListCipher> {
    let parts = assemble_parts(parts)?;
    let has_uris = fields.contains(&ListField::Uri)
        && matches!(entry.data, rbw::db::EntryData::Login { .. });
    Ok(DecryptedListCipher {
        id: entry.id.clone(),
        name: parts.name,
        user: parts.user,
        folder: parts.folder,
        uris: has_uris
            .then(|| parts.uris.into_iter().map(|(uri, _)| uri).collect()),
        entry_type: fields
            .contains(&ListField::EntryType)
            .then(|| entry_type_name(entry)),
    })
}

fn search_cipher(
    entry: &rbw::db::Entry,
    parts: Vec<(Part, Result<String, String>)>,
) -> anyhow::Result<DecryptedSearchCipher> {
    let parts = assemble_parts(parts)?;
    Ok(DecryptedSearchCipher {
        id: entry.id.clone(),
        entry_type: entry_type_name(entry),
        folder: parts.folder,
        // search_items always asks for the name
        name: parts.name.unwrap_or_default(),
        user: parts.user,
        uris: parts.uris,
        text: parts.text,
    })
}

// all entries in one agent round trip; an entry the agent rejects is
// skipped, as `skip_undecryptable` says
fn decrypt_entries<'a, T>(
    entries: impl Iterator<Item = &'a rbw::db::Entry>,
    items: impl Fn(&rbw::db::Entry) -> Vec<(Part, rbw::protocol::DecryptItem)>,
    assemble: impl Fn(
        &rbw::db::Entry,
        Vec<(Part, Result<String, String>)>,
    ) -> anyhow::Result<T>,
) -> anyhow::Result<Vec<(&'a rbw::db::Entry, T)>> {
    let mut batch = vec![];
    let mut layout = vec![];
    for entry in entries {
        let (parts, entry_items): (Vec<_>, Vec<_>) =
            items(entry).into_iter().unzip();
        batch.extend(entry_items);
        layout.push((entry, parts));
    }
    // decrypt_many checks one plaintext came back per item
    let mut plaintexts =
        crate::actions::decrypt_many(batch, true)?.into_iter();
    layout
        .into_iter()
        .filter_map(|(entry, parts)| {
            let parts = parts.into_iter().zip(plaintexts.by_ref()).collect();
            skip_undecryptable(
                &entry.id,
                assemble(entry, parts).map(|t| (entry, t)),
            )
        })
        .collect()
}

// a protected entry's notes and fields would make the agent prompt for the
// master password, so `search` matches those on name, user, URIs and folder
fn search_text_cipherstrings(entry: &rbw::db::Entry) -> Vec<(Part, &str)> {
    if entry.master_password_reprompt() {
        return vec![];
    }
    entry
        .notes
        .as_deref()
        .map(|notes| (Part::Notes, notes))
        .into_iter()
        .chain(
            entry
                .fields
                .iter()
                .filter(|f| f.ty != Some(rbw::api::FieldType::Hidden))
                .filter_map(|f| f.value.as_deref())
                .map(|value| (Part::FieldValue, value)),
        )
        .collect()
}

fn decrypt_cipher(entry: &rbw::db::Entry) -> anyhow::Result<DecryptedCipher> {
    // folder name should always be decrypted with the local key because
    // folders are local to a specific user's vault, not the organization
    let folder = entry
        .folder
        .as_ref()
        .map(|folder| crate::actions::decrypt(folder, None, None))
        .transpose();
    let folder = match folder {
        Ok(folder) => folder,
        Err(e) => {
            log::warn!("failed to decrypt folder name: {e}");
            None
        }
    };
    let fields: Vec<anyhow::Result<_>> = entry
        .fields
        .iter()
        .map(|field| {
            Ok(DecryptedField {
                name: field
                    .name
                    .as_ref()
                    .map(|name| {
                        crate::actions::decrypt(
                            name,
                            entry.key.as_deref(),
                            entry.org_id.as_deref(),
                        )
                    })
                    .transpose()?,
                value: field
                    .value
                    .as_ref()
                    .map(|value| {
                        crate::actions::decrypt(
                            value,
                            entry.key.as_deref(),
                            entry.org_id.as_deref(),
                        )
                    })
                    .transpose()?,
                ty: field.ty,
            })
        })
        .collect();
    let fields = keep_decrypted(&entry.id, fields)?;
    let notes = entry
        .notes
        .as_ref()
        .map(|notes| {
            crate::actions::decrypt(
                notes,
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            )
        })
        .transpose();
    let notes = match notes {
        Ok(notes) => notes,
        Err(e) => {
            log::warn!("failed to decrypt notes: {e}");
            None
        }
    };
    let history: Vec<anyhow::Result<_>> = entry
        .history
        .iter()
        .map(|history_entry| -> anyhow::Result<_> {
            Ok(DecryptedHistoryEntry {
                last_used_date: history_entry.last_used_date.clone(),
                password: crate::actions::decrypt(
                    &history_entry.password,
                    entry.key.as_deref(),
                    entry.org_id.as_deref(),
                )?,
            })
        })
        .collect();
    let history = keep_decrypted(&entry.id, history)?;

    let data = match &entry.data {
        rbw::db::EntryData::Login {
            username,
            password,
            totp,
            uris,
        } => DecryptedData::Login {
            username: decrypt_field(
                Field::Username,
                username.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            password: decrypt_field(
                Field::Password,
                password.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            totp: decrypt_field(
                Field::Totp,
                totp.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            uris: uris
                .iter()
                .map(|s| {
                    decrypt_field(
                        Field::Uris,
                        Some(&s.uri),
                        entry.key.as_deref(),
                        entry.org_id.as_deref(),
                    )
                    .map(|uri| DecryptedUri {
                        uri,
                        match_type: s.match_type,
                    })
                })
                .collect(),
        },
        rbw::db::EntryData::Card {
            cardholder_name,
            number,
            brand,
            exp_month,
            exp_year,
            code,
        } => DecryptedData::Card {
            cardholder_name: decrypt_field(
                Field::Cardholder,
                cardholder_name.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            number: decrypt_field(
                Field::CardNumber,
                number.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            brand: decrypt_field(
                Field::Brand,
                brand.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            exp_month: decrypt_field(
                Field::ExpMonth,
                exp_month.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            exp_year: decrypt_field(
                Field::ExpYear,
                exp_year.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            code: decrypt_field(
                Field::Cvv,
                code.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
        },
        rbw::db::EntryData::Identity {
            title,
            first_name,
            middle_name,
            last_name,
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
        } => DecryptedData::Identity {
            title: decrypt_field(
                Field::Title,
                title.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            first_name: decrypt_field(
                Field::FirstName,
                first_name.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            middle_name: decrypt_field(
                Field::MiddleName,
                middle_name.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            last_name: decrypt_field(
                Field::LastName,
                last_name.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            address1: decrypt_field(
                Field::Address1,
                address1.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            address2: decrypt_field(
                Field::Address2,
                address2.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            address3: decrypt_field(
                Field::Address3,
                address3.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            city: decrypt_field(
                Field::City,
                city.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            state: decrypt_field(
                Field::State,
                state.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            postal_code: decrypt_field(
                Field::PostalCode,
                postal_code.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            country: decrypt_field(
                Field::Country,
                country.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            phone: decrypt_field(
                Field::Phone,
                phone.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            email: decrypt_field(
                Field::Email,
                email.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            ssn: decrypt_field(
                Field::Ssn,
                ssn.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            license_number: decrypt_field(
                Field::License,
                license_number.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            passport_number: decrypt_field(
                Field::Passport,
                passport_number.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            username: decrypt_field(
                Field::Username,
                username.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
        },
        rbw::db::EntryData::SecureNote => DecryptedData::SecureNote {},
        rbw::db::EntryData::SshKey {
            public_key,
            fingerprint,
            private_key,
        } => DecryptedData::SshKey {
            public_key: decrypt_field(
                Field::PublicKey,
                public_key.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            fingerprint: decrypt_field(
                Field::Fingerprint,
                fingerprint.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
            private_key: decrypt_field(
                Field::PrivateKey,
                private_key.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            ),
        },
    };

    Ok(DecryptedCipher {
        id: entry.id.clone(),
        folder,
        name: crate::actions::decrypt(
            &entry.name,
            entry.key.as_deref(),
            entry.org_id.as_deref(),
        )?,
        data,
        fields,
        notes,
        history,
    })
}

// unwrap is safe here because unlock() is guaranteed to populate these or
// error
fn api_tokens(db: &rbw::db::Db) -> (&str, &str) {
    (
        db.access_token.as_deref().unwrap(),
        db.refresh_token.as_deref().unwrap(),
    )
}

// api_tokens without the panic, for callers that do not unlock() first
fn logged_in_tokens(db: &rbw::db::Db) -> anyhow::Result<(&str, &str)> {
    if db.access_token.is_none() || db.refresh_token.is_none() {
        return Err(anyhow::anyhow!("not logged in"));
    }
    Ok(api_tokens(db))
}

fn store_tokens(
    db: &mut rbw::db::Db,
    tokens: Option<rbw::actions::RefreshedTokens>,
) -> anyhow::Result<()> {
    if let Some(tokens) = tokens {
        // save into a fresh load: the agent may have synced (and rotated
        // tokens) while the request was in flight
        let mut current = load_db()?;
        tokens.clone().store(&mut current);
        save_db(&current)?;
        tokens.store(db);
    }
    Ok(())
}

fn edit_contents(password: Option<&str>, notes: Option<&str>) -> String {
    let mut contents = format!("{}\n", password.unwrap_or(""));
    if let Some(notes) = notes {
        write!(contents, "\n{notes}\n").unwrap();
    }
    contents
}

fn check_editable_password(password: &str) -> anyhow::Result<()> {
    if password.contains('\n') {
        return Err(anyhow::anyhow!(
            "this password has a line break: edit it in `rbw tui` or the web vault"
        ));
    }
    Ok(())
}

// the editor output, with or without the help text and with or without one
// extra trailing newline that editors add, equals what was sent
fn unchanged(sent: &str, help: &str, got: &str) -> bool {
    let got = got.strip_suffix('\n').unwrap_or(got);
    let with_help = format!("{sent}{help}");
    [sent, with_help.as_str()]
        .iter()
        .any(|c| got == *c || c.strip_suffix('\n').is_some_and(|c| got == c))
}

fn parse_editor(
    contents: &str,
    help: &str,
) -> (Option<String>, Option<String>) {
    let mut lines = contents.lines();

    let password = lines
        .next()
        .filter(|line| !line.is_empty())
        .map(std::string::ToString::to_string);

    let mut notes: String = lines
        .skip_while(|line| line.is_empty())
        .filter(|line| line.is_empty() || !help.lines().any(|h| h == *line))
        .fold(String::new(), |mut notes, line| {
            notes.push_str(line);
            notes.push('\n');
            notes
        });
    while notes.ends_with('\n') {
        notes.pop();
    }
    let notes = if notes.is_empty() { None } else { Some(notes) };

    (password, notes)
}

pub fn load_db() -> anyhow::Result<rbw::db::Db> {
    rbw::db::Db::load_configured().map_err(anyhow::Error::new)
}

fn save_db(db: &rbw::db::Db) -> anyhow::Result<()> {
    db.save_configured().map_err(anyhow::Error::new)
}

fn remove_db() -> anyhow::Result<()> {
    rbw::db::Db::remove_configured().map_err(anyhow::Error::new)
}

fn display_field(name: &str, field: Option<&str>, clipboard: bool) -> bool {
    field.map_or_else(
        || false,
        |field| val_display_or_store(clipboard, &format!("{name}: {field}")),
    )
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_keep_decrypted() {
        let rejected = || {
            Err(anyhow::Error::new(crate::actions::DecryptRejected(
                "bad".into(),
            )))
        };
        let out = keep_decrypted("id", vec![Ok(1), rejected(), Ok(3)]);
        assert_eq!(out.unwrap(), vec![1, 3]);
        let out =
            keep_decrypted("id", vec![Ok(1), Err(anyhow::anyhow!("x"))]);
        assert!(out.is_err());
    }

    #[test]
    fn test_config_or_new() {
        use std::io::{Error as Io, ErrorKind};
        let file = std::path::PathBuf::from("config.json");
        let c = config_or_new(Err(rbw::error::Error::LoadConfig {
            source: Io::from(ErrorKind::NotFound),
            file: file.clone(),
        }))
        .unwrap();
        assert!(c.email.is_none());
        assert!(config_or_new(Err(rbw::error::Error::LoadConfig {
            source: Io::from(ErrorKind::PermissionDenied),
            file: file.clone(),
        }))
        .is_err());
        let source =
            serde_json::from_str::<rbw::config::Config>("{,").unwrap_err();
        assert!(config_or_new(Err(rbw::error::Error::LoadConfigJson {
            source,
            file,
        }))
        .is_err());
    }

    #[test]
    fn test_stops_agent() {
        assert!(!stops_agent("tui_icons"));
        assert!(!stops_agent("tui_sort"));
        for k in [
            "email",
            "sso_id",
            "base_url",
            "identity_url",
            "ui_url",
            "notifications_url",
            "client_cert_path",
            "lock_timeout",
            "sync_interval",
            "pinentry",
            "fido2_unlock",
        ] {
            assert!(stops_agent(k), "{k}");
        }
    }

    #[test]
    fn test_custom_field_prefers_exact_name() {
        let field = |n: &str, v: &str| DecryptedField {
            name: Some(n.into()),
            value: Some(v.into()),
            ty: None,
        };
        let cipher = DecryptedCipher {
            id: String::new(),
            folder: None,
            name: String::new(),
            data: DecryptedData::SecureNote,
            fields: vec![field("Spinner", "s"), field("PIN", "1234")],
            notes: None,
            history: vec![],
        };
        assert_eq!(cipher.custom_field("pin"), Some("1234"));
        assert_eq!(cipher.custom_field("spin"), Some("s"));
        assert_eq!(cipher.custom_field("nope"), None);
    }

    #[test]
    fn test_assemble_parts_drops_bad_field_value() {
        let parts = assemble_parts(vec![
            (Part::Name, Ok("n".to_string())),
            (Part::FieldValue, Err("bad mac".to_string())),
            (Part::FieldValue, Ok("v".to_string())),
        ])
        .unwrap();
        assert_eq!(parts.name.as_deref(), Some("n"));
        assert_eq!(parts.text, vec!["v".to_string()]);
    }

    #[test]
    fn test_display_field_password_missing_is_not_found() {
        let cipher = DecryptedCipher {
            id: String::new(),
            folder: None,
            name: String::new(),
            data: DecryptedData::Login {
                username: None,
                password: None,
                totp: None,
                uris: None,
            },
            fields: vec![],
            notes: None,
            history: vec![],
        };
        assert!(!cipher.display_field("password", false).unwrap());
    }

    #[test]
    fn test_display_field_identity_parts() {
        let cipher = DecryptedCipher {
            id: String::new(),
            folder: None,
            name: String::new(),
            data: DecryptedData::Identity {
                title: None,
                first_name: Some("Ann".to_string()),
                middle_name: None,
                last_name: None,
                address1: None,
                address2: Some("Apt 2".to_string()),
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
            fields: vec![],
            notes: None,
            history: vec![],
        };
        assert!(cipher.display_field("first_name", false).unwrap());
        assert!(cipher.display_field("address2", false).unwrap());
        assert!(!cipher.display_field("middle_name", false).unwrap());
    }

    #[test]
    fn test_display_field_bad_totp_is_error() {
        let cipher = DecryptedCipher {
            id: String::new(),
            folder: None,
            name: String::new(),
            data: DecryptedData::Login {
                username: None,
                password: None,
                totp: Some(
                    "otpauth://totp/x?secret=JBSWY3DP&algorithm=nope"
                        .to_string(),
                ),
                uris: None,
            },
            fields: vec![],
            notes: None,
            history: vec![],
        };
        assert!(cipher.display_field("totp", false).is_err());
    }

    #[test]
    fn test_unchanged_editor_output() {
        let with_help = |s: &str| format!("{s}{HELP_PW}");
        assert!(unchanged("pw\n", HELP_PW, &with_help("pw\n")));
        assert!(unchanged("pw\n", HELP_PW, "pw\n"));
        assert!(unchanged(
            "pw\n",
            HELP_PW,
            &format!("{}\n", with_help("pw\n"))
        ));
        assert!(!unchanged("pw\n", HELP_PW, &with_help("pw2\n")));
        let s = "pw\n\n\nnotes\n\n";
        assert!(unchanged(s, HELP_PW, &with_help(s)));
        assert!(!unchanged(
            "pw\n\nnotes\n",
            HELP_PW,
            &with_help("pw\n\nnotes2\n")
        ));
        let c = edit_contents(Some("pw"), Some("\n\nnotes\n"));
        assert!(unchanged(&c, HELP_PW, &with_help(&c)));
    }

    #[test]
    fn test_check_not_empty() {
        let e = check_not_empty(None, None).unwrap_err();
        assert_eq!(e.to_string(), "aborting: empty password and notes");
        assert!(check_not_empty(Some("p"), None).is_ok());
        assert!(check_not_empty(None, Some("n")).is_ok());
    }

    #[test]
    fn test_check_editable_password() {
        assert!(check_editable_password("a\nb").is_err());
        assert!(check_editable_password("ab").is_ok());
    }

    #[test]
    fn test_parse_editor_keeps_hash_lines() {
        let text = format!("pw\n\n# Backup codes\n1234\n{HELP_PW}");
        assert_eq!(
            parse_editor(&text, HELP_PW),
            (Some("pw".into()), Some("# Backup codes\n1234".into()))
        );
    }

    #[test]
    fn test_parse_editor_empty_password_is_none() {
        assert_eq!(
            parse_editor(&format!("\n\nnote\n{HELP_PW}"), HELP_PW),
            (None, Some("note".into()))
        );
    }

    #[test]
    fn test_parse_editor_piped_without_help() {
        assert_eq!(
            parse_editor("pw\n# not help\n", HELP_PW),
            (Some("pw".into()), Some("# not help".into()))
        );
    }

    #[test]
    fn test_json_for_terminal() {
        let s = "x\u{202e}gpj\u{9b}";
        let out = json_for_terminal(&serde_json::to_string(s).unwrap());
        assert!(!out.contains('\u{202e}') && !out.contains('\u{9b}'));
        assert_eq!(serde_json::from_str::<String>(&out).unwrap(), s);
    }

    #[test]
    fn test_raw_json_piped() {
        let j = serde_json::to_string("a\u{202e}b").unwrap();
        assert_eq!(raw_json(&j, false), j.as_str());
    }

    #[test]
    fn test_strip_unprintable() {
        assert_eq!(
            strip_unprintable("a\x1b[31mb\x07\r\nc\td\u{9b}"),
            "a\u{fffd}[31mb\u{fffd}\u{fffd}\nc\td\u{fffd}"
        );
        assert_eq!(strip_unprintable("a\u{202e}b"), "a\u{fffd}b");
    }

    #[test]
    fn test_find_entry_exact_only() {
        let entries = &[make_entry("github-work", None, None, &[])];
        let find = |needle: &str, exact_only| {
            find_entry_raw(
                entries,
                &parse_needle(needle).unwrap(),
                None,
                None,
                false,
                exact_only,
            )
        };
        assert!(find("github", false).is_ok());
        let err = find("github", true).unwrap_err();
        assert!(err.to_string().contains("no entry found"));
        assert!(find("github-work", true).is_ok());
    }

    #[test]
    fn test_exact_only_ambiguous() {
        let entries = &[
            make_entry("codeberg", Some("foo"), None, &[]),
            make_entry("codeberg", None, None, &[]),
        ];
        let needle = Needle::Name("codeberg".into());
        let err = find_entry_raw(entries, &needle, None, None, false, true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("multiple entries found"), "{err}");
        assert!(err.contains(&entries[0].0.id), "{err}");
        assert!(err.contains(&entries[1].0.id), "{err}");
        assert!(entries_eq(
            &find_entry_raw(entries, &needle, Some("foo"), None, false, true)
                .unwrap(),
            &entries[0],
        ));
    }

    #[test]
    fn test_uuid_owner_filter() {
        let (_, alice) = make_entry("n", Some("alice"), Some("Work"), &[]);
        assert!(!alice.matches_owner(Some("bob"), None, false, false));
        assert!(alice.matches_owner(Some("ali"), None, false, false));
        assert!(!alice.matches_owner(Some("ali"), None, false, true));
        assert!(alice.matches_owner(None, Some("work"), true, true));
        assert!(!alice.matches_owner(None, Some("work"), false, true));
        let (_, nobody) = make_entry("n", None, None, &[]);
        assert!(!nobody.matches_owner(Some("bob"), None, false, false));
        assert!(!nobody.matches_owner(None, Some("Work"), false, false));
        assert!(nobody.matches_owner(None, None, false, true));
    }

    #[test]
    fn test_uuid_pick() {
        let (entry, cipher) = make_entry("n", Some("alice"), None, &[]);
        let picked = uuid_pick(&entry, None, None, false, false, || {
            panic!("decrypted without a user or folder")
        })
        .unwrap();
        assert_eq!(picked, entry);
        let err = uuid_pick(&entry, Some("bob"), None, false, false, || {
            Ok(Some(cipher.clone()))
        })
        .unwrap_err();
        assert!(err.to_string().contains("no entry found"));
        assert_eq!(
            uuid_pick(&entry, Some("alice"), None, false, true, || {
                Ok(Some(cipher.clone()))
            })
            .unwrap(),
            entry
        );
        let err =
            uuid_pick(&entry, Some("alice"), None, false, false, || Ok(None))
                .unwrap_err();
        assert!(err.to_string().contains("no entry found"));
    }

    #[test]
    fn test_find_entry() {
        let entries = &[
            make_entry("github", Some("foo"), None, &[]),
            make_entry("gitlab", Some("foo"), None, &[]),
            make_entry("gitlab", Some("bar"), None, &[]),
            make_entry("gitter", Some("baz"), None, &[]),
            make_entry("git", Some("foo"), None, &[]),
            make_entry("bitwarden", None, None, &[]),
            make_entry("github", Some("foo"), Some("websites"), &[]),
            make_entry("github", Some("foo"), Some("ssh"), &[]),
            make_entry("github", Some("root"), Some("ssh"), &[]),
            make_entry("codeberg", Some("foo"), None, &[]),
            make_entry("codeberg", None, None, &[]),
            make_entry("1password", Some("foo"), None, &[]),
            make_entry("1password", None, Some("foo"), &[]),
        ];

        assert!(
            one_match(entries, "github", Some("foo"), None, 0, false),
            "foo@github"
        );
        assert!(
            one_match(entries, "GITHUB", Some("foo"), None, 0, true),
            "foo@GITHUB"
        );
        assert!(one_match(entries, "github", None, None, 0, false), "github");
        assert!(one_match(entries, "GITHUB", None, None, 0, true), "GITHUB");
        assert!(
            one_match(entries, "gitlab", Some("foo"), None, 1, false),
            "foo@gitlab"
        );
        assert!(
            one_match(entries, "GITLAB", Some("foo"), None, 1, true),
            "foo@GITLAB"
        );
        assert!(
            one_match(entries, "git", Some("bar"), None, 2, false),
            "bar@git"
        );
        assert!(
            one_match(entries, "GIT", Some("bar"), None, 2, true),
            "bar@GIT"
        );
        assert!(
            one_match(entries, "gitter", Some("ba"), None, 3, false),
            "ba@gitter"
        );
        assert!(
            one_match(entries, "GITTER", Some("ba"), None, 3, true),
            "ba@GITTER"
        );
        assert!(
            one_match(entries, "git", Some("foo"), None, 4, false),
            "foo@git"
        );
        assert!(
            one_match(entries, "GIT", Some("foo"), None, 4, true),
            "foo@GIT"
        );
        assert!(one_match(entries, "git", None, None, 4, false), "git");
        assert!(one_match(entries, "GIT", None, None, 4, true), "GIT");
        assert!(
            one_match(entries, "bitwarden", None, None, 5, false),
            "bitwarden"
        );
        assert!(
            one_match(entries, "BITWARDEN", None, None, 5, true),
            "BITWARDEN"
        );
        assert!(
            one_match(
                entries,
                "github",
                Some("foo"),
                Some("websites"),
                6,
                false
            ),
            "websites/foo@github"
        );
        assert!(
            one_match(
                entries,
                "GITHUB",
                Some("foo"),
                Some("websites"),
                6,
                true
            ),
            "websites/foo@GITHUB"
        );
        assert!(
            one_match(entries, "github", Some("foo"), Some("ssh"), 7, false),
            "ssh/foo@github"
        );
        assert!(
            one_match(entries, "GITHUB", Some("foo"), Some("ssh"), 7, true),
            "ssh/foo@GITHUB"
        );
        assert!(
            one_match(entries, "github", Some("root"), None, 8, false),
            "ssh/root@github"
        );
        assert!(
            one_match(entries, "GITHUB", Some("root"), None, 8, true),
            "ssh/root@GITHUB"
        );

        assert!(
            no_matches(entries, "gitlab", Some("baz"), None, false),
            "baz@gitlab"
        );
        assert!(
            no_matches(entries, "GITLAB", Some("baz"), None, true),
            "baz@"
        );
        assert!(
            no_matches(entries, "bitbucket", Some("foo"), None, false),
            "foo@bitbucket"
        );
        assert!(
            no_matches(entries, "BITBUCKET", Some("foo"), None, true),
            "foo@BITBUCKET"
        );
        assert!(
            no_matches(entries, "github", Some("foo"), Some("bar"), false),
            "bar/foo@github"
        );
        assert!(
            no_matches(entries, "GITHUB", Some("foo"), Some("bar"), true),
            "bar/foo@"
        );
        assert!(
            no_matches(entries, "gitlab", Some("foo"), Some("bar"), false),
            "bar/foo@gitlab"
        );
        assert!(
            no_matches(entries, "GITLAB", Some("foo"), Some("bar"), true),
            "bar/foo@GITLAB"
        );

        assert!(many_matches(entries, "gitlab", None, None, false), "gitlab");
        assert!(many_matches(entries, "gitlab", None, None, true), "GITLAB");
        assert!(
            many_matches(entries, "gi", Some("foo"), None, false),
            "foo@gi"
        );
        assert!(
            many_matches(entries, "GI", Some("foo"), None, true),
            "foo@GI"
        );
        assert!(
            many_matches(entries, "git", Some("ba"), None, false),
            "ba@git"
        );
        assert!(
            many_matches(entries, "GIT", Some("ba"), None, true),
            "ba@GIT"
        );
        assert!(
            many_matches(entries, "github", Some("foo"), Some("s"), false),
            "s/foo@github"
        );
        assert!(
            many_matches(entries, "GITHUB", Some("foo"), Some("s"), true),
            "s/foo@GITHUB"
        );

        assert!(
            one_match(entries, "codeberg", Some("foo"), None, 9, false),
            "foo@codeberg"
        );
        assert!(
            one_match(entries, "codeberg", None, None, 10, false),
            "codeberg"
        );
        assert!(
            no_matches(entries, "codeberg", Some("bar"), None, false),
            "bar@codeberg"
        );

        assert!(
            many_matches(entries, "1password", None, None, false),
            "1password"
        );
    }

    #[test]
    fn test_prepare_cipher_update_keeps_archive_and_favorite() {
        let mut c = serde_json::json!({
            "archivedDate": "2026-11-01T00:00:00Z",
            "favorite": true,
            "revisionDate": "2026-11-02T00:00:00Z",
            "attachments": [{"id": "a"}],
            "data": r#"{"name":"2.old|x|y"}"#,
            "name": "2.new|x|y"
        });
        prepare_cipher_update(&mut c);
        assert!(c.get("data").is_none());
        assert_eq!(c["name"], "2.new|x|y");
        assert_eq!(c["archivedDate"], "2026-11-01T00:00:00Z");
        assert_eq!(c["favorite"], true);
        assert_eq!(c["lastKnownRevisionDate"], "2026-11-02T00:00:00Z");
        assert!(c.get("attachments").is_none());
    }

    #[test]
    fn test_archive_visible() {
        let active = make_entry("active", None, None, &[]).0;
        let mut archived = make_entry("archived", None, None, &[]).0;
        archived.archived_date = Some("2026-11-01T00:00:00Z".to_string());

        assert!(archive_visible(&active, false));
        assert!(!archive_visible(&active, true));
        assert!(!archive_visible(&archived, false));
        assert!(archive_visible(&archived, true));
    }

    #[test]
    fn test_find_by_uuid_ignores_archive() {
        let active = make_entry("active", None, None, &[]).0;
        let mut archived = make_entry("archived", None, None, &[]).0;
        archived.archived_date = Some("2026-11-01T00:00:00Z".to_string());
        let entries = vec![active.clone(), archived.clone()];

        let uuid = |e: &rbw::db::Entry| uuid::Uuid::parse_str(&e.id).unwrap();
        assert_eq!(find_by_uuid(&entries, uuid(&archived)), Some(&archived));
        assert_eq!(find_by_uuid(&entries, uuid(&active)), Some(&active));
        assert_eq!(find_by_uuid(&entries, uuid::Uuid::new_v4()), None);
    }

    #[test]
    fn test_find_by_uuid() {
        let entries = &[
            make_entry("github", Some("foo"), None, &[]),
            make_entry("gitlab", Some("foo"), None, &[]),
            make_entry("gitlab", Some("bar"), None, &[]),
            make_entry(
                "12345678-1234-1234-1234-1234567890ab",
                None,
                None,
                &[],
            ),
            make_entry(
                "12345678-1234-1234-1234-1234567890AC",
                None,
                None,
                &[],
            ),
            make_entry("123456781234123412341234567890AD", None, None, &[]),
        ];

        let db: Vec<rbw::db::Entry> =
            entries.iter().map(|(entry, _)| entry.clone()).collect();
        // the real id path: find_by_uuid, then the user and folder check
        let by_id = |id: &str, idx: usize| {
            let Needle::Uuid(uuid, _) = parse_needle(id).unwrap() else {
                panic!("{id} is not a uuid");
            };
            let entry = find_by_uuid(&db, uuid).unwrap();
            uuid_pick(entry, None, None, false, false, || unreachable!())
                .unwrap()
                == entries[idx].0
        };

        assert!(by_id(&entries[0].0.id, 0), "foo@github");
        assert!(by_id(&entries[1].0.id, 1), "foo@gitlab");
        assert!(by_id(&entries[2].0.id, 2), "bar@gitlab");
        assert!(by_id(&entries[0].0.id.to_uppercase(), 0), "foo@github");
        assert!(by_id(&entries[0].0.id.to_lowercase(), 0), "foo@github");

        assert!(by_id(&entries[3].0.id, 3));
        assert!(one_match(
            entries,
            "12345678-1234-1234-1234-1234567890ab",
            None,
            None,
            3,
            false
        ));
        assert!(no_matches(
            entries,
            "12345678-1234-1234-1234-1234567890AB",
            None,
            None,
            false
        ));
        assert!(one_match(
            entries,
            "12345678-1234-1234-1234-1234567890AB",
            None,
            None,
            3,
            true
        ));
        assert!(by_id(&entries[4].0.id, 4));
        assert!(one_match(
            entries,
            "12345678-1234-1234-1234-1234567890AC",
            None,
            None,
            4,
            false
        ));
        assert!(by_id(&entries[5].0.id, 5));
        assert!(one_match(
            entries,
            "123456781234123412341234567890AD",
            None,
            None,
            5,
            false
        ));
    }

    #[test]
    fn test_find_by_url_default() {
        let entries = &[
            make_entry("one", None, None, &[("https://one.com/", None)]),
            make_entry("two", None, None, &[("https://two.com/login", None)]),
            make_entry(
                "three",
                None,
                None,
                &[("https://login.three.com/", None)],
            ),
            make_entry("four", None, None, &[("four.com", None)]),
            make_entry(
                "five",
                None,
                None,
                &[("https://five.com:8080/", None)],
            ),
            make_entry("six", None, None, &[("six.com:8080", None)]),
            make_entry("seven", None, None, &[("192.168.0.128:8080", None)]),
        ];

        assert!(
            one_match(entries, "https://one.com/", None, None, 0, false),
            "one"
        );
        assert!(
            one_match(
                entries,
                "https://login.one.com/",
                None,
                None,
                0,
                false
            ),
            "one"
        );
        assert!(
            one_match(entries, "https://one.com:443/", None, None, 0, false),
            "one"
        );
        assert!(no_matches(entries, "one.com", None, None, false), "one");
        assert!(no_matches(entries, "https", None, None, false), "one");
        assert!(no_matches(entries, "com", None, None, false), "one");
        assert!(
            no_matches(entries, "https://com/", None, None, false),
            "one"
        );

        assert!(
            one_match(entries, "https://two.com/", None, None, 1, false),
            "two"
        );
        assert!(
            one_match(
                entries,
                "https://two.com/other-page",
                None,
                None,
                1,
                false
            ),
            "two"
        );

        assert!(
            one_match(
                entries,
                "https://login.three.com/",
                None,
                None,
                2,
                false
            ),
            "three"
        );
        assert!(
            no_matches(entries, "https://three.com/", None, None, false),
            "three"
        );

        assert!(
            one_match(entries, "https://four.com/", None, None, 3, false),
            "four"
        );

        assert!(
            one_match(
                entries,
                "https://five.com:8080/",
                None,
                None,
                4,
                false
            ),
            "five"
        );
        assert!(
            no_matches(entries, "https://five.com/", None, None, false),
            "five"
        );

        assert!(
            one_match(entries, "https://six.com:8080/", None, None, 5, false),
            "six"
        );
        assert!(
            no_matches(entries, "https://six.com/", None, None, false),
            "six"
        );
        assert!(
            one_match(
                entries,
                "https://192.168.0.128:8080/",
                None,
                None,
                6,
                false
            ),
            "seven"
        );
        assert!(
            no_matches(entries, "https://192.168.0.128/", None, None, false),
            "seven"
        );
    }

    #[test]
    fn test_find_by_url_domain() {
        let entries = &[
            make_entry(
                "one",
                None,
                None,
                &[("https://one.com/", Some(rbw::api::UriMatchType::Domain))],
            ),
            make_entry(
                "two",
                None,
                None,
                &[(
                    "https://two.com/login",
                    Some(rbw::api::UriMatchType::Domain),
                )],
            ),
            make_entry(
                "three",
                None,
                None,
                &[(
                    "https://login.three.com/",
                    Some(rbw::api::UriMatchType::Domain),
                )],
            ),
            make_entry(
                "four",
                None,
                None,
                &[("four.com", Some(rbw::api::UriMatchType::Domain))],
            ),
            make_entry(
                "five",
                None,
                None,
                &[(
                    "https://five.com:8080/",
                    Some(rbw::api::UriMatchType::Domain),
                )],
            ),
            make_entry(
                "six",
                None,
                None,
                &[("six.com:8080", Some(rbw::api::UriMatchType::Domain))],
            ),
            make_entry(
                "seven",
                None,
                None,
                &[(
                    "192.168.0.128:8080",
                    Some(rbw::api::UriMatchType::Domain),
                )],
            ),
        ];

        assert!(
            one_match(entries, "https://one.com/", None, None, 0, false),
            "one"
        );
        assert!(
            one_match(
                entries,
                "https://login.one.com/",
                None,
                None,
                0,
                false
            ),
            "one"
        );
        assert!(
            one_match(entries, "https://one.com:443/", None, None, 0, false),
            "one"
        );
        assert!(no_matches(entries, "one.com", None, None, false), "one");
        assert!(no_matches(entries, "https", None, None, false), "one");
        assert!(no_matches(entries, "com", None, None, false), "one");
        assert!(
            no_matches(entries, "https://com/", None, None, false),
            "one"
        );

        assert!(
            one_match(entries, "https://two.com/", None, None, 1, false),
            "two"
        );
        assert!(
            one_match(
                entries,
                "https://two.com/other-page",
                None,
                None,
                1,
                false
            ),
            "two"
        );

        assert!(
            one_match(
                entries,
                "https://login.three.com/",
                None,
                None,
                2,
                false
            ),
            "three"
        );
        assert!(
            no_matches(entries, "https://three.com/", None, None, false),
            "three"
        );

        assert!(
            one_match(entries, "https://four.com/", None, None, 3, false),
            "four"
        );

        assert!(
            one_match(
                entries,
                "https://five.com:8080/",
                None,
                None,
                4,
                false
            ),
            "five"
        );
        assert!(
            no_matches(entries, "https://five.com/", None, None, false),
            "five"
        );

        assert!(
            one_match(entries, "https://six.com:8080/", None, None, 5, false),
            "six"
        );
        assert!(
            no_matches(entries, "https://six.com/", None, None, false),
            "six"
        );
        assert!(
            one_match(
                entries,
                "https://192.168.0.128:8080/",
                None,
                None,
                6,
                false
            ),
            "seven"
        );
        assert!(
            no_matches(entries, "https://192.168.0.128/", None, None, false),
            "seven"
        );
    }

    #[test]
    fn test_find_by_url_host() {
        let entries = &[
            make_entry(
                "one",
                None,
                None,
                &[("https://one.com/", Some(rbw::api::UriMatchType::Host))],
            ),
            make_entry(
                "two",
                None,
                None,
                &[(
                    "https://two.com/login",
                    Some(rbw::api::UriMatchType::Host),
                )],
            ),
            make_entry(
                "three",
                None,
                None,
                &[(
                    "https://login.three.com/",
                    Some(rbw::api::UriMatchType::Host),
                )],
            ),
            make_entry(
                "four",
                None,
                None,
                &[("four.com", Some(rbw::api::UriMatchType::Host))],
            ),
            make_entry(
                "five",
                None,
                None,
                &[(
                    "https://five.com:8080/",
                    Some(rbw::api::UriMatchType::Host),
                )],
            ),
            make_entry(
                "six",
                None,
                None,
                &[("six.com:8080", Some(rbw::api::UriMatchType::Host))],
            ),
            make_entry(
                "seven",
                None,
                None,
                &[("192.168.0.128:8080", Some(rbw::api::UriMatchType::Host))],
            ),
        ];

        assert!(
            one_match(entries, "https://one.com/", None, None, 0, false),
            "one"
        );
        assert!(
            no_matches(entries, "https://login.one.com/", None, None, false),
            "one"
        );
        assert!(
            one_match(entries, "https://one.com:443/", None, None, 0, false),
            "one"
        );
        assert!(no_matches(entries, "one.com", None, None, false), "one");
        assert!(no_matches(entries, "https", None, None, false), "one");
        assert!(no_matches(entries, "com", None, None, false), "one");
        assert!(
            no_matches(entries, "https://com/", None, None, false),
            "one"
        );

        assert!(
            one_match(entries, "https://two.com/", None, None, 1, false),
            "two"
        );
        assert!(
            one_match(
                entries,
                "https://two.com/other-page",
                None,
                None,
                1,
                false
            ),
            "two"
        );

        assert!(
            one_match(
                entries,
                "https://login.three.com/",
                None,
                None,
                2,
                false
            ),
            "three"
        );
        assert!(
            no_matches(entries, "https://three.com/", None, None, false),
            "three"
        );

        assert!(
            one_match(entries, "https://four.com/", None, None, 3, false),
            "four"
        );

        assert!(
            one_match(
                entries,
                "https://five.com:8080/",
                None,
                None,
                4,
                false
            ),
            "five"
        );
        assert!(
            no_matches(entries, "https://five.com/", None, None, false),
            "five"
        );

        assert!(
            one_match(entries, "https://six.com:8080/", None, None, 5, false),
            "six"
        );
        assert!(
            no_matches(entries, "https://six.com/", None, None, false),
            "six"
        );
        assert!(
            one_match(
                entries,
                "https://192.168.0.128:8080/",
                None,
                None,
                6,
                false
            ),
            "seven"
        );
        assert!(
            no_matches(entries, "https://192.168.0.128/", None, None, false),
            "seven"
        );
    }

    #[test]
    fn test_find_by_url_starts_with() {
        let entries = &[
            make_entry(
                "one",
                None,
                None,
                &[(
                    "https://one.com/",
                    Some(rbw::api::UriMatchType::StartsWith),
                )],
            ),
            make_entry(
                "two",
                None,
                None,
                &[(
                    "https://two.com/login",
                    Some(rbw::api::UriMatchType::StartsWith),
                )],
            ),
            make_entry(
                "three",
                None,
                None,
                &[(
                    "https://login.three.com/",
                    Some(rbw::api::UriMatchType::StartsWith),
                )],
            ),
        ];

        assert!(
            one_match(entries, "https://one.com/", None, None, 0, false),
            "one"
        );
        assert!(
            no_matches(entries, "https://login.one.com/", None, None, false),
            "one"
        );
        assert!(
            one_match(entries, "https://one.com:443/", None, None, 0, false),
            "one"
        );
        assert!(no_matches(entries, "one.com", None, None, false), "one");
        assert!(no_matches(entries, "https", None, None, false), "one");
        assert!(no_matches(entries, "com", None, None, false), "one");
        assert!(
            no_matches(entries, "https://com/", None, None, false),
            "one"
        );

        assert!(
            one_match(entries, "https://two.com/login", None, None, 1, false),
            "two"
        );
        assert!(
            one_match(
                entries,
                "https://two.com/login/sso",
                None,
                None,
                1,
                false
            ),
            "two"
        );
        assert!(
            no_matches(entries, "https://two.com/", None, None, false),
            "two"
        );
        assert!(
            no_matches(
                entries,
                "https://two.com/other-page",
                None,
                None,
                false
            ),
            "two"
        );

        assert!(
            one_match(
                entries,
                "https://login.three.com/",
                None,
                None,
                2,
                false
            ),
            "three"
        );
        assert!(
            no_matches(entries, "https://three.com/", None, None, false),
            "three"
        );
    }

    #[test]
    fn test_find_by_url_exact() {
        let entries = &[
            make_entry(
                "one",
                None,
                None,
                &[("https://one.com/", Some(rbw::api::UriMatchType::Exact))],
            ),
            make_entry(
                "two",
                None,
                None,
                &[(
                    "https://two.com/login",
                    Some(rbw::api::UriMatchType::Exact),
                )],
            ),
            make_entry(
                "three",
                None,
                None,
                &[(
                    "https://login.three.com/",
                    Some(rbw::api::UriMatchType::Exact),
                )],
            ),
            make_entry(
                "four",
                None,
                None,
                &[("https://four.com", Some(rbw::api::UriMatchType::Exact))],
            ),
        ];

        assert!(
            one_match(entries, "https://one.com/", None, None, 0, false),
            "one"
        );
        assert!(
            one_match(entries, "https://one.com", None, None, 0, false),
            "one"
        );
        assert!(
            no_matches(entries, "https://one.com/foo", None, None, false),
            "one"
        );
        assert!(
            no_matches(entries, "https://login.one.com/", None, None, false),
            "one"
        );
        assert!(
            one_match(entries, "https://one.com:443/", None, None, 0, false),
            "one"
        );
        assert!(no_matches(entries, "one.com", None, None, false), "one");
        assert!(no_matches(entries, "https", None, None, false), "one");
        assert!(no_matches(entries, "com", None, None, false), "one");
        assert!(
            no_matches(entries, "https://com/", None, None, false),
            "one"
        );

        assert!(
            one_match(entries, "https://two.com/login", None, None, 1, false),
            "two"
        );
        assert!(
            no_matches(
                entries,
                "https://two.com/login/sso",
                None,
                None,
                false
            ),
            "two"
        );
        assert!(
            no_matches(entries, "https://two.com/", None, None, false),
            "two"
        );
        assert!(
            no_matches(
                entries,
                "https://two.com/other-page",
                None,
                None,
                false
            ),
            "two"
        );

        assert!(
            one_match(
                entries,
                "https://login.three.com/",
                None,
                None,
                2,
                false
            ),
            "three"
        );
        assert!(
            no_matches(entries, "https://three.com/", None, None, false),
            "three"
        );
        assert!(
            one_match(entries, "https://four.com/", None, None, 3, false),
            "four"
        );
        assert!(
            one_match(entries, "https://four.com", None, None, 3, false),
            "four"
        );
        assert!(
            no_matches(entries, "https://four.com/foo", None, None, false),
            "four"
        );
    }

    #[test]
    fn test_find_by_url_regex() {
        let entries = &[
            make_entry(
                "one",
                None,
                None,
                &[(
                    r"^https://one\.com/$",
                    Some(rbw::api::UriMatchType::RegularExpression),
                )],
            ),
            make_entry(
                "two",
                None,
                None,
                &[(
                    r"^https://two\.com/(login|start)",
                    Some(rbw::api::UriMatchType::RegularExpression),
                )],
            ),
            make_entry(
                "three",
                None,
                None,
                &[(
                    r"^https://(login\.)?three\.com/$",
                    Some(rbw::api::UriMatchType::RegularExpression),
                )],
            ),
        ];

        assert!(
            one_match(entries, "https://one.com/", None, None, 0, false),
            "one"
        );
        assert!(
            no_matches(entries, "https://login.one.com/", None, None, false),
            "one"
        );
        assert!(
            one_match(entries, "https://one.com:443/", None, None, 0, false),
            "one"
        );
        assert!(no_matches(entries, "one.com", None, None, false), "one");
        assert!(no_matches(entries, "https", None, None, false), "one");
        assert!(no_matches(entries, "com", None, None, false), "one");
        assert!(
            no_matches(entries, "https://com/", None, None, false),
            "one"
        );

        assert!(
            one_match(entries, "https://two.com/login", None, None, 1, false),
            "two"
        );
        assert!(
            one_match(entries, "https://two.com/start", None, None, 1, false),
            "two"
        );
        assert!(
            one_match(
                entries,
                "https://two.com/login/sso",
                None,
                None,
                1,
                false
            ),
            "two"
        );
        assert!(
            no_matches(entries, "https://two.com/", None, None, false),
            "two"
        );
        assert!(
            no_matches(
                entries,
                "https://two.com/other-page",
                None,
                None,
                false
            ),
            "two"
        );

        assert!(
            one_match(
                entries,
                "https://login.three.com/",
                None,
                None,
                2,
                false
            ),
            "three"
        );
        assert!(
            one_match(entries, "https://three.com/", None, None, 2, false),
            "three"
        );
        assert!(
            no_matches(entries, "https://www.three.com/", None, None, false),
            "three"
        );
    }

    #[test]
    fn test_find_by_url_never() {
        let entries = &[
            make_entry(
                "one",
                None,
                None,
                &[("https://one.com/", Some(rbw::api::UriMatchType::Never))],
            ),
            make_entry(
                "two",
                None,
                None,
                &[(
                    "https://two.com/login",
                    Some(rbw::api::UriMatchType::Never),
                )],
            ),
            make_entry(
                "three",
                None,
                None,
                &[(
                    "https://login.three.com/",
                    Some(rbw::api::UriMatchType::Never),
                )],
            ),
            make_entry(
                "four",
                None,
                None,
                &[("four.com", Some(rbw::api::UriMatchType::Never))],
            ),
            make_entry(
                "five",
                None,
                None,
                &[(
                    "https://five.com:8080/",
                    Some(rbw::api::UriMatchType::Never),
                )],
            ),
            make_entry(
                "six",
                None,
                None,
                &[("six.com:8080", Some(rbw::api::UriMatchType::Never))],
            ),
        ];

        assert!(
            no_matches(entries, "https://one.com/", None, None, false),
            "one"
        );
        assert!(
            no_matches(entries, "https://login.one.com/", None, None, false),
            "one"
        );
        assert!(
            no_matches(entries, "https://one.com:443/", None, None, false),
            "one"
        );
        assert!(no_matches(entries, "one.com", None, None, false), "one");
        assert!(no_matches(entries, "https", None, None, false), "one");
        assert!(no_matches(entries, "com", None, None, false), "one");
        assert!(
            no_matches(entries, "https://com/", None, None, false),
            "one"
        );

        assert!(
            no_matches(entries, "https://two.com/", None, None, false),
            "two"
        );
        assert!(
            no_matches(
                entries,
                "https://two.com/other-page",
                None,
                None,
                false
            ),
            "two"
        );

        assert!(
            no_matches(
                entries,
                "https://login.three.com/",
                None,
                None,
                false
            ),
            "three"
        );
        assert!(
            no_matches(entries, "https://three.com/", None, None, false),
            "three"
        );

        assert!(
            no_matches(entries, "https://four.com/", None, None, false),
            "four"
        );

        assert!(
            no_matches(entries, "https://five.com:8080/", None, None, false),
            "five"
        );
        assert!(
            no_matches(entries, "https://five.com/", None, None, false),
            "five"
        );

        assert!(
            no_matches(entries, "https://six.com:8080/", None, None, false),
            "six"
        );
        assert!(
            no_matches(entries, "https://six.com/", None, None, false),
            "six"
        );
    }

    #[test]
    fn test_find_with_multiple_urls() {
        let entries = &[
            make_entry(
                "one",
                None,
                None,
                &[
                    (
                        "https://one.com/",
                        Some(rbw::api::UriMatchType::Domain),
                    ),
                    (
                        "https://two.com/",
                        Some(rbw::api::UriMatchType::Domain),
                    ),
                ],
            ),
            make_entry(
                "two",
                None,
                None,
                &[(
                    "https://two.com/login",
                    Some(rbw::api::UriMatchType::Domain),
                )],
            ),
        ];

        assert!(
            no_matches(entries, "https://zero.com/", None, None, false),
            "zero"
        );
        assert!(
            one_match(entries, "https://one.com/", None, None, 0, false),
            "one"
        );
        assert!(
            many_matches(entries, "https://two.com/", None, None, false),
            "two"
        );
    }

    #[track_caller]
    fn one_match(
        entries: &[(rbw::db::Entry, DecryptedSearchCipher)],
        needle: &str,
        username: Option<&str>,
        folder: Option<&str>,
        idx: usize,
        ignore_case: bool,
    ) -> bool {
        entries_eq(
            &find_entry_raw(
                entries,
                &parse_needle(needle).unwrap(),
                username,
                folder,
                ignore_case,
                false,
            )
            .unwrap(),
            &entries[idx],
        )
    }

    #[track_caller]
    fn no_matches(
        entries: &[(rbw::db::Entry, DecryptedSearchCipher)],
        needle: &str,
        username: Option<&str>,
        folder: Option<&str>,
        ignore_case: bool,
    ) -> bool {
        let res = find_entry_raw(
            entries,
            &parse_needle(needle).unwrap(),
            username,
            folder,
            ignore_case,
            false,
        );
        if let Err(e) = res {
            format!("{e}").contains("no entry found")
        } else {
            false
        }
    }

    #[track_caller]
    fn many_matches(
        entries: &[(rbw::db::Entry, DecryptedSearchCipher)],
        needle: &str,
        username: Option<&str>,
        folder: Option<&str>,
        ignore_case: bool,
    ) -> bool {
        let res = find_entry_raw(
            entries,
            &parse_needle(needle).unwrap(),
            username,
            folder,
            ignore_case,
            false,
        );
        if let Err(e) = res {
            format!("{e}").contains("multiple entries found")
        } else {
            false
        }
    }

    #[test]
    fn test_search_skips_protected_text() {
        let (mut entry, _) = make_entry("n", None, None, &[]);
        entry.notes = Some("enc-notes".to_string());
        entry.fields = vec![
            rbw::db::Field {
                ty: Some(rbw::api::FieldType::Text),
                name: None,
                value: Some("enc-text".to_string()),
                linked_id: None,
            },
            rbw::db::Field {
                ty: Some(rbw::api::FieldType::Hidden),
                name: None,
                value: Some("enc-hidden".to_string()),
                linked_id: None,
            },
        ];
        assert_eq!(
            search_text_cipherstrings(&entry),
            [(Part::Notes, "enc-notes"), (Part::FieldValue, "enc-text")]
        );

        entry.master_password_reprompt =
            rbw::api::CipherRepromptType::Password;
        assert_eq!(search_text_cipherstrings(&entry), []);
    }

    fn cipherstrings(
        items: &[(Part, rbw::protocol::DecryptItem)],
    ) -> Vec<(Part, &str)> {
        items
            .iter()
            .map(|(part, item)| (*part, item.cipherstring.as_str()))
            .collect()
    }

    #[test]
    fn test_list_items_honour_fields() {
        let (entry, _) =
            make_entry("n", Some("u"), Some("f"), &[("https://a", None)]);
        let default = cipherstrings(&list_items(
            &entry,
            &[ListField::Name, ListField::User],
        ))
        .into_iter()
        .map(|(part, _)| part)
        .collect::<Vec<_>>();
        assert_eq!(default, [Part::Name, Part::User]);

        let items = list_items(
            &entry,
            &[ListField::Name, ListField::User, ListField::Folder],
        );
        assert_eq!(
            cipherstrings(&items),
            [
                (Part::Name, "this is the encrypted name"),
                (Part::User, "this is the encrypted username"),
                (Part::Folder, "encrypted folder name"),
            ]
        );
        // folders belong to the user, never to an entry key or org
        let (_, folder) = &items[2];
        assert_eq!((&folder.entry_key, &folder.org_id), (&None, &None));
    }

    #[test]
    fn test_search_items_without_text() {
        let (mut entry, _) =
            make_entry("n", Some("u"), None, &[("https://a", None)]);
        entry.notes = Some("enc-notes".to_string());
        entry.key = Some("enc-key".to_string());
        let parts = |with_text| {
            search_items(&entry, with_text)
                .into_iter()
                .map(|(part, _)| part)
                .collect::<Vec<_>>()
        };
        assert_eq!(parts(false), [Part::Name, Part::User, Part::Uri(None)]);
        assert_eq!(
            parts(true),
            [Part::Name, Part::User, Part::Uri(None), Part::Notes]
        );
        assert!(search_items(&entry, false)
            .iter()
            .all(|(_, item)| item.entry_key.as_deref() == Some("enc-key")));
    }

    #[track_caller]
    fn entries_eq(
        a: &(rbw::db::Entry, DecryptedSearchCipher),
        b: &(rbw::db::Entry, DecryptedSearchCipher),
    ) -> bool {
        a.0 == b.0 && a.1 == b.1
    }

    fn make_entry(
        name: &str,
        username: Option<&str>,
        folder: Option<&str>,
        uris: &[(&str, Option<rbw::api::UriMatchType>)],
    ) -> (rbw::db::Entry, DecryptedSearchCipher) {
        let id = uuid::Uuid::new_v4();
        (
            rbw::db::Entry {
                id: id.to_string(),
                org_id: None,
                folder: folder.map(|_| "encrypted folder name".to_string()),
                folder_id: None,
                name: "this is the encrypted name".to_string(),
                data: rbw::db::EntryData::Login {
                    username: username.map(|_| {
                        "this is the encrypted username".to_string()
                    }),
                    password: None,
                    uris: uris
                        .iter()
                        .map(|(_, match_type)| rbw::db::Uri {
                            uri: "this is the encrypted uri".to_string(),
                            match_type: *match_type,
                        })
                        .collect(),
                    totp: None,
                },
                fields: vec![],
                notes: None,
                history: vec![],
                key: None,
                master_password_reprompt: rbw::api::CipherRepromptType::None,
                archived_date: None,
                revision_date: None,
                favorite: false,
            },
            DecryptedSearchCipher {
                id: id.to_string(),
                entry_type: "Login".to_string(),
                folder: folder.map(std::string::ToString::to_string),
                name: name.to_string(),
                user: username.map(std::string::ToString::to_string),
                uris: uris
                    .iter()
                    .map(|(uri, match_type)| {
                        ((*uri).to_string(), *match_type)
                    })
                    .collect(),
                text: vec![],
            },
        )
    }
}
