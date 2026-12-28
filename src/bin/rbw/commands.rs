use std::{fmt::Write as _, os::unix::ffi::OsStrExt as _};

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
    Company,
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
            "company" => Self::Company,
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
            Self::Company => "company",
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
        exact_name: bool,
        exact_owner: bool,
        http_for_https: bool,
    ) -> bool {
        if strict_folder && folder.is_none() && self.folder.is_some() {
            return false;
        }
        if strict_username && username.is_none() && self.user.is_some() {
            return false;
        }
        if !self.matches_owner(username, folder, ignore_case, exact_owner) {
            return false;
        }

        match needle {
            // an id is looked up by find_by_uuid; here it is only a name
            Needle::Name(name) | Needle::Uuid(_, name) => {
                if !match_str(&self.name, name, ignore_case, exact_name) {
                    return false;
                }
            }
            Needle::Uri(given_uri) => {
                if self.uris.iter().all(|(uri, match_type)| {
                    !matches_url(uri, *match_type, given_uri, http_for_https)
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
        exact_owner: bool,
    ) -> bool {
        let field_ok = |field: Option<&str>, given: Option<&str>| {
            given.is_none_or(|given| {
                // every name contains the empty text
                if given.is_empty() {
                    return field.is_none_or(str::is_empty);
                }
                field.is_some_and(|field| {
                    match_str(field, given, ignore_case, exact_owner)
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

/// The identity's full name: the present parts joined by spaces.
fn identity_name(parts: [&Option<String>; 4]) -> Option<String> {
    let names: Vec<_> = parts.into_iter().flatten().cloned().collect();
    (!names.is_empty()).then(|| names.join(" "))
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
            } => identity_name([title, first_name, middle_name, last_name])
                .map_or_else(
                    || {
                        eprintln!("entry for '{desc}' had no name");
                        false
                    },
                    |name| val_display_or_store(clipboard, &name),
                ),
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
        self.custom_field_exact(field).or_else(|| {
            let field = field.to_lowercase();
            let f = self.fields.iter().find(|f| {
                f.name
                    .as_deref()
                    .is_some_and(|n| n.to_lowercase().contains(&field))
            })?;
            Some(f.value.as_deref().unwrap_or(""))
        })
    }

    /// Custom field whose name is exactly `field`, case-insensitive.
    fn custom_field_exact(&self, field: &str) -> Option<&str> {
        let field = field.to_lowercase();
        let f = self.fields.iter().find(|f| {
            f.name.as_deref().is_some_and(|n| n.to_lowercase() == field)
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
        match self.field_value(field)? {
            None => Ok(false),
            Some(v) if !val_display_or_store(clipboard, &v) => {
                Err(anyhow::anyhow!(
                    "couldn't copy field '{}'",
                    field.to_lowercase()
                ))
            }
            Some(_) => Ok(true),
        }
    }

    /// The built-in value, or the custom field of exactly that name when the
    /// built-in one is missing or empty.
    fn field_value(&self, field: &str) -> anyhow::Result<Option<String>> {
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
                    // an empty secret yields to a custom field, else errors
                    totp.as_deref()
                        .filter(|t| {
                            !t.is_empty()
                                || self.custom_field_exact(field).is_none()
                        })
                        .map(rbw::totp::generate)
                        .transpose()?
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
                ..
            } => match field.parse() {
                Ok(Field::Name) => {
                    identity_name([title, first_name, middle_name, last_name])
                }
                Ok(Field::Title) => title.clone(),
                Ok(Field::FirstName) => first_name.clone(),
                Ok(Field::MiddleName) => middle_name.clone(),
                Ok(Field::LastName) => last_name.clone(),
                Ok(Field::Company) => company.clone(),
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
        Ok(match value {
            Some(v) if !v.is_empty() => Some(v),
            other => {
                self.custom_field_exact(field).map(str::to_string).or(other)
            }
        })
    }

    fn display_long(&self, desc: &str, clipboard: bool) -> bool {
        // every variant printed its main field first, so print it up front
        let shown = self.display_short(desc, clipboard);
        let mut displayed = match &self.data {
            DecryptedData::Login {
                username,
                totp,
                uris,
                ..
            } => {
                let mut displayed = shown;
                displayed |= display_field("Username", username.as_deref());
                displayed |= display_field("TOTP Secret", totp.as_deref());

                if let Some(uris) = uris {
                    for uri in uris {
                        displayed |= display_field("URI", Some(&uri.uri));
                        let match_type =
                            uri.match_type.map(|ty| format!("{ty}"));
                        displayed |= display_field(
                            "Match type",
                            match_type.as_deref(),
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

                displayed |= shown;
                if let (Some(exp_month), Some(exp_year)) =
                    (exp_month, exp_year)
                {
                    println!(
                        "Expiration: {}",
                        for_terminal(&format!("{exp_month}/{exp_year}"))
                    );
                    displayed = true;
                }
                displayed |= display_field("CVV", code.as_deref());
                displayed |=
                    display_field("Name", cardholder_name.as_deref());
                displayed |= display_field("Brand", brand.as_deref());

                displayed
            }
            DecryptedData::Identity {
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
                ..
            } => {
                let mut displayed = shown;

                displayed |= display_field("Company", company.as_deref());
                displayed |= display_field("Address", address1.as_deref());
                displayed |= display_field("Address", address2.as_deref());
                displayed |= display_field("Address", address3.as_deref());
                displayed |= display_field("City", city.as_deref());
                displayed |= display_field("State", state.as_deref());
                displayed |=
                    display_field("Postcode", postal_code.as_deref());
                displayed |= display_field("Country", country.as_deref());
                displayed |= display_field("Phone", phone.as_deref());
                displayed |= display_field("Email", email.as_deref());
                displayed |= display_field("SSN", ssn.as_deref());
                displayed |=
                    display_field("License", license_number.as_deref());
                displayed |=
                    display_field("Passport", passport_number.as_deref());
                displayed |= display_field("Username", username.as_deref());

                displayed
            }
            DecryptedData::SecureNote => shown,
            DecryptedData::SshKey { fingerprint, .. } => {
                let mut displayed = shown;
                displayed |=
                    display_field("Fingerprint", fingerprint.as_deref());

                displayed
            }
        };

        for field in &self.fields {
            displayed |= display_field(
                field.name.as_deref().unwrap_or("(null)"),
                Some(field.value.as_deref().unwrap_or("")),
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

        shown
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
                    (company.is_some(), Field::Company),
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
                private_key,
            } => {
                if fingerprint.is_some() {
                    println!("{}", Field::Fingerprint);
                }
                if public_key.is_some() {
                    println!("{}", Field::PublicKey);
                }
                if private_key.is_some() {
                    println!("{}", Field::PrivateKey);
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
        write_line(
            &mut std::io::stdout(),
            &raw_json(&json, stdout_is_terminal()),
        )?;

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

// the write is already on the server, so a failed sync is only a warning
fn sync_warning(res: anyhow::Result<()>) -> Option<String> {
    res.err().map(|e| {
        format!(
            "saved, but sync failed: {}",
            strip_unprintable(&format!("{e:#}"))
        )
    })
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
    http_for_https: bool,
) -> bool {
    match match_type.unwrap_or(rbw::api::UriMatchType::Domain) {
        ty @ (rbw::api::UriMatchType::Domain
        | rbw::api::UriMatchType::Host) => {
            // Domain also accepts subdomains of the stored host
            let sub = matches!(ty, rbw::api::UriMatchType::Domain);
            let hit = |stored: &str, given: &str| {
                stored == given
                    || (sub && given.ends_with(&format!(".{stored}")))
            };
            let Some(given_host_port) = host_port(given_url) else {
                return false;
            };
            if let Ok(self_url) = url::Url::parse(url) {
                if let Some(self_host_port) = host_port(&self_url) {
                    if (self_url.scheme() == given_url.scheme()
                        || (http_for_https
                            && self_url.scheme() == "http"
                            && given_url.scheme() == "https"))
                        && hit(&self_host_port, &given_host_port)
                    {
                        return true;
                    }
                }
            }
            bare_host(url, given_url.scheme())
                .is_some_and(|bare| hit(&bare, &given_host_port))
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

// the host[:port] of an address saved without a scheme, read with `scheme`
fn bare_host(url: &str, scheme: &str) -> Option<String> {
    let text = url.trim_matches(|c: char| c.is_ascii_whitespace());
    // the parser silently drops these, which could join two words into a host
    if text.starts_with(['/', '\\', '?', '#'])
        || text.contains(['\t', '\n', '\r'])
    {
        return None;
    }
    let end = text.find(['/', '\\', '?', '#']).unwrap_or(text.len());
    let host = &text[..end];
    // `foo:` is a scheme of its own, `mailto:me@x` is not a host
    if host.ends_with(':')
        || host
            .split_once('@')
            .is_some_and(|(user, _)| user.contains(':'))
    {
        return None;
    }
    // the parser lowercases only the hosts of web schemes
    let parsed =
        url::Url::parse(&format!("{scheme}://{}", text.to_lowercase()))
            .ok()?;
    host_port(&parsed)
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

fn set_key(
    config: &mut rbw::config::Config,
    key: &str,
    value: &str,
) -> anyhow::Result<()> {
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
            anyhow::ensure!(
                timeout != 0,
                "lock_timeout must be greater than 0"
            );
            config.lock_timeout = timeout;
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

    Ok(())
}

fn unset_key(
    config: &mut rbw::config::Config,
    key: &str,
) -> anyhow::Result<()> {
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
        "sync_interval" => {
            config.sync_interval = rbw::config::default_sync_interval();
        }
        "pinentry" => config.pinentry = rbw::config::default_pinentry(),
        "fido2_unlock" => config.fido2_unlock = false,
        "tui_icons" => config.tui_icons = rbw::config::TuiIcons::default(),
        "tui_sort" => config.tui_sort = rbw::config::TuiSort::default(),
        _ => return Err(anyhow::anyhow!("invalid config key: {key}")),
    }

    Ok(())
}

fn change_config(
    key: &str,
    change: impl FnOnce(&mut rbw::config::Config) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let mut config = config_or_new(rbw::config::Config::load())?;
    change(&mut config)?;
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

pub fn config_set(key: &str, value: &str) -> anyhow::Result<()> {
    change_config(key, |config| set_key(config, key, value))
}

pub fn config_unset(key: &str) -> anyhow::Result<()> {
    change_config(key, |config| unset_key(config, key))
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
        let shown = decrypted.display_long(&desc, clipboard);
        if copy_failed(clipboard, shown) {
            return Err(anyhow::anyhow!("couldn't show or copy '{desc}'"));
        }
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

/// `get --full` fails only when `-c` was given and nothing was copied.
fn copy_failed(clipboard: bool, shown: bool) -> bool {
    clipboard && !shown
}

/// Keep a vault value on one tab-separated line.
fn row_cell(v: &str) -> String {
    v.replace(['\t', '\n', '\r'], " ")
}

fn list_row(entry: &DecryptedListCipher, fields: &[ListField]) -> String {
    let values: Vec<String> = fields
        .iter()
        .map(|field| {
            let v = match field {
                ListField::Id => entry.id.clone(),
                ListField::Name => entry.name.clone().unwrap_or_default(),
                ListField::User => entry.user.clone().unwrap_or_default(),
                ListField::Folder => entry.folder.clone().unwrap_or_default(),
                ListField::Uri => {
                    // "uri" is not listed in the TryFrom
                    // implementation, so there's no way to try to
                    // print it (and it's not clear what that would
                    // look like, since it's a list and not a single
                    // string)
                    unreachable!()
                }
                ListField::EntryType => {
                    entry.entry_type.clone().unwrap_or_default()
                }
            };
            row_cell(&v)
        })
        .collect();
    values.join("\t")
}

fn write_line(
    w: &mut impl std::io::Write,
    line: &str,
) -> std::io::Result<()> {
    // a reader that closes the pipe early is not an error
    match writeln!(w, "{line}") {
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        res => res,
    }
}

fn print_entry_list(
    entries: &[DecryptedListCipher],
    fields: &[ListField],
    raw: bool,
) -> anyhow::Result<()> {
    if raw {
        let json = serde_json::to_string_pretty(&entries)
            .context("failed to write entries to stdout".to_string())?;
        write_line(
            &mut std::io::stdout(),
            &raw_json(&json, stdout_is_terminal()),
        )?;
    } else {
        for entry in entries {
            write_line(
                &mut std::io::stdout(),
                &for_terminal(&list_row(entry, fields)),
            )?;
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

// a folder name the agent rejects is skipped with a warning; any other error
// aborts. The last match wins.
fn find_folder(
    folders: Vec<(String, String)>,
    name: &str,
    decrypt: impl Fn(&str) -> anyhow::Result<String>,
) -> anyhow::Result<Option<String>> {
    let mut found = None;
    for (id, enc) in folders {
        match decrypt(&enc) {
            Ok(n) if n == name => found = Some(id),
            Ok(_) => {}
            Err(e) if e.is::<crate::actions::DecryptRejected>() => {
                log::warn!("skipping folder {id}: {e:#}");
            }
            Err(e) => return Err(e),
        }
    }
    Ok(found)
}

fn folder_id(
    db: &mut rbw::db::Db,
    folder_name: &str,
) -> anyhow::Result<String> {
    let (access_token, refresh_token) = api_tokens(db);
    let (tokens, res) =
        rbw::actions::list_folders(access_token, refresh_token);
    store_tokens(db, tokens);
    let folders = res?;

    if let Some(id) = find_folder(folders, folder_name, |name| {
        crate::actions::decrypt(name, None, None)
    })? {
        return Ok(id);
    }

    let (access_token, refresh_token) = api_tokens(db);
    let (tokens, res) = rbw::actions::create_folder(
        access_token,
        refresh_token,
        &crate::actions::encrypt(folder_name, None)?,
    );
    store_tokens(db, tokens);
    Ok(res?)
}

fn entry_desc(needle: &Needle, user: Option<&str>) -> String {
    format!(
        "{}{}",
        user.map_or_else(String::new, |s| format!("{s}@")),
        needle
    )
}

pub fn login_draft(
    name: &str,
    username: Option<&str>,
    uris: &[(String, Option<rbw::api::UriMatchType>)],
    password: Option<&str>,
    notes: Option<&str>,
    folder_id: Option<String>,
) -> crate::draft::Draft {
    let text = |s: Option<&str>| {
        zeroize::Zeroizing::new(s.unwrap_or_default().to_string())
    };
    crate::draft::Draft {
        kind: crate::draft::DraftKind::Login,
        name: text(Some(name)),
        username: text(username),
        password: text(password),
        totp: text(None),
        notes: text(notes),
        uris: uris
            .iter()
            .map(|(uri, match_type)| crate::draft::DraftUri {
                uri: zeroize::Zeroizing::new(uri.clone()),
                match_type: *match_type,
                origin: None,
            })
            .collect(),
        fields: vec![],
        folder_id,
    }
}

fn check_folder(folder: Option<&str>) -> anyhow::Result<()> {
    if folder.is_some_and(|f| f.trim().is_empty()) {
        anyhow::bail!("folder name is required");
    }
    Ok(())
}

fn check_name(name: &str) -> anyhow::Result<()> {
    if name.trim().is_empty() {
        anyhow::bail!("name is required");
    }
    Ok(())
}

// the folder lookup runs here, after the editor, so an aborted add creates
// no folder and the folder calls use current tokens
fn create_login(
    name: &str,
    username: Option<&str>,
    uris: &[(String, Option<rbw::api::UriMatchType>)],
    folder: Option<&str>,
    password: Option<&str>,
    notes: Option<&str>,
) -> anyhow::Result<()> {
    let mut db = load_db()?;
    let folder_id = folder.map(|f| folder_id(&mut db, f)).transpose()?;
    let draft = login_draft(name, username, uris, password, notes, folder_id);
    match create(&draft) {
        Ok(_) => {
            if let Some(w) = sync_warning(crate::actions::sync()) {
                eprintln!("{w}");
            }
            Ok(())
        }
        Err(e) => {
            if e.is::<crate::draft::MayExist>() {
                // so an item the server did create shows up
                let _ = crate::actions::sync();
            }
            Err(e)
        }
    }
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
    check_name(name)?;
    check_folder(folder)?;
    unlock()?;

    let contents = rbw::edit::edit("", HELP_PW, false)?;
    let (password, notes) = parse_editor(&contents, HELP_PW);
    check_not_empty(password.as_deref(), notes.as_deref())?;
    // the vault may have locked while the editor was open, and the text
    // exists only here
    unlock()?;

    create_login(
        name,
        username,
        uris,
        folder,
        password.as_deref(),
        notes.as_deref(),
    )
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
    store_tokens(&mut db, tokens);
    crate::draft::outcome(post)
}

// (id, encrypted name) of every folder
pub fn folders() -> anyhow::Result<Vec<(String, String)>> {
    let mut db = load_db()?;
    let (access_token, refresh_token) = logged_in_tokens(&db)?;
    let (tokens, res) =
        rbw::actions::list_folders(access_token, refresh_token);
    store_tokens(&mut db, tokens);
    let folders = res?;
    Ok(folders)
}

// fetches an item for the edit form and decrypts what it shows; never
// unlocks and does not sync
pub fn edit_open(
    id: &str,
    prompt: bool,
    hint: &str,
) -> anyhow::Result<crate::draft::Opened> {
    let mut db = load_db()?;
    let (access_token, refresh_token) = logged_in_tokens(&db)?;
    let (tokens, res) =
        rbw::actions::get_cipher(access_token, refresh_token, id);
    // a rotated refresh token must be kept whatever the GET did
    store_tokens(&mut db, tokens);
    let cipher = res?;
    // the on-disk db is what the agent's last sync wrote
    crate::draft::check_open(
        &cipher,
        db.entries.iter().find(|e| e.id == id),
        hint,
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
        return Ok(crate::draft::Updated { changed: false });
    }
    prepare_cipher_update(&mut cipher);

    let (access_token, refresh_token) = logged_in_tokens(&db)?;
    let (tokens, res) =
        rbw::actions::update_cipher(access_token, refresh_token, id, &cipher);
    store_tokens(&mut db, tokens);
    match res {
        Ok(()) => Ok(crate::draft::Updated { changed: true }),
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
    if let Some(name) = name {
        check_name(name)?;
        check_folder(folder)?;
        unlock()?;
    }

    let password = rbw::pwgen::pwgen(ty, len)?;
    println!("{}", *password);

    if let Some(name) = name {
        create_login(name, username, uris, folder, Some(&password), None)?;
    }

    Ok(())
}

fn refuse_uri(needle: &Needle) -> anyhow::Result<()> {
    if matches!(needle, Needle::Uri(_)) {
        anyhow::bail!("rm and edit take a name or UUID: use the item's UUID");
    }
    Ok(())
}

pub const EDIT_HINT: &str = "run `rbw sync`, then edit again";

// a stale save gets the same hint a stale open does
fn with_edit_hint(e: anyhow::Error) -> anyhow::Error {
    if e.is::<crate::draft::Stale>() {
        anyhow::anyhow!("{e}: {EDIT_HINT}")
    } else {
        e
    }
}

pub fn edit(
    name: Needle,
    username: Option<&str>,
    folder: Option<&str>,
    ignore_case: bool,
) -> anyhow::Result<()> {
    refuse_uri(&name)?;
    unlock()?;

    let db = load_db()?;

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

    let opened = edit_open(&entry.id, true, EDIT_HINT)?;
    let old = &opened.draft;
    // fail before the editor opens, not after the user has typed
    check_name(&old.name)?;
    let mut new = old.clone();
    let non_empty = |s: &str| (!s.is_empty()).then(|| s.to_string());
    match old.kind {
        crate::draft::DraftKind::Login => {
            check_editable_password(&old.password)?;
            let sent = edit_contents(
                non_empty(&old.password).as_deref(),
                non_empty(&old.notes).as_deref(),
            );
            let contents = rbw::edit::edit(&sent, HELP_PW, true)?;
            if unchanged(&sent, HELP_PW, &contents) {
                eprintln!("no changes");
                return Ok(());
            }
            let (password, notes) = parse_editor(&contents, HELP_PW);
            new.password = password.unwrap_or_default().into();
            new.notes = merged_notes(
                notes,
                &old.notes,
                !std::io::IsTerminal::is_terminal(&std::io::stdin()),
            )
            .into();
        }
        crate::draft::DraftKind::SecureNote => {
            let sent = format!("{}\n", *old.notes);
            let contents = rbw::edit::edit(&sent, HELP_NOTES, true)?;
            if unchanged(&sent, HELP_NOTES, &contents) {
                eprintln!("no changes");
                return Ok(());
            }
            // prepend blank line to be parsed as pw by `parse_editor`
            let (_, notes) =
                parse_editor(&format!("\n{contents}\n"), HELP_NOTES);
            new.notes = notes.unwrap_or_default().into();
        }
    }

    // the vault may have locked while the editor was open, and the text
    // exists only here
    unlock()?;
    let updated = update(&entry.id, &opened.cipher, old, &new)
        .map_err(with_edit_hint)?;
    if !updated.changed {
        eprintln!("no changes");
        return Ok(());
    }
    if let Some(w) = sync_warning(crate::actions::sync()) {
        eprintln!("{w}");
    }
    Ok(())
}

// the values the agent asks the master password for (the set
// `Reprompt::fill` protects); none unless the entry is marked for reprompt
fn protected_items(
    entry: &rbw::db::Entry,
) -> Vec<rbw::protocol::DecryptItem> {
    if !entry.master_password_reprompt() {
        return vec![];
    }
    let (items, slots) = cipher_items(entry);
    items
        .into_iter()
        .zip(slots)
        .filter(|(item, slot)| {
            !item.cipherstring.is_empty()
                && match slot {
                    Slot::Data(f) => matches!(
                        f,
                        Field::Password
                            | Field::Totp
                            | Field::CardNumber
                            | Field::Cvv
                            | Field::Ssn
                            | Field::License
                            | Field::Passport
                            | Field::PrivateKey
                    ),
                    Slot::Notes | Slot::FieldValue(_) | Slot::History(_) => {
                        true
                    }
                    _ => false,
                }
        })
        .map(|(item, _)| item)
        .collect()
}

fn reprompt_passed(results: &[Result<String, String>]) -> anyhow::Result<()> {
    results
        .iter()
        .find_map(|r| r.as_ref().err())
        .map_or(Ok(()), |e| Err(anyhow::anyhow!(e.clone())))
}

pub fn remove(
    name: Needle,
    username: Option<&str>,
    folder: Option<&str>,
    ignore_case: bool,
) -> anyhow::Result<()> {
    refuse_uri(&name)?;
    unlock()?;

    let db = load_db()?;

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

    // one value is enough to prompt: the agent's grace is per entry, and this
    // keeps the other plaintexts out of the cli
    let mut items = protected_items(&entry);
    items.truncate(1);
    if !items.is_empty() {
        reprompt_passed(&crate::actions::decrypt_many(items, true)?)?;
    }

    // decrypting may have started a sync that rotated the tokens
    let mut db = load_db()?;
    let (access_token, refresh_token) = api_tokens(&db);
    let (tokens, res) =
        rbw::actions::remove(access_token, refresh_token, &entry.id);
    store_tokens(&mut db, tokens);
    res?;

    if let Some(w) = sync_warning(crate::actions::sync()) {
        eprintln!("{w}");
    }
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
            "{}",
            for_terminal(&format!(
                "{}: {}",
                history.last_used_date, history.password
            ))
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
    // another command may be starting the agent and not listen yet; the
    // result is ignored because check_agent_version reports the error
    let _ = retry_connect(
        20,
        std::time::Duration::from_millis(50),
        crate::actions::version,
    );
    check_agent_version()?;
    Ok(())
}

fn retry_connect<T>(
    tries: u32,
    wait: std::time::Duration,
    mut f: impl FnMut() -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let mut tries = tries;
    loop {
        tries = tries.saturating_sub(1);
        let err = match f() {
            Ok(v) => return Ok(v),
            Err(e) => e,
        };
        let not_up = err.downcast_ref::<std::io::Error>().is_some_and(|e| {
            matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::NotFound
            )
        });
        if !not_up || tries == 0 {
            return Err(err);
        }
        std::thread::sleep(wait);
    }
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

    let find_matches = |strict_username,
                        strict_folder,
                        exact_name,
                        exact_owner,
                        http_for_https| {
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
                    exact_name,
                    exact_owner,
                    http_for_https,
                )
            })
            .cloned()
            .collect()
    };

    // rm and edit take only an exact match: the tie-breaks below prefer an
    // entry with no user or folder, which would pick one of two silently
    if exact_only {
        matches = find_matches(false, false, true, true, false);
        if matches.len() == 1 {
            return Ok(matches[0].clone());
        }
    } else {
        // an exact name beats a partial name even when only the user or
        // folder needs a partial match
        for (exact_name, exact_owner, http_for_https) in [
            (true, true, false),
            (true, false, false),
            (false, false, false),
            (true, true, true),
            (true, false, true),
        ] {
            // an ambiguous or successful https lookup must not change because
            // of an http item; nor may one given a user when an https item has
            // none, because git's helper falls back to that item
            if http_for_https
                && !(matches!(needle, Needle::Uri(_))
                    && matches.is_empty()
                    && !entries.iter().any(|(_, c)| {
                        c.matches(
                            needle,
                            Some(""),
                            folder,
                            ignore_case,
                            false,
                            false,
                            true,
                            false,
                            false,
                        )
                    }))
            {
                break;
            }
            // the strict lookups prefer an item without a user or folder,
            // which for a URL would silently drop the other matches
            if !matches!(needle, Needle::Uri(_)) {
                matches =
                    find_matches(true, true, exact_name, exact_owner, false);
                if matches.len() == 1 {
                    return Ok(matches[0].clone());
                }

                let strict_folder_matches =
                    find_matches(false, true, exact_name, exact_owner, false);
                let strict_username_matches =
                    find_matches(true, false, exact_name, exact_owner, false);
                if strict_folder_matches.len() == 1
                    && strict_username_matches.len() != 1
                {
                    return Ok(strict_folder_matches[0].clone());
                } else if strict_folder_matches.len() != 1
                    && strict_username_matches.len() == 1
                {
                    return Ok(strict_username_matches[0].clone());
                }
            }

            matches = find_matches(
                false,
                false,
                exact_name,
                exact_owner,
                http_for_https,
            );
            if matches.len() == 1 {
                return Ok(matches[0].clone());
            }
            // several exact matches are ambiguous; a substring match must not
            // be tried instead
            if exact_name && matches.len() > 1 {
                break;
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
    // a failure drops the value with a warning
    Folder,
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
            Part::Folder => {
                out.folder = res
                    .map_err(|e| {
                        log::warn!("failed to decrypt folder name: {e}");
                    })
                    .ok();
            }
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

// which `DecryptedCipher` value a `cipher_items` item fills
#[derive(Debug, Clone, Copy)]
enum Slot {
    // a failure is an error
    Name,
    // a failure drops the value with a warning
    Folder,
    Data(Field),
    Uri(Option<rbw::api::UriMatchType>),
    FieldName(usize),
    FieldValue(usize),
    Notes,
    History(usize),
}

// every encrypted value of the entry, for one agent round trip
fn cipher_items(
    entry: &rbw::db::Entry,
) -> (Vec<rbw::protocol::DecryptItem>, Vec<Slot>) {
    let mut out = vec![(Slot::Name, entry_item(entry, &entry.name))];
    if let Some(folder) = &entry.folder {
        // folder name should always be decrypted with the local key because
        // folders are local to a specific user's vault, not the organization
        out.push((
            Slot::Folder,
            rbw::protocol::DecryptItem {
                cipherstring: folder.clone(),
                entry_key: None,
                org_id: None,
            },
        ));
    }
    let data = match &entry.data {
        rbw::db::EntryData::Login {
            username,
            password,
            totp,
            uris,
        } => {
            out.extend(uris.iter().map(|uri| {
                (Slot::Uri(uri.match_type), entry_item(entry, &uri.uri))
            }));
            vec![
                (Field::Username, username),
                (Field::Password, password),
                (Field::Totp, totp),
            ]
        }
        rbw::db::EntryData::Card {
            cardholder_name,
            number,
            brand,
            exp_month,
            exp_year,
            code,
        } => vec![
            (Field::Cardholder, cardholder_name),
            (Field::CardNumber, number),
            (Field::Brand, brand),
            (Field::ExpMonth, exp_month),
            (Field::ExpYear, exp_year),
            (Field::Cvv, code),
        ],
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
        } => vec![
            (Field::Title, title),
            (Field::FirstName, first_name),
            (Field::MiddleName, middle_name),
            (Field::LastName, last_name),
            (Field::Company, company),
            (Field::Address1, address1),
            (Field::Address2, address2),
            (Field::Address3, address3),
            (Field::City, city),
            (Field::State, state),
            (Field::PostalCode, postal_code),
            (Field::Country, country),
            (Field::Phone, phone),
            (Field::Email, email),
            (Field::Ssn, ssn),
            (Field::License, license_number),
            (Field::Passport, passport_number),
            (Field::Username, username),
        ],
        rbw::db::EntryData::SecureNote => vec![],
        rbw::db::EntryData::SshKey {
            public_key,
            fingerprint,
            private_key,
        } => vec![
            (Field::PublicKey, public_key),
            (Field::Fingerprint, fingerprint),
            (Field::PrivateKey, private_key),
        ],
    };
    out.extend(data.into_iter().filter_map(|(field, value)| {
        value
            .as_deref()
            .map(|value| (Slot::Data(field), entry_item(entry, value)))
    }));
    if let Some(notes) = &entry.notes {
        out.push((Slot::Notes, entry_item(entry, notes)));
    }
    for (i, field) in entry.fields.iter().enumerate() {
        if let Some(name) = &field.name {
            out.push((Slot::FieldName(i), entry_item(entry, name)));
        }
        if let Some(value) = &field.value {
            out.push((Slot::FieldValue(i), entry_item(entry, value)));
        }
    }
    for (i, history) in entry.history.iter().enumerate() {
        out.push((Slot::History(i), entry_item(entry, &history.password)));
    }
    let (slots, items) = out.into_iter().unzip();
    (items, slots)
}

fn fill_cipher(
    entry: &rbw::db::Entry,
    slots: Vec<Slot>,
    results: Vec<Result<String, String>>,
) -> anyhow::Result<DecryptedCipher> {
    let mut name = None;
    let mut folder = None;
    let mut data = std::collections::HashMap::new();
    let mut uris = vec![];
    let unset = || -> Vec<Result<Option<String>, _>> {
        entry.fields.iter().map(|_| Ok(None)).collect()
    };
    let mut field_names = unset();
    let mut field_values = unset();
    let mut notes = None;
    let mut history = vec![];
    for (slot, res) in slots.into_iter().zip(results) {
        let res = res.map_err(crate::actions::DecryptRejected);
        match slot {
            Slot::Name => name = Some(res?),
            Slot::Folder => match res {
                Ok(f) => folder = Some(f),
                Err(e) => log::warn!("failed to decrypt folder name: {e}"),
            },
            Slot::Data(field) => match res {
                Ok(v) => {
                    data.insert(field, v);
                }
                Err(e) => log::warn!("failed to decrypt {field}: {e}"),
            },
            Slot::Uri(match_type) => match res {
                Ok(uri) => uris.push(DecryptedUri { uri, match_type }),
                Err(e) => {
                    log::warn!("failed to decrypt {}: {e}", Field::Uris);
                }
            },
            Slot::FieldName(i) => field_names[i] = res.map(Some),
            Slot::FieldValue(i) => field_values[i] = res.map(Some),
            Slot::Notes => match res {
                Ok(n) => notes = Some(n),
                Err(e) => log::warn!("failed to decrypt notes: {e}"),
            },
            Slot::History(i) => {
                history.push(res.map_err(Into::into).map(|password| {
                    DecryptedHistoryEntry {
                        last_used_date: entry.history[i]
                            .last_used_date
                            .clone(),
                        password,
                    }
                }));
            }
        }
    }
    // a field with a name or value it cannot decrypt is skipped whole
    let fields = entry
        .fields
        .iter()
        .zip(field_names.into_iter().zip(field_values))
        .map(|(field, (name, value))| -> anyhow::Result<_> {
            Ok(DecryptedField {
                name: name?,
                value: value?,
                ty: field.ty,
            })
        })
        .collect();
    let fields = keep_decrypted(&entry.id, fields)?;
    let history = keep_decrypted(&entry.id, history)?;

    let mut get = |field| data.remove(&field);
    let data = match &entry.data {
        rbw::db::EntryData::Login { .. } => DecryptedData::Login {
            username: get(Field::Username),
            password: get(Field::Password),
            totp: get(Field::Totp),
            // one bad URI skips only itself; none at all is no field
            uris: (!uris.is_empty()).then_some(uris),
        },
        rbw::db::EntryData::Card { .. } => DecryptedData::Card {
            cardholder_name: get(Field::Cardholder),
            number: get(Field::CardNumber),
            brand: get(Field::Brand),
            exp_month: get(Field::ExpMonth),
            exp_year: get(Field::ExpYear),
            code: get(Field::Cvv),
        },
        rbw::db::EntryData::Identity { .. } => DecryptedData::Identity {
            title: get(Field::Title),
            first_name: get(Field::FirstName),
            middle_name: get(Field::MiddleName),
            last_name: get(Field::LastName),
            company: get(Field::Company),
            address1: get(Field::Address1),
            address2: get(Field::Address2),
            address3: get(Field::Address3),
            city: get(Field::City),
            state: get(Field::State),
            postal_code: get(Field::PostalCode),
            country: get(Field::Country),
            phone: get(Field::Phone),
            email: get(Field::Email),
            ssn: get(Field::Ssn),
            license_number: get(Field::License),
            passport_number: get(Field::Passport),
            username: get(Field::Username),
        },
        rbw::db::EntryData::SecureNote => DecryptedData::SecureNote {},
        rbw::db::EntryData::SshKey { .. } => DecryptedData::SshKey {
            public_key: get(Field::PublicKey),
            fingerprint: get(Field::Fingerprint),
            private_key: get(Field::PrivateKey),
        },
    };

    Ok(DecryptedCipher {
        id: entry.id.clone(),
        folder,
        // cipher_items always sends the name
        name: name.unwrap_or_default(),
        data,
        fields,
        notes,
        history,
    })
}

fn decrypt_cipher(entry: &rbw::db::Entry) -> anyhow::Result<DecryptedCipher> {
    let (items, slots) = cipher_items(entry);
    // decrypt_many checks one plaintext came back per item
    let results = crate::actions::decrypt_many(items, true)?;
    fill_cipher(entry, slots, results)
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

// the tokens are already saved (rbw::actions saves them before a retry);
// this only keeps the in-memory db current
fn store_tokens(
    db: &mut rbw::db::Db,
    tokens: Option<rbw::actions::RefreshedTokens>,
) {
    if let Some(tokens) = tokens {
        tokens.store(db);
    }
}

// piped input with only a password must not wipe the notes; an empty
// editor buffer still clears them
fn merged_notes(parsed: Option<String>, old: &str, piped: bool) -> String {
    if piped && parsed.is_none() {
        old.to_string()
    } else {
        parsed.unwrap_or_default()
    }
}

fn edit_contents(password: Option<&str>, notes: Option<&str>) -> String {
    let mut contents = format!("{}\n", password.unwrap_or(""));
    if let Some(notes) = notes {
        write!(contents, "\n{notes}\n").unwrap();
    }
    contents
}

fn check_editable_password(password: &str) -> anyhow::Result<()> {
    if password.contains(['\n', '\r']) {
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
    let is_help = |line: &str| help.lines().any(|h| h == line);

    let password = lines
        .next()
        .filter(|line| !line.is_empty() && !is_help(line))
        .map(std::string::ToString::to_string);

    let mut notes: String = lines
        .skip_while(|line| line.is_empty())
        .filter(|line| line.is_empty() || !is_help(line))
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

fn remove_db() -> anyhow::Result<()> {
    rbw::db::Db::remove_configured().map_err(anyhow::Error::new)
}

fn display_field(name: &str, field: Option<&str>) -> bool {
    field.map_or_else(
        || false,
        |field| val_display_or_store(false, &format!("{name}: {field}")),
    )
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_write_line_ignores_only_a_closed_pipe() {
        struct Fails(std::io::ErrorKind);
        impl std::io::Write for Fails {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(self.0.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        use std::io::ErrorKind::{BrokenPipe, StorageFull};
        assert!(write_line(&mut Fails(BrokenPipe), "x").is_ok());
        let e = write_line(&mut Fails(StorageFull), "x").unwrap_err();
        assert_eq!(e.kind(), StorageFull);
        let mut out = vec![];
        write_line(&mut out, "[]").unwrap();
        assert_eq!(out, b"[]\n");
    }

    #[test]
    fn sync_warning_names_the_error() {
        let w =
            sync_warning(Err(anyhow::anyhow!("net\x1b[31m down"))).unwrap();
        assert!(w.starts_with("saved, but sync failed: net"));
        assert!(!w.contains('\x1b'));
    }

    #[test]
    fn sync_warning_none_on_ok() {
        assert_eq!(sync_warning(Ok(())), None);
    }

    fn refused() -> anyhow::Error {
        anyhow::Error::new(std::io::Error::from(
            std::io::ErrorKind::ConnectionRefused,
        ))
        .context("failed to connect")
    }

    #[test]
    fn retry_connect_until_up() {
        let mut calls = 0;
        let res = retry_connect(5, std::time::Duration::ZERO, || {
            calls += 1;
            match calls {
                1 => Err(refused()),
                2 => Err(anyhow::Error::new(std::io::Error::from(
                    std::io::ErrorKind::NotFound,
                ))
                .context("failed to connect")),
                _ => Ok(7),
            }
        });
        assert_eq!(res.unwrap(), 7);
        assert_eq!(calls, 3);
    }

    #[test]
    fn retry_connect_other_error_at_once() {
        let mut calls = 0;
        let res: anyhow::Result<()> =
            retry_connect(5, std::time::Duration::ZERO, || {
                calls += 1;
                Err(anyhow::anyhow!("x"))
            });
        assert!(res.is_err());
        assert_eq!(calls, 1);
    }

    #[test]
    fn retry_connect_gives_up() {
        let mut calls = 0;
        let res: anyhow::Result<()> =
            retry_connect(4, std::time::Duration::ZERO, || {
                calls += 1;
                Err(refused())
            });
        assert!(
            format!("{:#}", res.unwrap_err()).contains("failed to connect")
        );
        assert_eq!(calls, 4);
    }

    #[test]
    fn url_match_without_scheme() {
        use rbw::api::UriMatchType::{Domain, Host};
        let given = url::Url::parse("https://github.com/login").unwrap();
        for t in [Domain, Host] {
            for yes in ["github.com/login", "GitHub.com", "github.com?x=1"] {
                assert!(
                    matches_url(yes, Some(t), &given, false),
                    "{t:?} {yes}"
                );
            }
            for no in ["notgithub.com/x", "/login", ""] {
                assert!(
                    !matches_url(no, Some(t), &given, false),
                    "{t:?} {no}"
                );
            }
            let port = url::Url::parse("https://github.com:8443/").unwrap();
            assert!(matches_url("github.com:8443/x", Some(t), &port, false));
            assert!(!matches_url(
                "github.com:8443/x",
                Some(t),
                &given,
                false
            ));
        }
        let gist = url::Url::parse("https://gist.github.com/").unwrap();
        assert!(matches_url("github.com/x", Some(Domain), &gist, false));
        assert!(!matches_url("github.com/x", Some(Host), &gist, false));
    }

    #[test]
    fn url_match_without_scheme_parsed() {
        use rbw::api::UriMatchType::{Domain, Host};
        let yes = [
            ("github.com:443/login", "https://github.com/login"),
            ("bücher.de/login", "https://bücher.de/login"),
            ("github.com:80", "http://github.com/"),
            ("user@github.com/x", "https://github.com/"),
            ("bob@github.com", "https://github.com/"),
            ("github.com/a?next=https://x", "https://github.com/"),
            ("\tGitHub.com ", "https://github.com/"),
            ("192.168.1.1:8443/x", "https://192.168.1.1:8443/"),
            ("localhost:3000", "http://localhost:3000/"),
            ("GitHub.com", "ssh://github.com/"),
            ("github.com\\x", "https://github.com/"),
            ("github.com\\@evil.example", "https://github.com/"),
            ("a:1\\@evil.example", "https://a:1/"),
        ];
        let no = [
            ("github.com:443", "http://github.com/"),
            ("//github.com", "https://github.com/"),
            ("\\\\github.com\\x", "https://github.com/"),
            ("mailto:me@github.com", "https://github.com/"),
            ("github.com@evil.example", "https://github.com/"),
            ("foo://github.com", "https://github.com/"),
            ("my github.com", "https://github.com/"),
            ("/login", "https://login/"),
            ("\\login", "https://login/"),
            ("?x", "https://x/"),
            ("#x", "https://x/"),
            ("app:/x", "https://evil.app/"),
            ("app:", "https://evil.app/"),
            ("app:\\x", "https://evil.app/"),
            ("C:\\Users", "https://c/"),
            ("https:\\\\github.com", "https://https/"),
            ("github.com\\@evil.example", "https://evil.example/"),
            ("a:1\\@evil.example", "https://evil.example/"),
            ("github.com:/x", "https://github.com/"),
            ("my\ngithub.com", "https://mygithub.com/"),
            ("foo:\n//github.com", "https://foo/"),
        ];
        for t in [Domain, Host] {
            for (saved, given) in yes {
                let g = url::Url::parse(given).unwrap();
                assert!(
                    matches_url(saved, Some(t), &g, false),
                    "{t:?} {saved}"
                );
            }
            for (saved, given) in no {
                let g = url::Url::parse(given).unwrap();
                assert!(
                    !matches_url(saved, Some(t), &g, false),
                    "{t:?} {saved}"
                );
            }
        }
    }

    #[test]
    fn full_copy_fail_errors() {
        assert!(copy_failed(true, false));
        assert!(!copy_failed(false, false));
        assert!(!copy_failed(true, true));
    }

    #[test]
    fn test_login_draft() {
        let draft = login_draft(
            "github ",
            Some("me"),
            &[("https://github.com".into(), None)],
            Some("pw"),
            Some("n"),
            Some("f1".into()),
        );
        assert!(matches!(draft.kind, crate::draft::DraftKind::Login));
        assert_eq!(draft.name.as_str(), "github ");
        assert_eq!(draft.username.as_str(), "me");
        assert_eq!(draft.password.as_str(), "pw");
        assert_eq!(draft.notes.as_str(), "n");
        assert_eq!(draft.totp.as_str(), "");
        assert!(draft.fields.is_empty());
        assert_eq!(draft.folder_id.as_deref(), Some("f1"));
        assert_eq!(draft.uris.len(), 1);
        assert_eq!(draft.uris[0].uri.as_str(), "https://github.com");
        assert_eq!(draft.uris[0].match_type, None);
        assert_eq!(draft.uris[0].origin, None);

        let enc = crate::draft::encrypt_draft(&draft, &|s| Ok(s.to_string()))
            .unwrap();
        assert_eq!(enc.name, "github");

        let bare = login_draft("x", None, &[], None, None, None);
        assert_eq!(bare.username.as_str(), "");
        assert_eq!(bare.password.as_str(), "");
        assert_eq!(bare.notes.as_str(), "");
        assert!(bare.uris.is_empty());
        assert_eq!(bare.folder_id, None);
    }

    #[test]
    fn test_with_edit_hint() {
        let stale = with_edit_hint(anyhow::Error::new(crate::draft::Stale));
        assert_eq!(
            stale.to_string(),
            "the item changed on the server: run `rbw sync`, then edit again"
        );
        assert_eq!(
            with_edit_hint(anyhow::anyhow!("boom")).to_string(),
            "boom"
        );
    }

    #[test]
    fn test_row_cell() {
        assert_eq!(row_cell("Personal\nbank\tx\r"), "Personal bank x ");
        let entry = DecryptedListCipher {
            id: "id".to_string(),
            name: Some("Per\nsonal\tbank".to_string()),
            user: Some("me".to_string()),
            folder: Some("f".to_string()),
            uris: None,
            entry_type: None,
        };
        let row = list_row(
            &entry,
            &[ListField::Name, ListField::User, ListField::Folder],
        );
        assert!(!row.contains('\n'));
        assert_eq!(row.split('\t').count(), 3);
    }

    #[test]
    fn test_refuse_uri() {
        let uri = parse_needle("https://github.com").unwrap();
        assert!(refuse_uri(&uri).is_err());
        let name = parse_needle("github").unwrap();
        assert!(refuse_uri(&name).is_ok());
        let uuid =
            parse_needle("2f3b0f0e-8c1d-4e0a-9b52-1d6f6c1a7e11").unwrap();
        assert!(refuse_uri(&uuid).is_ok());
    }

    fn folders() -> Vec<(String, String)> {
        vec![("1".into(), "bad".into()), ("2".into(), "Work".into())]
    }

    #[test]
    fn find_folder_skips_undecryptable() {
        let decrypt = |s: &str| {
            if s == "bad" {
                Err(anyhow::Error::new(crate::actions::DecryptRejected(
                    "bad".into(),
                )))
            } else {
                Ok(s.to_string())
            }
        };
        let id = find_folder(folders(), "Work", decrypt).unwrap();
        assert_eq!(id.as_deref(), Some("2"));
    }

    #[test]
    fn find_folder_other_error_aborts() {
        let decrypt = |s: &str| {
            if s == "bad" {
                Err(anyhow::anyhow!("gone"))
            } else {
                Ok(s.to_string())
            }
        };
        assert!(find_folder(folders(), "Work", decrypt).is_err());
    }

    #[test]
    fn find_folder_none() {
        let id =
            find_folder(folders(), "Nope", |s| Ok(s.to_string())).unwrap();
        assert_eq!(id, None);
    }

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
    fn test_every_config_key_sets_and_unsets() {
        let json = |c: &rbw::config::Config| serde_json::to_value(c).unwrap();
        let values = [
            ("email", "a@b.c"),
            ("sso_id", "org"),
            ("base_url", "https://b.example"),
            ("identity_url", "https://i.example"),
            ("ui_url", "https://u.example"),
            ("notifications_url", "https://n.example"),
            ("client_cert_path", "/c.pem"),
            ("lock_timeout", "60"),
            ("sync_interval", "0"),
            ("pinentry", "pinentry-x"),
            ("fido2_unlock", "true"),
            ("tui_icons", "nerd"),
            ("tui_sort", "usage"),
        ];
        let default = json(&rbw::config::Config::new());
        // the keys come from the config itself: a new serialized field
        // can't be forgotten
        for key in default.as_object().unwrap().keys() {
            let value = values
                .iter()
                .find(|(k, _)| k == key)
                .unwrap_or_else(|| panic!("no test value for {key}"))
                .1;
            let mut c = rbw::config::Config::new();
            set_key(&mut c, key, value).unwrap();
            assert_ne!(json(&c)[key], default[key], "{key}");
            unset_key(&mut c, key).unwrap();
            assert_eq!(json(&c), default, "{key}");
        }
    }

    #[test]
    fn test_config_key_errors() {
        let mut c = rbw::config::Config::new();
        set_key(&mut c, "lock_timeout", "60").unwrap();
        let e = set_key(&mut c, "lock_timeout", "0").unwrap_err();
        assert_eq!(e.to_string(), "lock_timeout must be greater than 0");
        assert!(set_key(&mut c, "lock_timeout", "abc").is_err());
        assert!(set_key(&mut c, "lock_timeout", "-1").is_err());
        assert_eq!(c.lock_timeout, 60);
        assert!(set_key(&mut c, "nope", "x").is_err());
        assert!(unset_key(&mut c, "nope").is_err());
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

    fn login_with(
        username: Option<&str>,
        totp: Option<&str>,
        custom: &[(&str, &str)],
    ) -> DecryptedCipher {
        DecryptedCipher {
            id: String::new(),
            folder: None,
            name: String::new(),
            data: DecryptedData::Login {
                username: username.map(Into::into),
                password: None,
                totp: totp.map(Into::into),
                uris: None,
            },
            fields: custom
                .iter()
                .map(|(n, v)| DecryptedField {
                    name: Some((*n).into()),
                    value: Some((*v).into()),
                    ty: None,
                })
                .collect(),
            notes: None,
            history: vec![],
        }
    }

    #[test]
    fn field_falls_back_to_custom() {
        let c = login_with(None, None, &[("Code", "1234"), ("my user", "x")]);
        assert_eq!(c.field_value("code").unwrap().as_deref(), Some("1234"));
        assert_eq!(c.field_value("totp").unwrap(), None);
        assert_eq!(c.field_value("user").unwrap(), None);
        let c = login_with(None, None, &[("my code", "9")]);
        assert_eq!(c.field_value("code").unwrap(), None);
        let c = login_with(None, None, &[("username", "bob")]);
        assert_eq!(
            c.field_value("username").unwrap().as_deref(),
            Some("bob")
        );
    }

    #[test]
    fn field_builtin_wins() {
        let c =
            login_with(None, Some("JBSWY3DPEHPK3PXP"), &[("code", "1234")]);
        let v = c.field_value("code").unwrap().unwrap();
        assert!(v.len() == 6 && v != "1234", "{v}");
        let bob = [("username", "bob")];
        let c = login_with(Some("alice"), None, &bob);
        assert_eq!(
            c.field_value("username").unwrap().as_deref(),
            Some("alice")
        );
        let c = login_with(Some(""), None, &bob);
        assert_eq!(
            c.field_value("username").unwrap().as_deref(),
            Some("bob")
        );
        let c = login_with(Some(""), None, &[]);
        assert_eq!(c.field_value("username").unwrap().as_deref(), Some(""));
    }

    #[test]
    fn field_broken_totp_is_error() {
        let c = login_with(None, Some("not base32!"), &[("totp", "1")]);
        assert!(c.field_value("totp").is_err());
    }

    #[test]
    fn field_empty_totp_falls_back() {
        let c = login_with(None, Some(""), &[("code", "1234")]);
        assert_eq!(c.field_value("code").unwrap().as_deref(), Some("1234"));
        let c = login_with(None, Some(""), &[]);
        assert!(c.field_value("code").is_err());
    }

    #[test]
    fn field_card_code_keeps_substring() {
        let mut c = login_with(None, None, &[("my code", "9")]);
        c.data = DecryptedData::Card {
            number: None,
            cardholder_name: None,
            brand: None,
            exp_month: None,
            exp_year: None,
            code: None,
        };
        assert_eq!(c.field_value("code").unwrap().as_deref(), Some("9"));
    }

    #[test]
    fn test_empty_owner_is_no_owner() {
        let id = |entries: &[(rbw::db::Entry, DecryptedSearchCipher)],
                  user: Option<&str>,
                  folder: Option<&str>,
                  ignore_case: bool,
                  exact_only: bool| {
            let foo = Needle::Name("foo".into());
            find_entry_raw(
                entries,
                &foo,
                user,
                folder,
                ignore_case,
                exact_only,
            )
            .map(|(e, _)| e.id)
            .map_err(|e| e.to_string())
        };
        let plain = make_entry("foo", None, None, &[]);
        let blank = make_entry("foo", Some(""), Some(""), &[]);
        let alice = make_entry("foo", Some("alice"), None, &[]);
        let work = make_entry("foo", None, Some("Work"), &[]);
        for ic in [false, true] {
            for exact in [false, true] {
                for (user, folder, other) in
                    [(Some(""), None, &alice), (None, Some(""), &work)]
                {
                    for one in [&plain, &blank] {
                        for list in [
                            [one.clone(), other.clone()],
                            [other.clone(), one.clone()],
                        ] {
                            assert_eq!(
                                id(&list, user, folder, ic, exact),
                                Ok(one.0.id.clone())
                            );
                        }
                    }
                    let e = id(
                        std::slice::from_ref(other),
                        user,
                        folder,
                        ic,
                        exact,
                    );
                    assert_eq!(e, Err("no entry found".to_string()));
                }
            }
        }
    }

    #[test]
    fn test_assemble_parts_drops_bad_folder() {
        let parts = assemble_parts(vec![
            (Part::Name, Ok("n".to_string())),
            (Part::Folder, Err("bad mac".to_string())),
        ])
        .unwrap();
        assert_eq!(parts.name.as_deref(), Some("n"));
        assert_eq!(parts.folder, None);
        let bad = vec![(Part::Name, Err("bad mac".to_string()))];
        let e = assemble_parts(bad).err().unwrap();
        assert!(e.is::<crate::actions::DecryptRejected>());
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
                company: Some("ACME".to_string()),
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
        assert_eq!(
            cipher.field_value("company").unwrap().as_deref(),
            Some("ACME")
        );
        let mut cipher = cipher;
        if let DecryptedData::Identity { company, .. } = &mut cipher.data {
            *company = None;
        }
        cipher.fields = vec![DecryptedField {
            name: Some("company".to_string()),
            value: Some("c".to_string()),
            ty: None,
        }];
        assert_eq!(
            cipher.field_value("company").unwrap().as_deref(),
            Some("c")
        );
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
    fn piped_password_keeps_notes() {
        assert_eq!(merged_notes(None, "n1", true), "n1");
    }

    #[test]
    fn editor_empty_notes_clear() {
        assert_eq!(merged_notes(None, "n1", false), "");
    }

    #[test]
    fn piped_notes_replace() {
        assert_eq!(merged_notes(Some("n2".into()), "n1", true), "n2");
    }

    #[test]
    fn test_check_folder() {
        assert!(check_folder(None).is_ok());
        assert!(check_folder(Some("work")).is_ok());
        for f in ["", " ", "\t "] {
            let e = check_folder(Some(f)).unwrap_err();
            assert_eq!(e.to_string(), "folder name is required");
        }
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
        assert!(check_editable_password("abc\r").is_err());
        assert!(check_editable_password("abc").is_ok());
    }

    #[test]
    fn test_parse_editor_help_is_no_password() {
        // the blank first line was deleted
        let help = HELP_PW.trim_start_matches('\n');
        for text in [help.to_string(), help.replace('\n', "\r\n")] {
            assert_eq!(
                parse_editor(&text, HELP_PW),
                (None, None),
                "{text:?}"
            );
        }
        assert_eq!(
            parse_editor(&format!("# x\n{HELP_PW}"), HELP_PW),
            (Some("# x".into()), None)
        );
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
    fn test_find_entry_two_exact_one_substring() {
        let entries = &[
            make_entry("github", Some("alice"), None, &[]),
            make_entry("github", Some("bob"), None, &[]),
            make_entry("github-old", None, None, &[]),
        ];
        let err = find_entry_raw(
            entries,
            &Needle::Name("github".into()),
            None,
            None,
            false,
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("multiple entries found"), "{err}");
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

    #[test]
    fn test_find_by_url_saved_with_http() {
        use rbw::api::UriMatchType as T;
        let item = |user, uri, ty| make_entry("x", user, None, &[(uri, ty)]);
        let https = "https://a.com/login";
        for ty in [None, Some(T::Domain), Some(T::Host)] {
            for saved in ["http://a.com", "http://a.com:80/x"] {
                let e = &[item(None, saved, ty)];
                assert!(one_match(e, https, None, None, 0, false), "{saved}");
            }
            for (saved, given) in [
                ("https://a.com", "http://a.com"),
                ("http://a.com:8080", https),
                ("http://a.com:443", https),
                ("http://a.com", "https://a.com:80"),
                ("ftp://a.com", https),
                ("http://b.com", https),
            ] {
                let e = &[item(None, saved, ty)];
                assert!(no_matches(e, given, None, None, false), "{saved}");
            }
        }
        let sub = "https://sub.a.com";
        let e = &[item(None, "http://a.com", Some(T::Domain))];
        assert!(one_match(e, sub, None, None, 0, false));
        let e = &[item(None, "http://a.com", Some(T::Host))];
        assert!(no_matches(e, sub, None, None, false));
        for ty in [T::StartsWith, T::Exact, T::RegularExpression, T::Never] {
            let e = &[item(None, "http://a.com/login", Some(ty))];
            assert!(no_matches(e, https, None, None, false), "{ty:?}");
        }

        // https wins, and an ambiguity between https items stays one
        let secure = item(Some("alice"), "https://a.com", None);
        let plain = item(Some("bob"), "http://a.com", None);
        let e = &[plain.clone(), secure.clone()];
        assert!(one_match(e, https, None, None, 1, false));
        assert!(one_match(e, https, Some("bob"), None, 0, false));
        let carol = item(Some("carol"), "https://a.com", None);
        let needle = parse_needle(https).unwrap();
        let e = &[plain.clone(), secure, carol];
        let err = find_entry_raw(e, &needle, None, None, false, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("multiple entries found"), "{err}");
        assert!(!err.contains("bob"), "{err}");

        // several http items: ambiguous, and an exact user beats a partial one
        let bobby = item(Some("bobby"), "http://a.com", None);
        let e = &[bobby, plain];
        assert!(many_matches(e, https, None, None, false));
        assert!(one_match(e, https, Some("bob"), None, 1, false));

        let e = &[item(None, "http://a.com:8443", None)];
        let port = "https://a.com:8443";
        assert!(one_match(e, port, None, None, 0, false));
    }

    #[test]
    fn test_find_by_url_keeps_https_item_without_user() {
        let https = "https://a.com";
        let bob =
            make_entry("x", Some("bob"), None, &[("http://a.com", None)]);
        let e = std::slice::from_ref(&bob);
        assert!(one_match(e, https, Some("bob"), None, 0, false));

        // git falls back from `get URL bob` to `get URL`
        let anon = make_entry("x", None, None, &[(https, None)]);
        for e in [[anon.clone(), bob.clone()], [bob.clone(), anon]] {
            assert!(no_matches(&e, https, Some("bob"), None, false));
            let anon_idx = usize::from(e[0].1.user.is_some());
            assert!(one_match(&e, https, None, None, anon_idx, false));
        }

        let work = make_entry("x", None, Some("Work"), &[(https, None)]);
        let e = &[work.clone(), bob];
        assert!(one_match(e, https, Some("bob"), Some(""), 1, false));

        // the folder is matched in part, as in the lookups
        let bob = make_entry(
            "x",
            Some("bob"),
            Some("Work"),
            &[("http://a.com", None)],
        );
        let e = &[work, bob];
        assert!(no_matches(e, https, Some("bob"), Some("Wor"), false));
    }

    #[test]
    fn test_partial_name_ambiguity_is_reported() {
        let e = &[
            make_entry("github-a", None, None, &[]),
            make_entry("github-b", None, None, &[]),
        ];
        assert!(many_matches(e, "github", None, None, false));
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

    fn url_entries() -> [(rbw::db::Entry, DecryptedSearchCipher); 2] {
        [
            make_entry(
                "mine",
                Some("alice"),
                None,
                &[("https://github.com", None)],
            ),
            make_entry(
                "org-shared",
                None,
                None,
                &[(".*", Some(rbw::api::UriMatchType::RegularExpression))],
            ),
        ]
    }

    #[test]
    fn get_url_two_matches_is_ambiguous() {
        let entries = &url_entries();
        assert!(many_matches(
            entries,
            "https://github.com",
            None,
            None,
            false
        ));
    }

    #[test]
    fn get_url_user_picks_own() {
        let entries = &url_entries();
        assert!(one_match(
            entries,
            "https://github.com",
            Some("alice"),
            None,
            0,
            false
        ));
    }

    #[test]
    fn get_url_exact_user_first() {
        let entries = &[
            make_entry(
                "a",
                Some("bob"),
                None,
                &[("https://github.com", None)],
            ),
            make_entry(
                "b",
                Some("bobby"),
                None,
                &[("https://github.com", None)],
            ),
        ];
        assert!(one_match(
            entries,
            "https://github.com",
            Some("bob"),
            None,
            0,
            false
        ));
    }

    #[test]
    fn get_url_single_no_user() {
        let entries = &url_entries()[1..];
        assert!(one_match(
            entries,
            "https://github.com",
            None,
            None,
            0,
            false
        ));
    }

    #[test]
    fn get_url_folder_is_no_tie_break() {
        let entries = &[
            make_entry(
                "a",
                None,
                Some("Work"),
                &[("https://github.com", None)],
            ),
            make_entry("b", None, None, &[("https://github.com", None)]),
        ];
        assert!(many_matches(
            entries,
            "https://github.com",
            None,
            None,
            false
        ));
    }

    #[test]
    fn get_exact_name_partial_user() {
        let entries = &[
            make_entry("github", Some("alice@x.com"), Some("Work"), &[]),
            make_entry("github-old", Some("alice"), None, &[]),
        ];
        let got = find_entry_raw(
            entries,
            &Needle::Name("github".to_string()),
            Some("alice"),
            None,
            false,
            false,
        )
        .unwrap();
        assert!(entries_eq(&got, &entries[0]));
    }

    #[test]
    fn get_two_exact_names_partial_user_is_ambiguous() {
        let entries = &[
            make_entry("github", Some("alice@x.com"), None, &[]),
            make_entry("github", Some("alice@y.com"), None, &[]),
            make_entry("github-old", Some("alice"), None, &[]),
        ];
        let err = find_entry_raw(
            entries,
            &Needle::Name("github".to_string()),
            Some("alice"),
            None,
            false,
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("multiple entries found"), "{err}");
        assert!(err.contains("alice@x.com@github"), "{err}");
        assert!(err.contains("alice@y.com@github"), "{err}");
        assert!(!err.contains("github-old"), "{err}");
    }

    #[test]
    fn get_exact_name_no_user_still_wins() {
        let entries = &[
            make_entry("github", None, None, &[]),
            make_entry("github-old", None, None, &[]),
        ];
        assert!(one_match(entries, "github", None, None, 0, false));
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
            },
            rbw::db::Field {
                ty: Some(rbw::api::FieldType::Hidden),
                name: None,
                value: Some("enc-hidden".to_string()),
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

    #[test]
    fn protected_items_reprompt_login() {
        let (mut entry, _) = make_entry("n", Some("u"), None, &[]);
        if let rbw::db::EntryData::Login { password, .. } = &mut entry.data {
            *password = Some("enc-password".to_string());
        }
        entry.master_password_reprompt =
            rbw::api::CipherRepromptType::Password;
        let items = protected_items(&entry);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].cipherstring, "enc-password");
    }

    #[test]
    fn protected_items_plain_login() {
        let (mut entry, _) = make_entry("n", Some("u"), None, &[]);
        if let rbw::db::EntryData::Login { password, .. } = &mut entry.data {
            *password = Some("enc-password".to_string());
        }
        assert!(protected_items(&entry).is_empty());
    }

    #[test]
    fn protected_items_skip_empty() {
        let (mut entry, _) = make_entry("n", Some("u"), None, &[]);
        if let rbw::db::EntryData::Login { password, .. } = &mut entry.data {
            *password = Some(String::new());
        }
        entry.master_password_reprompt =
            rbw::api::CipherRepromptType::Password;
        assert!(protected_items(&entry).is_empty());
    }

    #[test]
    fn protected_items_secure_note_notes() {
        let (mut entry, _) = make_entry("n", None, None, &[]);
        entry.data = rbw::db::EntryData::SecureNote;
        entry.notes = Some("enc-notes".to_string());
        entry.master_password_reprompt =
            rbw::api::CipherRepromptType::Password;
        let items = protected_items(&entry);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].cipherstring, "enc-notes");
    }

    #[test]
    fn protected_items_identity_ssn_not_username() {
        let (mut entry, _) = make_entry("n", None, None, &[]);
        entry.data = rbw::db::EntryData::Identity {
            title: None,
            first_name: None,
            middle_name: None,
            last_name: None,
            company: Some("enc-company".to_string()),
            address1: None,
            address2: None,
            address3: None,
            city: None,
            state: None,
            postal_code: None,
            country: None,
            phone: None,
            email: None,
            ssn: Some("enc-ssn".to_string()),
            license_number: None,
            passport_number: None,
            username: Some("enc-username".to_string()),
        };
        entry.master_password_reprompt =
            rbw::api::CipherRepromptType::Password;
        let items = protected_items(&entry);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].cipherstring, "enc-ssn");
    }

    #[test]
    fn protected_items_field_value_and_history() {
        let (mut entry, _) = make_entry("n", Some("u"), None, &[]);
        entry.fields = vec![rbw::db::Field {
            ty: Some(rbw::api::FieldType::Text),
            name: None,
            value: Some("enc-field".to_string()),
        }];
        entry.history = vec![rbw::db::HistoryEntry {
            last_used_date: "2020-01-01".to_string(),
            password: "enc-old".to_string(),
        }];
        entry.master_password_reprompt =
            rbw::api::CipherRepromptType::Password;
        let got: Vec<_> = protected_items(&entry)
            .into_iter()
            .map(|i| i.cipherstring)
            .collect();
        assert_eq!(got.len(), 2);
        assert!(got.contains(&"enc-field".to_string()));
        assert!(got.contains(&"enc-old".to_string()));
    }

    #[test]
    fn reprompt_passed_stops_on_err() {
        let err = reprompt_passed(&[Ok("a".into()), Err("cancelled".into())])
            .unwrap_err();
        assert_eq!(err.to_string(), "cancelled");
        assert!(reprompt_passed(&[Ok("a".into())]).is_ok());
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

    #[test]
    fn test_cipher_items_identity_one_batch() {
        let (mut entry, _) = make_entry("n", None, Some("f"), &[]);
        let enc = |s: &str| Some(format!("enc-{s}"));
        entry.data = rbw::db::EntryData::Identity {
            title: enc("title"),
            first_name: enc("first"),
            middle_name: enc("middle"),
            last_name: enc("last"),
            company: enc("company"),
            address1: enc("a1"),
            address2: enc("a2"),
            address3: enc("a3"),
            city: enc("city"),
            state: enc("state"),
            postal_code: enc("zip"),
            country: enc("country"),
            phone: enc("phone"),
            email: enc("email"),
            ssn: enc("ssn"),
            license_number: enc("license"),
            passport_number: enc("passport"),
            username: enc("user"),
        };
        entry.notes = enc("notes");
        entry.fields = vec![rbw::db::Field {
            ty: None,
            name: enc("field name"),
            value: enc("field value"),
        }];
        entry.key = Some("enc-key".to_string());
        let (items, slots) = cipher_items(&entry);
        assert_eq!(items.len(), 23);
        assert_eq!(slots.len(), 23);
        // folders belong to the user, never to an entry key or org
        let folder = items
            .iter()
            .find(|i| i.cipherstring == "encrypted folder name")
            .unwrap();
        assert_eq!((&folder.entry_key, &folder.org_id), (&None, &None));

        // an absent value sends nothing
        if let rbw::db::EntryData::Identity { ssn, .. } = &mut entry.data {
            *ssn = None;
        }
        entry.notes = None;
        assert_eq!(cipher_items(&entry).0.len(), 21);
    }

    #[test]
    fn test_uris_absent_when_empty() {
        let fill = |entry: &rbw::db::Entry, bad: usize| {
            let (items, slots) = cipher_items(entry);
            let results = items
                .iter()
                .enumerate()
                .map(|(i, item)| {
                    if i == bad {
                        Err("bad".to_string())
                    } else {
                        Ok(format!("{}-{i}", item.cipherstring))
                    }
                })
                .collect();
            fill_cipher(entry, slots, results).unwrap()
        };
        let uris = |c: DecryptedCipher| match c.data {
            DecryptedData::Login { uris, .. } => uris,
            _ => panic!("not a login"),
        };

        let (entry, _) = make_entry("n", None, None, &[]);
        assert_eq!(uris(fill(&entry, usize::MAX)), None);
        // a name it cannot decrypt is an error, as before
        let (items, slots) = cipher_items(&entry);
        let failed = items.iter().map(|_| Err("bad".to_string())).collect();
        assert!(fill_cipher(&entry, slots, failed).is_err());

        let (entry, _) =
            make_entry("n", None, None, &[("https://a", None), ("b", None)]);
        // items: name, uri, uri
        assert_eq!(
            uris(fill(&entry, 1)),
            Some(vec![DecryptedUri {
                uri: "this is the encrypted uri-2".to_string(),
                match_type: None,
            }])
        );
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
