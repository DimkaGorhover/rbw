use std::collections::HashMap;
use std::time::Duration;

use sha2::Digest as _;

// how long one master password prompt covers an entry, from its last use
pub const GRACE: Duration = Duration::from_secs(60);

// the cipherstrings of master password reprompt entries, and when each
// entry was last authorised. see the comment on
// `State::set_master_password_reprompt` for why this is only ever filled
// from the agent's own sync.
#[derive(Default)]
pub struct Reprompt {
    // sha256 of a protected cipherstring -> entry id
    entries: HashMap<[u8; 32], String>,
    // entry id -> start of its grace, on `clock_including_suspend`. not
    // `Instant`: that stands still while the machine sleeps, so an entry
    // would stay open after waking up
    grace: HashMap<String, Duration>,
}

impl Reprompt {
    // `protected_items` in src/bin/rbw/commands.rs mirrors this list
    pub fn fill(&mut self, entries: &[rbw::db::Entry]) {
        // copies taken before an agent restart are not protected. a hash goes
        // only when its entry is still present and no longer protected, so
        // the old cipherstring of a re-encrypted entry stays prompted
        let unprotected: std::collections::HashSet<&str> = entries
            .iter()
            .filter(|e| !e.master_password_reprompt())
            .map(|e| e.id.as_str())
            .collect();
        self.entries
            .retain(|_, id| !unprotected.contains(id.as_str()));
        self.grace.clear();

        let mut hasher = sha2::Sha256::new();
        for entry in entries {
            if !entry.master_password_reprompt() {
                continue;
            }
            let mut insert = |s: Option<&str>| {
                if let Some(s) = s.filter(|s| !s.is_empty()) {
                    hasher.update(s);
                    self.entries.insert(
                        hasher.finalize_reset().into(),
                        entry.id.clone(),
                    );
                }
            };

            match &entry.data {
                rbw::db::EntryData::Login { password, totp, .. } => {
                    insert(password.as_deref());
                    insert(totp.as_deref());
                }
                rbw::db::EntryData::Card { number, code, .. } => {
                    insert(number.as_deref());
                    insert(code.as_deref());
                }
                rbw::db::EntryData::Identity {
                    ssn,
                    passport_number,
                    license_number,
                    ..
                } => {
                    insert(ssn.as_deref());
                    insert(passport_number.as_deref());
                    insert(license_number.as_deref());
                }
                rbw::db::EntryData::SecureNote => {}
                rbw::db::EntryData::SshKey { private_key, .. } => {
                    insert(private_key.as_deref());
                }
            }
            insert(entry.notes.as_deref());
            for field in &entry.fields {
                insert(field.value.as_deref());
            }
            for h in &entry.history {
                insert(Some(&h.password));
            }
        }
    }

    fn grace_live(&self, id: &str, now: Duration) -> bool {
        self.grace
            .get(id)
            .is_some_and(|t| now.saturating_sub(*t) < GRACE)
    }

    // a use inside the grace restarts it
    pub fn needs_prompt(&mut self, hash: &[u8; 32], now: Duration) -> bool {
        let Some(id) = self.entries.get(hash) else {
            return false;
        };
        if self.grace_live(id, now) {
            self.grace.insert(id.clone(), now);
            false
        } else {
            true
        }
    }

    // for background reads (e.g. a live TOTP code): never restarts the grace
    pub fn live(&self, hash: &[u8; 32], now: Duration) -> bool {
        self.entries
            .get(hash)
            .is_none_or(|id| self.grace_live(id, now))
    }

    pub fn granted(&mut self, hash: &[u8; 32], now: Duration) {
        if let Some(id) = self.entries.get(hash) {
            self.grace.insert(id.clone(), now);
        }
    }

    pub fn clear_grace(&mut self) {
        self.grace.clear();
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn hash(s: &str) -> [u8; 32] {
        sha2::Sha256::digest(s).into()
    }

    pub fn entry(id: &str, protected: bool) -> rbw::db::Entry {
        rbw::db::Entry {
            id: id.to_string(),
            org_id: None,
            folder: None,
            folder_id: None,
            name: format!("{id}-name"),
            data: rbw::db::EntryData::Login {
                username: Some(format!("{id}-user")),
                password: Some(format!("{id}-password")),
                totp: Some(format!("{id}-totp")),
                uris: vec![],
            },
            fields: vec![
                rbw::db::Field {
                    ty: Some(rbw::api::FieldType::Text),
                    name: None,
                    value: Some(format!("{id}-text")),
                    linked_id: None,
                },
                rbw::db::Field {
                    ty: Some(rbw::api::FieldType::Hidden),
                    name: None,
                    value: Some(format!("{id}-hidden")),
                    linked_id: None,
                },
            ],
            notes: Some(format!("{id}-notes")),
            history: vec![rbw::db::HistoryEntry {
                last_used_date: String::new(),
                password: format!("{id}-old-password"),
            }],
            key: None,
            master_password_reprompt: if protected {
                rbw::api::CipherRepromptType::Password
            } else {
                rbw::api::CipherRepromptType::None
            },
            archived_date: None,
            revision_date: None,
            favorite: false,
        }
    }

    fn filled() -> Reprompt {
        let mut r = Reprompt::default();
        r.fill(&[entry("a", true), entry("b", false)]);
        r
    }

    #[test]
    fn test_notes_and_all_fields_are_protected() {
        let r = filled();
        for s in ["a-notes", "a-text", "a-hidden", "a-password", "a-totp"] {
            assert_eq!(
                r.entries.get(&hash(s)).map(String::as_str),
                Some("a")
            );
        }
    }

    #[test]
    fn test_history_passwords_protected() {
        let mut r = filled();
        let now = Duration::from_secs(1000);
        assert!(r.needs_prompt(&hash("a-old-password"), now));
        assert!(!r.needs_prompt(&hash("b-old-password"), now));
    }

    #[test]
    fn test_license_number_protected() {
        let mut e = entry("c", true);
        e.data = rbw::db::EntryData::Identity {
            title: None,
            first_name: None,
            middle_name: None,
            last_name: None,
            address1: None,
            address2: None,
            address3: None,
            city: None,
            state: None,
            postal_code: None,
            country: None,
            phone: None,
            email: None,
            ssn: Some("c-ssn".to_string()),
            license_number: Some("c-license".to_string()),
            passport_number: Some("c-passport".to_string()),
            username: None,
        };
        let mut r = Reprompt::default();
        r.fill(&[e]);
        for s in ["c-license", "c-ssn", "c-passport"] {
            assert!(r.needs_prompt(&hash(s), Duration::from_secs(1000)));
        }
    }

    #[test]
    fn test_unprotected_not_mapped() {
        let mut r = filled();
        let now = Duration::from_secs(1000);
        for s in ["b-notes", "b-text", "b-password", "a-name", "a-user"] {
            assert!(!r.entries.contains_key(&hash(s)));
            assert!(!r.needs_prompt(&hash(s), now));
            assert!(r.live(&hash(s), now));
        }
    }

    #[test]
    fn test_one_prompt_covers_entry() {
        let mut r = filled();
        let t = Duration::from_secs(1000);
        assert!(r.needs_prompt(&hash("a-password"), t));
        r.granted(&hash("a-password"), t);
        for s in ["a-notes", "a-text", "a-hidden", "a-totp"] {
            assert!(!r.needs_prompt(&hash(s), t));
        }
    }

    #[test]
    fn test_grace_expires_after_60s() {
        let mut r = filled();
        let t = Duration::from_secs(1000);
        r.granted(&hash("a-password"), t);
        assert!(
            r.needs_prompt(&hash("a-password"), t + Duration::from_secs(61))
        );
    }

    #[test]
    fn test_grace_restarts_on_use() {
        let mut r = filled();
        let t = Duration::from_secs(1000);
        let h = hash("a-notes");
        r.granted(&h, t);
        assert!(!r.needs_prompt(&h, t + Duration::from_secs(50)));
        assert!(!r.needs_prompt(&h, t + Duration::from_secs(100)));
        assert!(r.needs_prompt(&h, t + Duration::from_secs(161)));
    }

    #[test]
    fn test_live_check_does_not_restart_grace() {
        let mut r = filled();
        let t = Duration::from_secs(1000);
        let h = hash("a-totp");
        r.granted(&h, t);
        assert!(r.live(&h, t + Duration::from_secs(50)));
        assert!(r.needs_prompt(&h, t + Duration::from_secs(61)));
    }

    #[test]
    fn test_fill_and_clear_drop_grace() {
        let t = Duration::from_secs(1000);
        let h = hash("a-password");

        let mut r = filled();
        r.granted(&h, t);
        r.fill(&[entry("a", true)]);
        assert!(r.needs_prompt(&h, t));

        r.granted(&h, t);
        r.clear_grace();
        assert!(r.needs_prompt(&h, t));
        assert!(!r.live(&h, t));
    }

    #[test]
    fn test_fill_keeps_old_copies() {
        let t = Duration::from_secs(1000);
        let set = |e: &mut rbw::db::Entry, p: &str| {
            if let rbw::db::EntryData::Login { password, .. } = &mut e.data {
                *password = Some(p.to_string());
            }
        };

        let mut e = entry("p", true);
        set(&mut e, "2.a|b|c");
        let mut r = Reprompt::default();
        r.fill(&[e.clone()]);
        set(&mut e, "2.d|e|f");
        r.fill(&[e]);
        assert!(r.needs_prompt(&hash("2.a|b|c"), t));
        assert!(r.needs_prompt(&hash("2.d|e|f"), t));

        let mut off = entry("p", false);
        set(&mut off, "2.d|e|f");
        r.fill(&[off]);
        assert!(!r.needs_prompt(&hash("2.a|b|c"), t));

        let mut r = Reprompt::default();
        r.fill(&[entry("p", true)]);
        r.fill(&[]);
        assert!(r.needs_prompt(&hash("p-password"), t));
    }
}
