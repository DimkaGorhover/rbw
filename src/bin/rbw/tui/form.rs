// the new-item form: rows, focus, reveal, dirty flag and keys; no I/O.
// Ctrl+C, Ctrl+L and the lock poll belong to App: here they return None.
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use rbw::api::{FieldType, UriMatchType};
use zeroize::Zeroizing;

use super::app::StatusKind;
use crate::draft::{Draft, DraftField, DraftKind, DraftUri};

#[derive(Debug, PartialEq, Eq)]
pub enum FormAction {
    None,
    Status(StatusKind, String),
    Close,
    Save,
    OpenGenerator,
}

pub struct FormLine {
    pub label: String,
    pub value: Zeroizing<String>,
    pub focused: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Row {
    Name,
    Username,
    Password,
    Totp,
    Uri(usize),
    Match(usize),
    AddUri,
    Folder,
    Note,
    FieldType(usize),
    FieldName(usize),
    FieldValue(usize),
    AddField,
}

// the default (None), then UriMatchType order
const MATCHES: [Option<UriMatchType>; 7] = [
    None,
    Some(UriMatchType::Domain),
    Some(UriMatchType::Host),
    Some(UriMatchType::StartsWith),
    Some(UriMatchType::Exact),
    Some(UriMatchType::RegularExpression),
    Some(UriMatchType::Never),
];
const FIELD_TYPES: [FieldType; 3] =
    [FieldType::Text, FieldType::Hidden, FieldType::Boolean];

fn cycle(i: usize, n: usize, right: bool) -> usize {
    if right {
        (i + 1) % n
    } else {
        (i + n - 1) % n
    }
}

fn empty() -> Zeroizing<String> {
    Zeroizing::new(String::new())
}

// grows through a fresh buffer, so the old allocation is wiped on drop
// rather than freed with the secret still in it
fn push(buf: &mut Zeroizing<String>, c: char) {
    if buf.len() + c.len_utf8() > buf.capacity() {
        let mut grown = Zeroizing::new(String::with_capacity(
            (buf.capacity() * 2).max(32) + c.len_utf8(),
        ));
        grown.push_str(buf);
        *buf = grown;
    }
    buf.push(c);
}

// sanitised for drawing; single-line rows also map newline and tab to a
// space, like feed::one_line. Exact reserves: no unwiped reallocation.
fn shown(src: &str, multiline: bool) -> Zeroizing<String> {
    let mut clean = empty();
    crate::commands::strip_unprintable_into(src, &mut clean);
    if multiline {
        return clean;
    }
    let mut out = Zeroizing::new(String::with_capacity(clean.len()));
    out.extend(clean.chars().map(|c| {
        if c == '\n' || c == '\t' {
            ' '
        } else {
            c
        }
    }));
    out
}

pub struct Form {
    kind: DraftKind,
    name: Zeroizing<String>,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    totp: Zeroizing<String>,
    notes: Zeroizing<String>,
    uris: Vec<DraftUri>,
    fields: Vec<DraftField>,
    folders: Vec<(Option<String>, String)>,
    folder: usize,
    focus: usize,
    reveal: bool,
    dirty: bool,
    pending_discard: bool,
}

impl Form {
    /// `folders` sorted, with `(None, "No folder")` last; the form starts
    /// on that entry
    pub fn new(
        kind: DraftKind,
        mut folders: Vec<(Option<String>, String)>,
    ) -> Self {
        let folder = folders
            .iter()
            .position(|f| f.0.is_none())
            .unwrap_or_else(|| {
                folders.push((None, "No folder".to_string()));
                folders.len() - 1
            });
        Self {
            kind,
            name: empty(),
            username: empty(),
            password: empty(),
            totp: empty(),
            notes: empty(),
            uris: vec![],
            fields: vec![],
            folders,
            folder,
            focus: 0,
            reveal: false,
            dirty: false,
            pending_discard: false,
        }
    }

    fn rows(&self) -> Vec<Row> {
        let mut rows = vec![Row::Name];
        if self.kind == DraftKind::Login {
            rows.extend([Row::Username, Row::Password, Row::Totp]);
            for i in 0..self.uris.len() {
                rows.extend([Row::Uri(i), Row::Match(i)]);
            }
            rows.push(Row::AddUri);
        }
        rows.extend([Row::Folder, Row::Note]);
        for i in 0..self.fields.len() {
            rows.extend([
                Row::FieldType(i),
                Row::FieldName(i),
                Row::FieldValue(i),
            ]);
        }
        rows.push(Row::AddField);
        rows
    }

    fn focus_row(&mut self, row: Row) {
        self.focus = self.rows().iter().position(|r| *r == row).unwrap_or(0);
    }

    fn text_mut(&mut self, row: Row) -> Option<&mut Zeroizing<String>> {
        match row {
            Row::Name => Some(&mut self.name),
            Row::Username => Some(&mut self.username),
            Row::Password => Some(&mut self.password),
            Row::Totp => Some(&mut self.totp),
            Row::Note => Some(&mut self.notes),
            Row::Uri(i) => Some(&mut self.uris[i].uri),
            Row::FieldName(i) => Some(&mut self.fields[i].name),
            Row::FieldValue(i) if self.fields[i].ty != FieldType::Boolean => {
                Some(&mut self.fields[i].value)
            }
            _ => None,
        }
    }

    fn toggle_bool(&mut self, i: usize) {
        let on = *self.fields[i].value == "true";
        self.fields[i].value = Zeroizing::new((!on).to_string());
    }

    // returns whether the row was edited
    fn edit(&mut self, row: Row, key: KeyEvent) -> bool {
        let right = key.code == KeyCode::Right;
        match (key.code, row) {
            (KeyCode::Enter, Row::Note) => push(&mut self.notes, '\n'),
            (KeyCode::Enter, Row::AddUri) => {
                self.uris.push(DraftUri {
                    uri: empty(),
                    match_type: None,
                });
                self.focus_row(Row::Uri(self.uris.len() - 1));
            }
            (KeyCode::Enter, Row::AddField) => {
                self.fields.push(DraftField {
                    ty: FieldType::Text,
                    name: empty(),
                    value: empty(),
                });
                self.focus_row(Row::FieldName(self.fields.len() - 1));
            }
            (KeyCode::Left | KeyCode::Right, Row::Folder) => {
                self.folder = cycle(self.folder, self.folders.len(), right);
            }
            (KeyCode::Left | KeyCode::Right, Row::Match(i)) => {
                let m = &mut self.uris[i].match_type;
                let at = MATCHES.iter().position(|x| x == m).unwrap_or(0);
                *m = MATCHES[cycle(at, MATCHES.len(), right)];
            }
            (KeyCode::Left | KeyCode::Right, Row::FieldType(i)) => {
                let ty = &mut self.fields[i].ty;
                let at =
                    FIELD_TYPES.iter().position(|x| x == ty).unwrap_or(0);
                *ty = FIELD_TYPES[cycle(at, FIELD_TYPES.len(), right)];
            }
            (
                KeyCode::Left | KeyCode::Right | KeyCode::Char(' '),
                Row::FieldValue(i),
            ) if self.fields[i].ty == FieldType::Boolean => {
                self.toggle_bool(i);
            }
            (KeyCode::Backspace, _) => {
                return self.text_mut(row).and_then(|b| b.pop()).is_some();
            }
            (KeyCode::Char(c), _)
                if (c != '\n' && c != '\r') || row == Row::Note =>
            {
                let Some(buf) = self.text_mut(row) else {
                    return false;
                };
                push(buf, if c == '\r' { '\n' } else { c });
            }
            _ => return false,
        }
        true
    }

    fn remove(&mut self, row: Row) -> bool {
        match row {
            Row::Uri(i) | Row::Match(i) => {
                self.focus_row(Row::Uri(i));
                self.uris.remove(i);
            }
            Row::FieldType(i) | Row::FieldName(i) | Row::FieldValue(i) => {
                self.focus_row(Row::FieldType(i));
                self.fields.remove(i);
            }
            _ => return false,
        }
        true
    }

    /// Ctrl+C and Ctrl+L are the App's: here they return `None`
    pub fn handle_key(&mut self, key: KeyEvent) -> FormAction {
        if key.code == KeyCode::Esc {
            if !self.dirty || self.pending_discard {
                return FormAction::Close;
            }
            self.pending_discard = true;
            return FormAction::Status(
                StatusKind::Warn,
                "discard? Esc again".to_string(),
            );
        }
        self.pending_discard = false;
        let rows = self.rows();
        let row = rows[self.focus];
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let edited = match key.code {
            KeyCode::Char(c) if ctrl => match c {
                's' => return FormAction::Save,
                'g' if row == Row::Password => {
                    return FormAction::OpenGenerator
                }
                'r' => {
                    self.reveal = !self.reveal;
                    false
                }
                'd' => self.remove(row),
                _ => false,
            },
            KeyCode::Char(_) if key.modifiers.contains(KeyModifiers::ALT) => {
                false
            }
            KeyCode::Tab => {
                self.focus = cycle(self.focus, rows.len(), true);
                false
            }
            KeyCode::BackTab => {
                self.focus = cycle(self.focus, rows.len(), false);
                false
            }
            KeyCode::Up => {
                self.focus = self.focus.saturating_sub(1);
                false
            }
            KeyCode::Down => {
                self.focus = (self.focus + 1).min(rows.len() - 1);
                false
            }
            _ => self.edit(row, key),
        };
        self.dirty |= edited;
        FormAction::None
    }

    /// A click on line `i` of `lines()` focuses it. Returns the key that
    /// then acts: Enter on an "add" row, Right on the focused choice.
    pub fn click(&mut self, i: usize) -> Option<KeyCode> {
        let row = *self.rows().get(i)?;
        let again = i == self.focus;
        self.focus = i;
        self.pending_discard = false;
        match row {
            Row::AddUri | Row::AddField => Some(KeyCode::Enter),
            Row::Folder | Row::Match(_) | Row::FieldType(_) if again => {
                Some(KeyCode::Right)
            }
            Row::FieldValue(f)
                if again && self.fields[f].ty == FieldType::Boolean =>
            {
                Some(KeyCode::Right)
            }
            _ => None,
        }
    }

    pub fn draft(&self) -> Draft {
        Draft {
            kind: self.kind,
            name: self.name.clone(),
            username: self.username.clone(),
            password: self.password.clone(),
            totp: self.totp.clone(),
            notes: self.notes.clone(),
            uris: self.uris.clone(),
            fields: self.fields.clone(),
            folder_id: self.folders[self.folder].0.clone(),
        }
    }

    /// a generated password replaces the row
    pub fn set_password(&mut self, pw: Zeroizing<String>) {
        self.password = pw;
        self.dirty = true;
    }

    pub fn focus_name(&mut self) {
        self.focus = 0;
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn kind(&self) -> DraftKind {
        self.kind
    }

    pub fn lines(&self) -> Vec<FormLine> {
        let masked = |s: &str| {
            if self.reveal || s.is_empty() {
                shown(s, false)
            } else {
                stars(s)
            }
        };
        let text = |s: &str| Zeroizing::new(s.to_string());
        self.rows()
            .into_iter()
            .enumerate()
            .map(|(i, row)| {
                let (label, value) = match row {
                    Row::Name => ("Name", shown(&self.name, false)),
                    Row::Username => {
                        ("Username", shown(&self.username, false))
                    }
                    Row::Password => ("Password", masked(&self.password)),
                    Row::Totp => ("TOTP", masked(&self.totp)),
                    Row::Uri(i) => ("URI", shown(&self.uris[i].uri, false)),
                    Row::Match(i) => (
                        "Match",
                        self.uris[i].match_type.map_or_else(
                            || text("default"),
                            |m| text(&m.to_string()),
                        ),
                    ),
                    Row::AddUri => ("add URI", empty()),
                    Row::Folder => {
                        ("Folder", shown(&self.folders[self.folder].1, false))
                    }
                    Row::Note => ("Note", shown(&self.notes, true)),
                    Row::FieldType(i) => (
                        "Field type",
                        text(match self.fields[i].ty {
                            FieldType::Hidden => "Hidden",
                            FieldType::Boolean => "Boolean",
                            _ => "Text",
                        }),
                    ),
                    Row::FieldName(i) => {
                        ("Field name", shown(&self.fields[i].name, false))
                    }
                    Row::FieldValue(i) => {
                        let f = &self.fields[i];
                        let v = match f.ty {
                            FieldType::Boolean => {
                                text(if *f.value == "true" {
                                    "true"
                                } else {
                                    "false"
                                })
                            }
                            FieldType::Hidden => masked(&f.value),
                            _ => shown(&f.value, false),
                        };
                        ("Field value", v)
                    }
                    Row::AddField => ("add field", empty()),
                };
                FormLine {
                    label: label.to_string(),
                    value,
                    focused: i == self.focus,
                }
            })
            .collect()
    }

    /// index into `lines()`
    #[cfg(test)]
    pub fn focused_line(&self) -> usize {
        self.focus
    }
}

/// one star per character of a hidden value
pub fn stars(s: &str) -> Zeroizing<String> {
    Zeroizing::new("*".repeat(s.chars().count()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn ctrl(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
    }

    fn folders() -> Vec<(Option<String>, String)> {
        vec![
            (Some("f1".to_string()), "Work".to_string()),
            (None, "No folder".to_string()),
        ]
    }

    fn typ(f: &mut Form, s: &str) {
        for c in s.chars() {
            assert_eq!(f.handle_key(key(KeyCode::Char(c))), FormAction::None);
        }
    }

    fn press(f: &mut Form, code: KeyCode, n: usize) {
        for _ in 0..n {
            f.handle_key(key(code));
        }
    }

    // Tab until the nth row labelled `label` has the focus
    fn goto(f: &mut Form, label: &str, nth: usize) {
        f.focus_name();
        let lines = f.lines();
        let i = lines
            .iter()
            .enumerate()
            .filter(|(_, l)| l.label == label)
            .nth(nth)
            .unwrap()
            .0;
        press(f, KeyCode::Tab, i);
        assert_eq!(f.focused_line(), i);
        assert!(f.lines()[i].focused);
    }

    fn value(f: &Form, label: &str) -> String {
        f.lines()
            .iter()
            .find(|l| l.label == label)
            .unwrap()
            .value
            .to_string()
    }

    #[test]
    fn test_login_draft_from_keys() {
        let mut f = Form::new(DraftKind::Login, folders());
        assert_eq!(f.kind(), DraftKind::Login);
        typ(&mut f, "site");
        press(&mut f, KeyCode::Tab, 1);
        typ(&mut f, "me");
        press(&mut f, KeyCode::Tab, 1);
        typ(&mut f, "pw");
        press(&mut f, KeyCode::Tab, 1);
        typ(&mut f, "otp");
        press(&mut f, KeyCode::Tab, 1);
        assert_eq!(f.lines()[f.focused_line()].label, "add URI");
        press(&mut f, KeyCode::Enter, 1);
        assert_eq!(f.lines()[f.focused_line()].label, "URI");
        typ(&mut f, "https://x");
        press(&mut f, KeyCode::Tab, 1);
        assert_eq!(value(&f, "Match"), "default");
        press(&mut f, KeyCode::Right, 4);
        assert_eq!(value(&f, "Match"), "exact");
        press(&mut f, KeyCode::Tab, 2);
        assert_eq!(f.lines()[f.focused_line()].label, "Folder");
        press(&mut f, KeyCode::Right, 1);
        assert_eq!(value(&f, "Folder"), "Work");
        press(&mut f, KeyCode::Tab, 1);
        typ(&mut f, "n");
        press(&mut f, KeyCode::Enter, 1);
        typ(&mut f, "m");
        press(&mut f, KeyCode::Tab, 1);
        assert_eq!(f.lines()[f.focused_line()].label, "add field");
        press(&mut f, KeyCode::Enter, 1);
        assert_eq!(f.lines()[f.focused_line()].label, "Field name");
        typ(&mut f, "k");
        press(&mut f, KeyCode::Tab, 1);
        typ(&mut f, "v");
        assert_eq!(f.handle_key(ctrl('s')), FormAction::Save);

        let d = f.draft();
        assert_eq!(d.kind, DraftKind::Login);
        assert_eq!(*d.name, "site");
        assert_eq!(*d.username, "me");
        assert_eq!(*d.password, "pw");
        assert_eq!(*d.totp, "otp");
        assert_eq!(*d.notes, "n\nm");
        assert_eq!(d.uris.len(), 1);
        assert_eq!(*d.uris[0].uri, "https://x");
        assert_eq!(d.uris[0].match_type, Some(UriMatchType::Exact));
        assert_eq!(d.fields.len(), 1);
        assert_eq!(d.fields[0].ty, FieldType::Text);
        assert_eq!(*d.fields[0].name, "k");
        assert_eq!(*d.fields[0].value, "v");
        assert_eq!(d.folder_id.as_deref(), Some("f1"));
    }

    #[test]
    fn test_note_draft_has_folder() {
        let mut f = Form::new(DraftKind::SecureNote, folders());
        let labels: Vec<_> = f.lines().into_iter().map(|l| l.label).collect();
        assert_eq!(labels, ["Name", "Folder", "Note", "add field"]);
        typ(&mut f, "n");
        press(&mut f, KeyCode::Tab, 1);
        press(&mut f, KeyCode::Left, 1);
        press(&mut f, KeyCode::Tab, 1);
        typ(&mut f, "body");
        let d = f.draft();
        assert_eq!(d.kind, DraftKind::SecureNote);
        assert_eq!(*d.notes, "body");
        assert_eq!(d.folder_id.as_deref(), Some("f1"));
    }

    #[test]
    fn test_starts_on_no_folder() {
        let f = Form::new(DraftKind::Login, folders());
        assert_eq!(f.focused_line(), 0);
        assert_eq!(f.lines()[0].label, "Name");
        assert_eq!(value(&f, "Folder"), "No folder");
        assert_eq!(f.draft().folder_id, None);
    }

    #[test]
    fn test_newline_only_in_note() {
        let mut f = Form::new(DraftKind::Login, folders());
        typ(&mut f, "a\nb");
        press(&mut f, KeyCode::Enter, 1);
        assert_eq!(*f.draft().name, "ab");
        goto(&mut f, "Note", 0);
        typ(&mut f, "a\nb");
        press(&mut f, KeyCode::Enter, 1);
        assert_eq!(*f.draft().notes, "a\nb\n");
        assert_eq!(value(&f, "Note"), "a\nb\n");
    }

    #[test]
    fn test_ctrl_d_removes_row() {
        let mut f = Form::new(DraftKind::Login, folders());
        assert_eq!(f.handle_key(ctrl('d')), FormAction::None);
        for s in ["a", "b"] {
            goto(&mut f, "add URI", 0);
            press(&mut f, KeyCode::Enter, 1);
            typ(&mut f, s);
        }
        goto(&mut f, "Match", 0);
        f.handle_key(ctrl('d'));
        assert!(f.is_dirty());
        let d = f.draft();
        assert_eq!(d.uris.len(), 1);
        assert_eq!(*d.uris[0].uri, "b");
        let line = &f.lines()[f.focused_line()];
        assert_eq!((line.label.as_str(), line.value.as_str()), ("URI", "b"));

        goto(&mut f, "add field", 0);
        press(&mut f, KeyCode::Enter, 1);
        typ(&mut f, "k");
        goto(&mut f, "Field type", 0);
        f.handle_key(ctrl('d'));
        assert!(f.draft().fields.is_empty());
        assert_eq!(f.lines()[f.focused_line()].label, "add field");
    }

    #[test]
    fn test_field_type_change_keeps_value() {
        let mut f = Form::new(DraftKind::SecureNote, folders());
        goto(&mut f, "add field", 0);
        press(&mut f, KeyCode::Enter, 1);
        press(&mut f, KeyCode::Tab, 1);
        typ(&mut f, "abc");
        goto(&mut f, "Field type", 0);
        press(&mut f, KeyCode::Right, 1);
        assert_eq!(f.draft().fields[0].ty, FieldType::Hidden);
        press(&mut f, KeyCode::Right, 1);
        assert_eq!(f.draft().fields[0].ty, FieldType::Boolean);
        assert_eq!(value(&f, "Field value"), "false");
        press(&mut f, KeyCode::Right, 1);
        assert_eq!(f.draft().fields[0].ty, FieldType::Text);
        assert_eq!(*f.draft().fields[0].value, "abc");

        press(&mut f, KeyCode::Left, 1);
        assert_eq!(f.draft().fields[0].ty, FieldType::Boolean);
        goto(&mut f, "Field value", 0);
        typ(&mut f, "x");
        assert_eq!(*f.draft().fields[0].value, "abc");
        press(&mut f, KeyCode::Char(' '), 1);
        assert_eq!(*f.draft().fields[0].value, "true");
        assert_eq!(value(&f, "Field value"), "true");
        press(&mut f, KeyCode::Left, 1);
        assert_eq!(*f.draft().fields[0].value, "false");
    }

    #[test]
    fn test_dirty_rules() {
        let fresh = || Form::new(DraftKind::Login, folders());
        let mut f = fresh();
        assert!(!f.is_dirty());
        // moving, revealing and Backspace on an empty row are not edits
        press(&mut f, KeyCode::Backspace, 1);
        press(&mut f, KeyCode::Tab, 3);
        press(&mut f, KeyCode::BackTab, 1);
        f.handle_key(ctrl('r'));
        assert!(!f.is_dirty());

        let edits: Vec<Box<dyn Fn(&mut Form)>> = vec![
            Box::new(|f| typ(f, "a")),
            Box::new(|f| {
                f.set_password(Zeroizing::new("pw".to_string()));
            }),
            Box::new(|f| {
                goto(f, "add URI", 0);
                press(f, KeyCode::Enter, 1);
            }),
            Box::new(|f| {
                goto(f, "add field", 0);
                press(f, KeyCode::Enter, 1);
            }),
            Box::new(|f| {
                goto(f, "Folder", 0);
                press(f, KeyCode::Right, 1);
            }),
        ];
        for edit in edits {
            let mut f = fresh();
            edit(&mut f);
            assert!(f.is_dirty());
        }

        // edits on an added row: Backspace, match type, field type,
        // Boolean value, removal
        let mut f = fresh();
        goto(&mut f, "add URI", 0);
        press(&mut f, KeyCode::Enter, 1);
        goto(&mut f, "add field", 0);
        press(&mut f, KeyCode::Enter, 1);
        typ(&mut f, "k");
        let mut base = f;
        let mut check = |label: &str, k: KeyEvent| {
            goto(&mut base, label, 0);
            base.dirty = false;
            base.handle_key(k);
            assert!(base.is_dirty(), "{label}");
        };
        check("Field name", key(KeyCode::Backspace));
        check("Match", key(KeyCode::Right));
        check("Field type", key(KeyCode::Left));
        check("Field value", key(KeyCode::Char(' ')));
        check("URI", ctrl('d'));
    }

    #[test]
    fn test_esc_confirm() {
        let mut f = Form::new(DraftKind::Login, folders());
        assert_eq!(f.handle_key(key(KeyCode::Esc)), FormAction::Close);

        let mut f = Form::new(DraftKind::Login, folders());
        typ(&mut f, "x");
        let ask = FormAction::Status(
            StatusKind::Warn,
            "discard? Esc again".to_string(),
        );
        assert_eq!(f.handle_key(key(KeyCode::Esc)), ask);
        assert_eq!(f.handle_key(key(KeyCode::Esc)), FormAction::Close);

        let mut f = Form::new(DraftKind::Login, folders());
        typ(&mut f, "x");
        assert_eq!(f.handle_key(key(KeyCode::Esc)), ask);
        typ(&mut f, "a");
        assert_eq!(*f.draft().name, "xa");
        assert_eq!(f.handle_key(key(KeyCode::Esc)), ask);
    }

    #[test]
    fn test_masked_lines() {
        let mut f = Form::new(DraftKind::Login, folders());
        goto(&mut f, "Password", 0);
        typ(&mut f, "pw");
        press(&mut f, KeyCode::Tab, 1);
        typ(&mut f, "otp");
        goto(&mut f, "Note", 0);
        typ(&mut f, "note");
        for ty_presses in [0, 1] {
            goto(&mut f, "add field", 0);
            press(&mut f, KeyCode::Enter, 1);
            press(&mut f, KeyCode::BackTab, 1);
            press(&mut f, KeyCode::Right, ty_presses);
            press(&mut f, KeyCode::Tab, 2);
            typ(&mut f, if ty_presses == 0 { "text" } else { "hid" });
        }
        let values = |f: &Form| {
            f.lines()
                .into_iter()
                .filter(|l| {
                    ["Password", "TOTP", "Note", "Field value"]
                        .contains(&l.label.as_str())
                })
                .map(|l| l.value.to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(values(&f), ["**", "***", "note", "text", "***"]);
        assert_eq!(f.handle_key(ctrl('r')), FormAction::None);
        assert_eq!(values(&f), ["pw", "otp", "note", "text", "hid"]);
        f.handle_key(ctrl('r'));
        goto(&mut f, "Field type", 1);
        press(&mut f, KeyCode::Left, 1);
        assert_eq!(values(&f), ["**", "***", "note", "text", "hid"]);
        // an empty masked row shows nothing
        let f = Form::new(DraftKind::Login, folders());
        assert_eq!(value(&f, "Password"), "");
    }

    #[test]
    fn test_lines_sanitised() {
        let mut f = Form::new(DraftKind::Login, folders());
        typ(&mut f, "a\u{1b}[2J\u{202e}b\tc");
        assert_eq!(value(&f, "Name"), "a\u{fffd}[2J\u{fffd}b c");
        assert_eq!(*f.draft().name, "a\u{1b}[2J\u{202e}b\tc");
        goto(&mut f, "Password", 0);
        assert_eq!(f.handle_key(ctrl('g')), FormAction::OpenGenerator);
        goto(&mut f, "Name", 0);
        assert_eq!(f.handle_key(ctrl('g')), FormAction::None);
        assert_eq!(f.handle_key(ctrl('c')), FormAction::None);
        assert_eq!(f.handle_key(ctrl('l')), FormAction::None);
    }
}
