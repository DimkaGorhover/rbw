// the new-item form: rows, focus, reveal, dirty flag and keys; no I/O.
// Ctrl+C, Ctrl+L and the lock poll belong to App: here they return None.
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use rbw::api::{FieldType, UriMatchType};
use zeroize::Zeroizing;

use super::app::StatusKind;
use super::edit::{self, Opts, Outcome};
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
    /// char index into `value` on the focused text row
    pub cursor: Option<usize>,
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

// sanitised for drawing; tab maps to a space, and single-line rows also map
// newline, like feed::one_line. Exact reserves: no unwiped reallocation.
fn shown(src: &str, multiline: bool) -> Zeroizing<String> {
    let mut clean = empty();
    crate::commands::strip_unprintable_into(src, &mut clean);
    let mut out = Zeroizing::new(String::with_capacity(clean.len()));
    out.extend(clean.chars().map(|c| {
        if c == '\t' || (c == '\n' && !multiline) {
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
    // byte offset into the focused row's text
    cursor: usize,
    reveal: bool,
    dirty: bool,
    pending_discard: bool,
    editing: bool,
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
            cursor: 0,
            reveal: false,
            dirty: false,
            pending_discard: false,
            editing: false,
        }
    }

    /// filled from `draft`, which the caller made sure `folders` holds
    /// the folder of; clean, on the name row
    pub fn edit(
        draft: &Draft,
        folders: Vec<(Option<String>, String)>,
    ) -> Self {
        let base = Self::new(draft.kind, folders);
        let folder = base
            .folders
            .iter()
            .position(|x| x.0 == draft.folder_id)
            .unwrap_or(base.folder);
        let mut f = Self {
            name: draft.name.clone(),
            username: draft.username.clone(),
            password: draft.password.clone(),
            totp: draft.totp.clone(),
            notes: draft.notes.clone(),
            uris: draft.uris.clone(),
            fields: draft.fields.clone(),
            folder,
            ..base
        };
        f.editing = true;
        f.set_focus(0);
        f
    }

    pub fn is_edit(&self) -> bool {
        self.editing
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
        let i = self.rows().iter().position(|r| *r == row).unwrap_or(0);
        self.set_focus(i);
    }

    // every focus change goes through here: cursor to the end of the row
    fn set_focus(&mut self, i: usize) {
        self.focus = i;
        let row = self.rows()[i];
        self.cursor = self.text_mut(row).map_or(0, |b| b.len());
    }

    fn is_masked(&self, row: Row) -> bool {
        let hidden = match row {
            Row::Password | Row::Totp => true,
            Row::FieldValue(i) => self.fields[i].ty == FieldType::Hidden,
            _ => false,
        } || (self.editing
            && match row {
                Row::Note => true,
                Row::FieldValue(i) => self.fields[i].ty != FieldType::Boolean,
                _ => false,
            });
        hidden && !self.reveal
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

    fn text(&self, row: Row) -> Option<&str> {
        match row {
            Row::Name => Some(&self.name),
            Row::Username => Some(&self.username),
            Row::Password => Some(&self.password),
            Row::Totp => Some(&self.totp),
            Row::Note => Some(&self.notes),
            Row::Uri(i) => Some(&self.uris[i].uri),
            Row::FieldName(i) => Some(&self.fields[i].name),
            Row::FieldValue(i) if self.fields[i].ty != FieldType::Boolean => {
                Some(&self.fields[i].value)
            }
            _ => None,
        }
    }

    fn toggle_bool(&mut self, i: usize) {
        let on = *self.fields[i].value == "true";
        self.fields[i].value = Zeroizing::new((!on).to_string());
    }

    // returns whether the row was edited
    fn edit_row(&mut self, row: Row, key: KeyEvent) -> bool {
        let right = key.code == KeyCode::Right;
        match (key.code, row) {
            (KeyCode::Enter, Row::AddUri) => {
                self.uris.push(DraftUri {
                    uri: empty(),
                    match_type: None,
                    origin: None,
                });
                self.focus_row(Row::Uri(self.uris.len() - 1));
            }
            (KeyCode::Enter, Row::AddField) => {
                self.fields.push(DraftField {
                    ty: FieldType::Text,
                    name: empty(),
                    value: empty(),
                    origin: None,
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
            _ => return false,
        }
        true
    }

    // Some(changed) when the line editor handled the key on a text row
    fn text_key(&mut self, row: Row, key: KeyEvent) -> Option<bool> {
        let masked = self.is_masked(row);
        let mut cur = self.cursor;
        let buf = self.text_mut(row)?;
        let out = if key.code == KeyCode::Enter && row == Row::Note {
            edit::insert(buf, &mut cur, '\n');
            Outcome::Changed
        } else {
            let opts = Opts {
                multiline: row == Row::Note,
                masked,
                home_end: true,
            };
            edit::apply(buf, &mut cur, key, opts)
        };
        self.cursor = cur;
        match out {
            Outcome::Changed => Some(true),
            Outcome::Moved => Some(false),
            Outcome::NotMine => None,
        }
    }

    fn remove(&mut self, row: Row) -> bool {
        match row {
            Row::Uri(i) | Row::Match(i) => {
                self.focus_row(Row::Uri(i));
                self.uris.remove(i);
                self.set_focus(self.focus);
            }
            Row::FieldType(i) | Row::FieldName(i) | Row::FieldValue(i) => {
                self.focus_row(Row::FieldType(i));
                self.fields.remove(i);
                self.set_focus(self.focus);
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
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        let edited = match key.code {
            KeyCode::Char('s') if ctrl => return FormAction::Save,
            KeyCode::Char('g') if ctrl && self.takes_generated(row) => {
                return FormAction::OpenGenerator
            }
            KeyCode::Char('r') if ctrl => {
                self.reveal = !self.reveal;
                false
            }
            KeyCode::Char('d') if ctrl => self.remove(row),
            KeyCode::Tab => {
                self.set_focus(cycle(self.focus, rows.len(), true));
                false
            }
            KeyCode::BackTab => {
                self.set_focus(cycle(self.focus, rows.len(), false));
                false
            }
            KeyCode::Up => {
                self.set_focus(self.focus.saturating_sub(1));
                false
            }
            KeyCode::Down => {
                self.set_focus((self.focus + 1).min(rows.len() - 1));
                false
            }
            _ => match self.text_key(row, key) {
                Some(changed) => changed,
                None if (ctrl || alt)
                    && matches!(key.code, KeyCode::Char(_)) =>
                {
                    false
                }
                None => self.edit_row(row, key),
            },
        };
        self.dirty |= edited;
        FormAction::None
    }

    pub fn cancel_discard(&mut self) {
        self.pending_discard = false;
    }

    /// A click on line `i` of `lines()` focuses it. Returns the key that
    /// then acts: Enter on an "add" row, Right on the focused choice.
    pub fn click(&mut self, i: usize) -> Option<KeyCode> {
        let row = *self.rows().get(i)?;
        let again = i == self.focus;
        self.set_focus(i);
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

    fn takes_generated(&self, row: Row) -> bool {
        match row {
            Row::Password => true,
            Row::FieldValue(i) => self.fields[i].ty == FieldType::Hidden,
            _ => false,
        }
    }

    /// a generated value replaces the focused password or Hidden value;
    /// any other row is left alone
    pub fn set_generated(&mut self, value: Zeroizing<String>) {
        let row = self.rows()[self.focus];
        if !self.takes_generated(row) {
            return;
        }
        self.cursor = value.len();
        if let Some(buf) = self.text_mut(row) {
            *buf = value;
            self.dirty = true;
        }
    }

    pub fn focus_name(&mut self) {
        self.set_focus(0);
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
                    Row::Note if self.is_masked(row) => {
                        let mut out = empty();
                        for (n, l) in self.notes.split('\n').enumerate() {
                            if n > 0 {
                                out.push('\n');
                            }
                            out.push_str(&stars(l));
                        }
                        ("Note", out)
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
                            _ if self.is_masked(row) => masked(&f.value),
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
                    cursor: self.text(row).filter(|_| i == self.focus).map(
                        |raw| {
                            let mut c = self.cursor;
                            edit::clamp(raw, &mut c);
                            raw[..c].chars().count()
                        },
                    ),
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
    fn shown_maps_tab() {
        assert_eq!(*shown("a\tb\nc", true), "a b\nc");
        assert_eq!(*shown("a\tb\nc", false), "a b c");
    }

    #[test]
    fn note_keeps_tab() {
        let mut f = Form::new(DraftKind::Login, folders());
        goto(&mut f, "Note", 0);
        typ(&mut f, "a\tb");
        assert_eq!(*f.draft().notes, "a\tb");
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
                goto(f, "Password", 0);
                f.set_generated(Zeroizing::new("pw".to_string()));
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

    fn km(code: KeyCode, m: KeyModifiers) -> KeyEvent {
        KeyEvent::new(code, m)
    }
    const ALT: KeyModifiers = KeyModifiers::ALT;
    const CTL: KeyModifiers = KeyModifiers::CONTROL;

    fn fresh() -> Form {
        Form::new(DraftKind::Login, folders())
    }

    #[test]
    fn cursor_insert_mid_field() {
        let mut f = fresh();
        typ(&mut f, "abd");
        press(&mut f, KeyCode::Left, 1);
        typ(&mut f, "c");
        assert_eq!(*f.draft().name, "abcd");
    }

    #[test]
    fn home_end_in_form() {
        let mut f = fresh();
        typ(&mut f, "abc");
        press(&mut f, KeyCode::Home, 1);
        typ(&mut f, "x");
        press(&mut f, KeyCode::End, 1);
        typ(&mut f, "y");
        assert_eq!(*f.draft().name, "xabcy");
    }

    #[test]
    fn focus_change_resets_cursor_to_end() {
        let mut f = fresh();
        typ(&mut f, "abc");
        press(&mut f, KeyCode::Left, 2);
        press(&mut f, KeyCode::Tab, 1);
        press(&mut f, KeyCode::BackTab, 1);
        typ(&mut f, "z");
        assert_eq!(*f.draft().name, "abcz");
        press(&mut f, KeyCode::Left, 2);
        f.click(0);
        typ(&mut f, "!");
        assert_eq!(*f.draft().name, "abcz!");
    }

    fn edit_draft() -> Draft {
        let z = |s: &str| Zeroizing::new(s.to_string());
        let fld = |ty, n: &str, v: &str, o| DraftField {
            ty,
            name: z(n),
            value: z(v),
            origin: Some(o),
        };
        Draft {
            kind: DraftKind::Login,
            name: z("site"),
            username: z("u"),
            password: z("p"),
            totp: z("t"),
            notes: z("n1\nn2"),
            uris: vec![
                DraftUri {
                    uri: z("https://a"),
                    match_type: None,
                    origin: Some(0),
                },
                DraftUri {
                    uri: z("https://b"),
                    match_type: Some(UriMatchType::Exact),
                    origin: Some(1),
                },
            ],
            fields: vec![
                fld(FieldType::Text, "t", "a\nb", 0),
                fld(FieldType::Boolean, "b", "yes", 1),
                fld(FieldType::Hidden, "h", "sec", 2),
            ],
            folder_id: Some("f1".to_string()),
        }
    }

    #[test]
    fn test_edit_prefilled_clean() {
        let f = Form::edit(&edit_draft(), folders());
        assert!(f.is_edit() && !f.is_dirty());
        assert!(!Form::new(DraftKind::Login, folders()).is_edit());
        assert_eq!(value(&f, "Name"), "site");
        assert_eq!(value(&f, "Folder"), "Work");
        assert_eq!(f.focused_line(), 0);
    }

    #[test]
    fn test_edit_round_trip() {
        let d = edit_draft();
        let o = Form::edit(&d, folders()).draft();
        assert_eq!(o.kind, d.kind);
        assert_eq!(o.folder_id, d.folder_id);
        for (a, b) in [
            (&o.name, &d.name),
            (&o.username, &d.username),
            (&o.password, &d.password),
            (&o.totp, &d.totp),
            (&o.notes, &d.notes),
        ] {
            assert_eq!(a.as_str(), b.as_str());
        }
        assert_eq!(o.uris.len(), d.uris.len());
        for (a, b) in o.uris.iter().zip(&d.uris) {
            assert_eq!(a.uri.as_str(), b.uri.as_str());
            assert!(a.match_type == b.match_type && a.origin == b.origin);
        }
        assert_eq!(o.fields.len(), d.fields.len());
        for (a, b) in o.fields.iter().zip(&d.fields) {
            assert_eq!(a.name.as_str(), b.name.as_str());
            assert_eq!(a.value.as_str(), b.value.as_str());
            assert!(a.ty == b.ty && a.origin == b.origin);
        }
    }

    #[test]
    fn test_edit_masks_note_and_text() {
        let mut f = Form::edit(&edit_draft(), folders());
        assert_eq!(value(&f, "Note"), "**\n**");
        assert_eq!(value(&f, "Field value"), "***");
        f.handle_key(ctrl('r'));
        assert_eq!(value(&f, "Note"), "n1\nn2");
        assert_eq!(value(&f, "Field value"), "a b");
        let n = Form::new(DraftKind::Login, folders());
        assert_eq!(value(&n, "Note"), "");
        let mut n = n;
        goto(&mut n, "Note", 0);
        typ(&mut n, "x");
        assert_eq!(value(&n, "Note"), "x");
    }

    #[test]
    fn test_edit_origins() {
        let mut f = Form::edit(&edit_draft(), folders());
        goto(&mut f, "Field type", 0);
        f.handle_key(ctrl('d'));
        goto(&mut f, "add field", 0);
        press(&mut f, KeyCode::Enter, 1);
        let o: Vec<_> = f.draft().fields.iter().map(|x| x.origin).collect();
        assert_eq!(o, [Some(1), Some(2), None]);
    }

    #[test]
    fn test_ctrl_g_hidden_field() {
        for mut f in [
            Form::edit(&edit_draft(), folders()),
            Form::new(DraftKind::Login, folders()),
        ] {
            if !f.is_edit() {
                goto(&mut f, "add field", 0);
                press(&mut f, KeyCode::Enter, 1);
                // cycle the new field's type to Hidden
                goto(&mut f, "Field type", 0);
                press(&mut f, KeyCode::Right, 1);
            }
            let hidden = f
                .draft()
                .fields
                .iter()
                .position(|x| x.ty == FieldType::Hidden)
                .unwrap();
            goto(&mut f, "Field value", hidden);
            assert_eq!(f.handle_key(ctrl('g')), FormAction::OpenGenerator);
            f.set_generated(Zeroizing::new("gen".to_string()));
            assert!(f.is_dirty());
            assert_eq!(*f.draft().fields[hidden].value, "gen");
            typ(&mut f, "!");
            assert_eq!(*f.draft().fields[hidden].value, "gen!");
        }
        let mut f = Form::edit(&edit_draft(), folders());
        goto(&mut f, "Field value", 0);
        assert_eq!(f.handle_key(ctrl('g')), FormAction::None);
        f.set_generated(Zeroizing::new("x".to_string()));
        assert!(!f.is_dirty());
        assert_eq!(*f.draft().fields[0].value, "a\nb");
    }

    #[test]
    fn shorter_generated_password_then_type() {
        let mut f = fresh();
        goto(&mut f, "Password", 0);
        typ(&mut f, "longpassword");
        press(&mut f, KeyCode::Left, 2);
        f.set_generated(Zeroizing::new("ab".to_string()));
        typ(&mut f, "c");
        assert_eq!(*f.draft().password, "abc");
    }

    #[test]
    fn note_lines() {
        let mut f = fresh();
        goto(&mut f, "Note", 0);
        typ(&mut f, "one");
        press(&mut f, KeyCode::Enter, 1);
        typ(&mut f, "two");
        f.handle_key(ctrl('a'));
        typ(&mut f, ">");
        assert_eq!(*f.draft().notes, "one\n>two");
        f.handle_key(ctrl('u'));
        assert_eq!(*f.draft().notes, "one\ntwo");
    }

    #[test]
    fn ctrl_u_first_note_line_only() {
        let mut f = fresh();
        goto(&mut f, "Note", 0);
        typ(&mut f, "one");
        press(&mut f, KeyCode::Enter, 1);
        typ(&mut f, "two");
        press(&mut f, KeyCode::Left, 3);
        press(&mut f, KeyCode::Left, 1); // end of "one"
        typ(&mut f, "!");
        f.handle_key(ctrl('u'));
        assert_eq!(*f.draft().notes, "\ntwo");
    }

    #[test]
    fn enter_mid_note() {
        let mut f = fresh();
        goto(&mut f, "Note", 0);
        typ(&mut f, "onetwo");
        press(&mut f, KeyCode::Left, 3);
        press(&mut f, KeyCode::Enter, 1);
        assert_eq!(*f.draft().notes, "one\ntwo");
    }

    #[test]
    fn alt_enter_in_note_inserts_newline() {
        let mut f = fresh();
        goto(&mut f, "Note", 0);
        typ(&mut f, "a");
        f.handle_key(km(KeyCode::Enter, ALT));
        typ(&mut f, "b");
        assert_eq!(*f.draft().notes, "a\nb");
    }

    #[test]
    fn newline_dropped_on_name() {
        let mut f = fresh();
        typ(&mut f, "ab");
        let mut g = fresh();
        g.handle_key(key(KeyCode::Char('\n')));
        assert_eq!(*g.draft().name, "");
        assert!(!g.is_dirty());
        f.handle_key(key(KeyCode::Char('\n')));
        assert_eq!(*f.draft().name, "ab");
    }

    #[test]
    fn masked_word_keys() {
        let mut f = fresh();
        goto(&mut f, "Password", 0);
        typ(&mut f, "ab.cd");
        f.handle_key(km(KeyCode::Backspace, ALT));
        assert_eq!(*f.draft().password, "");
        typ(&mut f, "ab.cd");
        f.handle_key(ctrl('r'));
        f.handle_key(km(KeyCode::Backspace, ALT));
        assert_eq!(*f.draft().password, "ab.");
    }

    #[test]
    fn masked_one_word() {
        let mut f = fresh();
        goto(&mut f, "Password", 0);
        typ(&mut f, "ab.cd");
        f.handle_key(km(KeyCode::Home, KeyModifiers::NONE));
        f.handle_key(km(KeyCode::Right, ALT));
        typ(&mut f, "X");
        assert_eq!(*f.draft().password, "ab.cdX");
        f.handle_key(km(KeyCode::Left, ALT));
        f.handle_key(km(KeyCode::Char('d'), ALT));
        assert_eq!(*f.draft().password, "");
        typ(&mut f, "ab.cd");
        f.handle_key(km(KeyCode::Home, KeyModifiers::NONE));
        f.handle_key(km(KeyCode::Char('d'), ALT));
        assert_eq!(*f.draft().password, "");
    }

    #[test]
    fn choice_rows_unchanged() {
        let mut f = fresh();
        goto(&mut f, "Folder", 0);
        assert_eq!(value(&f, "Folder"), "No folder");
        f.handle_key(key(KeyCode::Right));
        assert_eq!(value(&f, "Folder"), "Work");
        f.handle_key(km(KeyCode::Right, ALT));
        assert_eq!(value(&f, "Folder"), "No folder");
        f.handle_key(km(KeyCode::Left, CTL));
        assert_eq!(value(&f, "Folder"), "Work");
        f.handle_key(key(KeyCode::Home));
        f.handle_key(key(KeyCode::Delete));
        f.handle_key(ctrl('k'));
        f.handle_key(km(KeyCode::Char('x'), ALT));
        assert_eq!(value(&f, "Folder"), "Work");
        goto(&mut f, "Name", 0);
        typ(&mut f, "n");
        f.handle_key(km(KeyCode::Char('x'), ALT));
        assert_eq!(*f.draft().name, "n");
    }

    #[test]
    fn moves_not_dirty() {
        let mut f = fresh();
        f.handle_key(key(KeyCode::Left));
        f.handle_key(key(KeyCode::Home));
        f.handle_key(ctrl('a'));
        assert_eq!(f.handle_key(key(KeyCode::Esc)), FormAction::Close);
    }

    #[test]
    fn ctrl_alt_ignored() {
        let both = KeyModifiers::CONTROL | KeyModifiers::ALT;
        let mut f = fresh();
        typ(&mut f, "abc");
        f.handle_key(km(KeyCode::Backspace, both));
        f.handle_key(km(KeyCode::Char('h'), both));
        assert_eq!(*f.draft().name, "abc");
        let mut g = fresh();
        g.handle_key(km(KeyCode::Backspace, both));
        g.handle_key(km(KeyCode::Char('h'), both));
        assert_eq!(*g.draft().name, "");
        assert!(!g.is_dirty());
    }

    #[test]
    fn add_uri_cursor() {
        let mut f = fresh();
        goto(&mut f, "add URI", 0);
        press(&mut f, KeyCode::Enter, 1);
        typ(&mut f, "x");
        assert_eq!(*f.draft().uris[0].uri, "x");
    }

    #[test]
    fn remove_uri_cursor_at_end() {
        let mut f = fresh();
        for u in ["a.com", "longer.example"] {
            goto(&mut f, "add URI", 0);
            press(&mut f, KeyCode::Enter, 1);
            typ(&mut f, u);
        }
        goto(&mut f, "URI", 0);
        f.handle_key(ctrl('d'));
        typ(&mut f, "z");
        let d = f.draft();
        assert_eq!(d.uris.len(), 1);
        assert_eq!(*d.uris[0].uri, "longer.examplez");
    }

    #[test]
    fn formline_cursor() {
        let mut f = fresh();
        typ(&mut f, "héllo");
        press(&mut f, KeyCode::Left, 2);
        let lines = f.lines();
        assert_eq!(lines[0].cursor, Some(3));
        assert!(lines[1..].iter().all(|l| l.cursor.is_none()));
    }
}
