use ratatui::crossterm::event::{
    KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::layout::{Position, Rect};
use rbw::protocol::{DecryptItem, MASTER_PASSWORD_REQUIRED};
use zeroize::Zeroizing;

use super::edit::{self, Opts};
use super::feed::{self, Field, FieldValue, Kind, ListEntry};
use super::form::{Form, FormAction};
use super::generator::{GenAction, Generator};
use super::query;
use super::sidebar::{self, View};
use super::sort;

/// Everything the TUI asks of the agent and the terminal. `prompt: false`
/// never opens pinentry: what needs the master password fails with
/// "master password required" (per item in `decrypt_many`).
pub trait Backend {
    fn decrypt_many(
        &self,
        items: Vec<DecryptItem>,
        prompt: bool,
    ) -> anyhow::Result<Vec<Result<String, String>>>;
    fn copy(&self, item: DecryptItem, prompt: bool) -> anyhow::Result<()>;
    /// for non-secret values (username, URI)
    fn copy_text(&self, text: &str) -> anyhow::Result<()>;
    fn totp(
        &self,
        item: DecryptItem,
        prompt: bool,
    ) -> anyhow::Result<(String, u64)>;
    fn copy_totp(
        &self,
        item: DecryptItem,
        prompt: bool,
    ) -> anyhow::Result<()>;
    fn is_locked(&self) -> bool;
    /// leave the alternate screen and raw mode, so pinentry can run
    fn suspend(&self) -> anyhow::Result<()>;
    fn resume(&self) -> anyhow::Result<()>;
    fn unlock(&self) -> anyhow::Result<()>;
    fn sync(&self) -> anyhow::Result<()>;
    fn lock(&self) -> anyhow::Result<()>;
    fn open_url(&self, url: &str) -> anyhow::Result<()>;
    fn reload(&self) -> anyhow::Result<rbw::db::Db>;
    /// starts the background folder download
    fn prefetch_folders(&self);
    /// when the db file last changed
    fn db_mtime(&self) -> Option<std::time::SystemTime>;
    fn record_usage(&self, id: &str);
    /// drop keys typed during a blocking call, so a queued Ctrl+S
    /// can't post the item again
    fn flush_input(&self);
    /// never prompts and never syncs; `Err` means nothing was created,
    /// unless it is a `MayExist`
    fn create(
        &self,
        draft: &crate::draft::Draft,
    ) -> anyhow::Result<crate::draft::Created>;
    /// fetches and decrypts an item for the edit form; never unlocks and
    /// never syncs
    fn edit_open(
        &self,
        id: &str,
        prompt: bool,
    ) -> anyhow::Result<crate::draft::Opened>;
    /// `old` and `new` onto `cipher`, the JSON fetched on open; never
    /// prompts and never syncs
    fn update(
        &self,
        id: &str,
        cipher: &serde_json::Value,
        old: &crate::draft::Draft,
        new: &crate::draft::Draft,
    ) -> anyhow::Result<crate::draft::Updated>;
    /// `(id, decrypted name)` of every folder; the flag is true for a list
    /// from an earlier download
    fn folders(&self) -> anyhow::Result<(Vec<(String, String)>, bool)>;
    fn generator(&self) -> anyhow::Result<rbw::pwgen::Options>;
    fn save_generator(
        &self,
        opts: &rbw::pwgen::Options,
    ) -> anyhow::Result<()>;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Focus {
    Search,
    List,
    Details,
    Sidebar,
}

/// where the last frame drew what, for the mouse; inner rects
#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct Hits {
    pub search: Rect,
    pub sidebar: Rect,
    pub list: Rect,
    pub details: Rect,
    /// the same panes' outer areas, border included, for border clicks
    pub search_area: Rect,
    pub sidebar_area: Rect,
    pub list_area: Rect,
    pub details_area: Rect,
    /// (first screen row, rows on screen, index into `App::details`),
    /// clipped to `details`; fields off screen are absent
    pub fields: Vec<(u16, u16, usize)>,
    /// the open popup's body, and its rows as `fields`, indexed by choice,
    /// form line or generator row
    pub popup_area: Rect,
    pub popup: Vec<(u16, u16, usize)>,
}

const FOCUS_ORDER: [Focus; 4] =
    [Focus::Search, Focus::List, Focus::Details, Focus::Sidebar];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    Continue,
    Quit,
}

const PAGE: usize = 10;
// a page of the details pane
const PAGE_ROWS: u16 = 10;
// how often `tick` asks whether the agent locked while secrets are shown
const LOCK_CHECK: std::time::Duration = std::time::Duration::from_secs(2);
/// What a status message reports; picks its icon and colour.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StatusKind {
    Ok,
    Warn,
    Err,
}

const NO_CLIPBOARD: &str = "built without clipboard support";
// a second left press on the same cell within this is a double click
const DOUBLE_CLICK: std::time::Duration =
    std::time::Duration::from_millis(400);

/// the mouse events the TUI acts on; `run_with` drops the rest
pub fn counted(m: MouseEvent) -> bool {
    matches!(
        m.kind,
        MouseEventKind::Down(MouseButton::Left | MouseButton::Right)
            | MouseEventKind::ScrollUp
            | MouseEventKind::ScrollDown
    )
}

const CHOICES: [crate::draft::DraftKind; 2] = [
    crate::draft::DraftKind::Login,
    crate::draft::DraftKind::SecureNote,
];

/// what Ctrl+N opens over the panes
pub enum Popup {
    /// the type chooser; `folders` and their warning are snapshotted for the
    /// form
    Chooser {
        selected: usize,
        folders: Vec<(Option<String>, String)>,
        warning: Option<(StatusKind, String)>,
    },
    Form {
        form: Box<Form>,
        generator: Option<Generator>,
        /// set when the form edits an existing item
        edit: Option<Box<EditCtx>>,
    },
}

/// what an edit form keeps until it closes: every save starts from
/// `opened`, never from a modified copy
pub struct EditCtx {
    pub id: String,
    pub opened: crate::draft::Opened,
}

pub struct App {
    pub entries: Vec<ListEntry>,
    /// indices into `entries`: the current view, filtered by the query
    pub visible: Vec<usize>,
    /// index into `visible`
    pub selected: usize,
    pub query: Zeroizing<String>,
    /// byte offset into `query`
    pub query_cursor: usize,
    pub view: View,
    pub focus: Focus,
    /// the selected entry's fields
    pub details: Vec<Field>,
    pub field_cursor: usize,
    /// rows scrolled into a cursor field taller than the details pane;
    /// `draw` caps it at the field's end
    pub details_scroll: std::cell::Cell<u16>,
    /// one value per `FieldValue::Secret` in `details`, in order
    pub revealed: Option<Vec<Zeroizing<String>>>,
    /// code, its remaining seconds, and when it was fetched
    pub totp: Option<(String, u64, std::time::SystemTime)>,
    /// `tick` fetches no TOTP until the next ^R/^T or selection change
    pub totp_paused: bool,
    pub status: Option<(StatusKind, String)>,
    pub help: bool,
    pub clipboard: bool,
    pub icons: rbw::config::TuiIcons,
    pub sort: rbw::config::TuiSort,
    pub hits: std::cell::RefCell<Hits>,
    /// the list's first visible row, kept across frames
    pub list_offset: std::cell::Cell<usize>,
    pub sidebar_offset: std::cell::Cell<usize>,
    pub popup: Option<Popup>,
    /// a dirty form asked "quit and discard?"
    quit_pending: bool,
    /// when `tick` last asked the agent whether it is locked
    lock_checked: std::time::Instant,
    /// a left click that hit a row, view or field: when, and its cell
    last_click: Option<(std::time::Instant, u16, u16)>,
    db: rbw::db::Db,
    usage: rbw::usage::Usage,
    stale: bool,
    /// the db mtime as of the last successful reload (or the loop's last look)
    pub seen_mtime: Option<std::time::SystemTime>,
    // the user cancelled an unlock from `on_select` or `reload`; they do
    // not prompt again until an unlock succeeds
    unlock_declined: bool,
    // set by a reload; the download starts after the key is handled, since
    // it and the key's own request would spend the same one-time refresh token
    folders_due: bool,
}

// what a lock or a failed unlock says when it drops `form`
fn discarded(form: &Form) -> &'static str {
    if form.is_edit() {
        "vault locked: edit discarded"
    } else {
        "vault locked: new item discarded"
    }
}

fn needs_prompt(e: &anyhow::Error) -> bool {
    format!("{e:#}").contains(MASTER_PASSWORD_REQUIRED)
}

// a batch with any item that needs the master password fails as a whole,
// so that `ask` asks again with a prompt
fn decrypt_with(
    b: &dyn Backend,
    prompt: bool,
) -> impl Fn(Vec<DecryptItem>) -> anyhow::Result<Vec<Result<String, String>>> + '_
{
    move |items| {
        let out = b.decrypt_many(items, prompt)?;
        anyhow::ensure!(
            !out.iter().any(|r| r
                .as_ref()
                .is_err_and(|e| e.contains(MASTER_PASSWORD_REQUIRED))),
            MASTER_PASSWORD_REQUIRED
        );
        Ok(out)
    }
}

// `f` with the terminal handed back for pinentry; the outer error is the
// terminal's
fn suspended<T>(
    b: &dyn Backend,
    f: &dyn Fn() -> anyhow::Result<T>,
) -> anyhow::Result<anyhow::Result<T>> {
    b.suspend()?;
    let res = f();
    b.resume()?;
    Ok(res)
}

// `f(prompt)`: without a prompt first, then suspended with one if the
// agent needs the master password
fn ask<T>(
    b: &dyn Backend,
    f: &dyn Fn(bool) -> anyhow::Result<T>,
) -> anyhow::Result<anyhow::Result<T>> {
    match f(false) {
        Err(e) if needs_prompt(&e) => suspended(b, &|| f(true)),
        res => Ok(res),
    }
}

// `f`, unlocking a locked agent once and retrying, unless the user
// declined an unlock before; sets `declined` when the unlock fails or the
// retry still finds the agent locked
fn unlock_retry<T>(
    b: &dyn Backend,
    declined: &mut bool,
    f: &dyn Fn() -> anyhow::Result<anyhow::Result<T>>,
) -> anyhow::Result<anyhow::Result<T>> {
    let res = f()?;
    if res.is_ok() {
        *declined = false;
    }
    if res.is_ok() || *declined || !b.is_locked() {
        return Ok(res);
    }
    if let Err(e) = suspended(b, &|| b.unlock())? {
        *declined = true;
        return Ok(Err(e));
    }
    let res = f()?;
    *declined = res.is_err() && b.is_locked();
    Ok(res)
}

// the new cursor for a movement key in a pane of `len` rows
fn step(cur: usize, len: usize, code: KeyCode) -> Option<usize> {
    let last = len.checked_sub(1)?;
    let next = match code {
        KeyCode::Up => cur.saturating_sub(1),
        KeyCode::Down => cur.saturating_add(1),
        KeyCode::PageUp => cur.saturating_sub(PAGE),
        KeyCode::PageDown => cur.saturating_add(PAGE),
        KeyCode::Home => 0,
        KeyCode::End => last,
        _ => return None,
    };
    Some(next.min(last))
}

impl App {
    pub fn new(
        db: rbw::db::Db,
        usage: rbw::usage::Usage,
        sort: rbw::config::TuiSort,
        b: &dyn Backend,
    ) -> anyhow::Result<Self> {
        let mut entries =
            ask(b, &|p| feed::entries(&db, &decrypt_with(b, p)))??;
        sort::sort(&mut entries, sort, &usage);
        let mut app = Self {
            entries,
            visible: vec![],
            selected: 0,
            query: Zeroizing::new(String::new()),
            query_cursor: 0,
            view: View::All,
            focus: Focus::Search,
            details: vec![],
            field_cursor: 0,
            details_scroll: std::cell::Cell::new(0),
            revealed: None,
            totp: None,
            totp_paused: false,
            status: None,
            help: false,
            clipboard: cfg!(feature = "clipboard"),
            icons: rbw::config::TuiIcons::default(),
            sort,
            hits: std::cell::RefCell::default(),
            list_offset: std::cell::Cell::new(0),
            sidebar_offset: std::cell::Cell::new(0),
            popup: None,
            quit_pending: false,
            lock_checked: std::time::Instant::now(),
            last_click: None,
            db,
            usage,
            stale: false,
            seen_mtime: None,
            unlock_declined: false,
            folders_due: false,
        };
        app.refilter(b)?;
        Ok(app)
    }

    pub fn mark_stale(&mut self) {
        self.stale = true;
    }

    /// Reads the db again, keeping the query and the selected entry.
    pub fn reload(&mut self, b: &dyn Backend) -> anyhow::Result<()> {
        let id = self.current().map(|e| e.id.clone());
        let cursor = self.cursor_field();
        // read first: a write that lands during the reload stays visible
        let mtime = b.db_mtime();
        let (db, mut entries) =
            unlock_retry(b, &mut self.unlock_declined, &|| {
                let db = match b.reload() {
                    Ok(db) => db,
                    Err(e) => return Ok(Err(e)),
                };
                let entries =
                    ask(b, &|p| feed::entries(&db, &decrypt_with(b, p)))?;
                Ok(entries.map(|e| (db, e)))
            })??;
        #[cfg(not(test))]
        let usage = rbw::usage::Usage::load();
        #[cfg(test)]
        let usage = rbw::usage::Usage::default();
        sort::sort(&mut entries, self.sort, &usage);
        (self.db, self.usage, self.entries) = (db, usage, entries);
        self.seen_mtime = mtime;
        self.filter();
        self.selected = id
            .clone()
            .and_then(|id| {
                self.visible.iter().position(|&i| self.entries[i].id == id)
            })
            .unwrap_or(0);
        self.folders_due = true;
        self.on_select(b)?;
        // on_select resets the cursor: put it back on the field the user saw
        if let (true, Some((label, n, _))) =
            (self.current().map(|e| &e.id) == id.as_ref(), cursor)
        {
            // the same occurrence of the label, wherever it moved to
            if let Some(i) = self
                .details
                .iter()
                .enumerate()
                .filter(|(_, f)| f.label == label)
                .nth(n)
                .map(|(i, _)| i)
            {
                self.field_cursor = i;
            }
        }
        Ok(())
    }

    /// The label under `field_cursor`, how many fields before it have the
    /// same label, and how many fields have it (a changed count means the
    /// occurrence may have shifted).
    fn cursor_field(&self) -> Option<(String, usize, usize)> {
        let label = &self.details.get(self.field_cursor)?.label;
        let n = self.details[..self.field_cursor]
            .iter()
            .filter(|f| &f.label == label)
            .count();
        let all = self.details.iter().filter(|f| &f.label == label).count();
        Some((label.clone(), n, all))
    }

    /// Whether the selection or the field under the cursor is no longer
    /// the given one.
    fn moved(
        &self,
        id: Option<&String>,
        field: Option<&(String, usize, usize)>,
    ) -> bool {
        self.current().map(|e| &e.id) != id
            || field.is_some_and(|f| Some(f) != self.cursor_field().as_ref())
    }

    fn sync_reload(&mut self, b: &dyn Backend) -> Result<(), String> {
        b.sync().map_err(|e| format!("sync failed: {e:#}"))?;
        self.reload(b).map_err(|e| format!("reload failed: {e:#}"))
    }

    /// `Err` only when the TUI must end: the terminal failed, or the agent
    /// is still locked after an unlock.
    pub fn handle_key(
        &mut self,
        key: KeyEvent,
        b: &dyn Backend,
    ) -> anyhow::Result<Outcome> {
        let shown = self.revealed.is_some();
        let id = self.current().map(|e| e.id.clone());
        let field = (self.focus == Focus::Details)
            .then(|| self.cursor_field())
            .flatten();
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        // leaving never waits on a reload (it can prompt for the unlock);
        // `stale` stays set for the next key
        let leaving =
            self.quits(&key) || (ctrl && key.code == KeyCode::Char('l'));
        if leaving {
            self.status = None;
        } else {
            self.begin_input(b);
        }
        self.last_click = None;
        // a reload moved what the user aimed at: the key is dropped; checked
        // even when the reload failed, as a late error can already have
        // replaced the list
        if !self.help
            && self.popup.is_none()
            && self.moved(id.as_ref(), field.as_ref())
        {
            self.status.get_or_insert_with(|| {
                (
                    StatusKind::Warn,
                    "the vault changed, press again".to_string(),
                )
            });
            return Ok(Outcome::Continue);
        }
        // the help hides the panes: only closing it (or ^C) acts
        if self.help {
            match key.code {
                _ if self.quits(&key) => return Ok(self.quit()),
                KeyCode::Esc | KeyCode::F(1) => self.help = false,
                _ => {}
            }
            return Ok(Outcome::Continue);
        }
        if self.popup.is_some() {
            return self.popup_key(key, b);
        }
        match key.code {
            _ if self.quits(&key) => return Ok(self.quit()),
            KeyCode::Char('l') if ctrl => return Ok(self.lock(b)),
            KeyCode::F(2) => self.open_edit(b)?,
            KeyCode::F(3) => self.cycle_sort(),
            KeyCode::Char('n') if ctrl => {
                let folders = self.folder_choices(b);
                // not a failed reload's error, which may be there instead
                let warning = self
                    .status
                    .clone()
                    .filter(|(_, s)| s.starts_with("folders: "));
                self.popup = Some(Popup::Chooser {
                    selected: 0,
                    folders,
                    warning,
                });
            }
            KeyCode::Char('p') if ctrl => {
                let value = self.current().and_then(|e| {
                    feed::password_item(&self.db, &e.id).map(|i| {
                        ("password".to_string(), FieldValue::Secret(i))
                    })
                });
                self.copy(b, value, "no password")?;
            }
            KeyCode::Char('y') if ctrl => {
                self.retry_declined(b)?;
                // custom fields are secrets: a plain one is the built-in
                let value = self
                    .details
                    .iter()
                    .find(|f| {
                        f.label == "Username"
                            && matches!(f.value, FieldValue::Plain(_))
                    })
                    .map(|f| ("username".to_string(), f.value.clone()));
                self.copy(b, value, "no username")?;
            }
            KeyCode::Char('t') if ctrl => self.copy_totp(b)?,
            // a stale reload above may have hidden them already: hide
            // stays hide
            KeyCode::Char('r') if ctrl && shown => {
                self.drop_secrets();
                self.totp_paused = self.reprompt();
            }
            KeyCode::Char('r') if ctrl => self.reveal(b)?,
            KeyCode::Char('o') if ctrl => self.open(b)?,
            KeyCode::Char('s') if ctrl => {
                if self.act(b, false, &|_| b.sync())?.is_some() {
                    let reloaded = self.reload(b);
                    // keys typed during the sync were aimed at the old list
                    let moved = self.moved(id.as_ref(), field.as_ref());
                    if moved {
                        b.flush_input();
                    }
                    match reloaded {
                        Ok(()) if moved && id.is_some() => {
                            self.status = Some((
                                StatusKind::Warn,
                                "the vault changed, press again".to_string(),
                            ));
                        }
                        Ok(()) => {
                            self.status =
                                Some((StatusKind::Ok, "synced".to_string()));
                        }
                        Err(e) => self.fail(&e),
                    }
                }
            }
            _ => match edit::apply(
                &mut self.query,
                &mut self.query_cursor,
                key,
                Opts::default(),
            ) {
                edit::Outcome::Changed => self.refilter(b)?,
                edit::Outcome::Moved => {}
                edit::Outcome::NotMine => return self.other_key(key, b),
            },
        }
        Ok(Outcome::Continue)
    }

    /// Ctrl+C anywhere, or a bare Esc with nothing left to close or clear
    /// (Ctrl+L and the popup's discard confirmation are separate rules).
    fn quits(&self, key: &KeyEvent) -> bool {
        match key.code {
            KeyCode::Char('c')
                if key.modifiers.contains(KeyModifiers::CONTROL) =>
            {
                true
            }
            KeyCode::Esc => {
                !self.help && self.popup.is_none() && self.query.is_empty()
            }
            _ => false,
        }
    }

    fn other_key(
        &mut self,
        key: KeyEvent,
        b: &dyn Backend,
    ) -> anyhow::Result<Outcome> {
        match key.code {
            KeyCode::Esc => {
                self.query.clear();
                self.query_cursor = 0;
                self.refilter(b)?;
            }
            KeyCode::F(1) => self.help = true,
            KeyCode::Tab => self.cycle_focus(1),
            KeyCode::BackTab => self.cycle_focus(FOCUS_ORDER.len() - 1),
            KeyCode::Enter => self.enter(b)?,
            code => self.move_cursor(code, b)?,
        }
        Ok(Outcome::Continue)
    }

    /// A click, double click or wheel in the pane under the pointer, hit
    /// tested against the last frame. `Err` as for `handle_key`.
    pub fn handle_mouse(
        &mut self,
        event: MouseEvent,
        b: &dyn Backend,
    ) -> anyhow::Result<Outcome> {
        if !counted(event) {
            return Ok(Outcome::Continue);
        }
        // the press's time: the reload and `on_select` may wait for pinentry
        let now = std::time::Instant::now();
        let reloaded = self.begin_input(b);
        self.quit_pending = false;
        if let Some(Popup::Form { form, .. }) = &mut self.popup {
            form.cancel_discard();
        }
        let last = self.last_click.take();
        let pos = Position::new(event.column, event.row);
        let left = event.kind == MouseEventKind::Down(MouseButton::Left);
        let wheel = matches!(
            event.kind,
            MouseEventKind::ScrollUp | MouseEventKind::ScrollDown
        );
        if self.help {
            // a press closes the help; the wheel does nothing
            if !wheel {
                self.help = false;
            }
            return Ok(Outcome::Continue);
        }
        // the hit map is of the frame before the reload
        if reloaded {
            return Ok(Outcome::Continue);
        }
        if self.popup.is_some() {
            return self.popup_mouse(event.kind, pos, b);
        }
        // acts on what the first click selected: the pane may have moved
        if left
            && last.is_some_and(|(at, cx, cy)| {
                (cx, cy) == (pos.x, pos.y)
                    && now.saturating_duration_since(at) < DOUBLE_CLICK
            })
        {
            self.enter(b)?;
            return Ok(Outcome::Continue);
        }
        let hits = self.hits.borrow().clone();
        let Some((focus, inner)) = [
            (Focus::Search, hits.search, hits.search_area),
            (Focus::Sidebar, hits.sidebar, hits.sidebar_area),
            (Focus::List, hits.list, hits.list_area),
            (Focus::Details, hits.details, hits.details_area),
        ]
        .into_iter()
        .find(|(_, _, area)| area.contains(pos))
        .map(|(f, inner, _)| (f, inner)) else {
            return Ok(Outcome::Continue);
        };
        // checked first: on a tiny terminal `inner` is empty
        let row = inner.contains(pos).then(|| usize::from(pos.y - inner.y));
        if wheel {
            if focus != Focus::Search && row.is_some() {
                self.focus = focus;
                let code = if event.kind == MouseEventKind::ScrollUp {
                    KeyCode::Up
                } else {
                    KeyCode::Down
                };
                self.move_cursor(code, b)?;
            }
            return Ok(Outcome::Continue);
        }
        self.focus = focus;
        let hit = match (focus, row) {
            (Focus::Sidebar, Some(n)) => {
                match sidebar::views(&self.entries)
                    .into_iter()
                    .nth(self.sidebar_offset.get() + n)
                {
                    Some((view, _, _)) => {
                        if view != self.view {
                            self.view = view;
                            self.refilter(b)?;
                        }
                        true
                    }
                    None => false,
                }
            }
            (Focus::List, Some(n)) => {
                let i = self.list_offset.get() + n;
                if i < self.visible.len() && i != self.selected {
                    self.selected = i;
                    self.on_select(b)?;
                }
                i < self.visible.len()
            }
            (Focus::Details, Some(_)) => {
                match hits.fields.iter().find(|&&(first, n, _)| {
                    (first..first.saturating_add(n)).contains(&pos.y)
                }) {
                    Some(&(_, _, i)) => {
                        self.field_cursor = i;
                        self.details_scroll.set(0);
                        true
                    }
                    None => false,
                }
            }
            _ => false,
        };
        // never on a border, blank space or the search box: Enter copies
        if hit {
            if left {
                self.last_click = Some((now, pos.x, pos.y));
            } else {
                self.enter(b)?;
            }
        }
        Ok(Outcome::Continue)
    }

    // clears the status and retries a stale reload; true only when the
    // reload ran and succeeded
    fn begin_input(&mut self, b: &dyn Backend) -> bool {
        self.status = None;
        if !self.stale {
            return false;
        }
        self.stale = false;
        match self.reload(b) {
            Ok(()) => true,
            Err(e) => {
                // tried again on the next input
                self.stale = true;
                self.fail(&e);
                false
            }
        }
    }

    /// Drops shown secrets and an open form once the agent has locked,
    /// and keeps the live TOTP code fresh; never suspends, unlocks or
    /// prompts.
    pub fn tick(&mut self, b: &dyn Backend) {
        self.start_folders_if_due(b);
        let form_open = match &self.popup {
            Some(Popup::Form { form, .. }) => Some(discarded(form)),
            _ => None,
        };
        // `CheckLock` does not restart the agent's lock timer
        if (self.revealed.is_some()
            || self.totp.is_some()
            || form_open.is_some())
            && self.lock_checked.elapsed() >= LOCK_CHECK
        {
            self.lock_checked = std::time::Instant::now();
            if b.is_locked() {
                self.drop_secrets();
                self.totp_paused = true;
                self.status = Some((
                    StatusKind::Warn,
                    if let Some(msg) = form_open {
                        self.popup = None;
                        msg.to_string()
                    } else {
                        "vault locked: secrets hidden".to_string()
                    },
                ));
            }
        }
        if self.totp_paused {
            return;
        }
        let Some(e) = self.current() else { return };
        if e.kind != Kind::Login || !e.has_totp {
            return;
        }
        if let Some((_, remaining, at)) = &self.totp {
            if at
                .elapsed()
                .is_ok_and(|e| e.as_secs() < (*remaining).max(1))
            {
                return;
            }
        }
        let Some(item) = feed::totp_item(&self.db, &e.id) else {
            return;
        };
        // an error means outside the reprompt grace: masked until the
        // user asks
        if let Ok((code, remaining)) = b.totp(item, false) {
            self.totp = Some((code, remaining, std::time::SystemTime::now()));
        } else {
            self.totp = None;
            self.totp_paused = true;
        }
    }

    fn current(&self) -> Option<&ListEntry> {
        self.visible.get(self.selected).map(|&i| &self.entries[i])
    }

    fn reprompt(&self) -> bool {
        self.current().is_some_and(|e| e.reprompt)
    }

    fn fail(&mut self, e: &anyhow::Error) {
        self.status = Some((StatusKind::Err, format!("{e:#}")));
    }

    fn drop_secrets(&mut self) {
        self.revealed = None;
        self.totp = None;
    }

    fn quit(&mut self) -> Outcome {
        self.drop_secrets();
        self.popup = None;
        Outcome::Quit
    }

    // Ctrl+L: an open form is dropped first; when locking fails the TUI
    // stays open, the error saying why the vault isn't locked
    fn lock(&mut self, b: &dyn Backend) -> Outcome {
        self.popup = None;
        self.drop_secrets();
        match b.lock() {
            Ok(()) => self.quit(),
            Err(e) => {
                self.fail(&e);
                Outcome::Continue
            }
        }
    }

    // every key while the chooser or the form is open
    fn popup_key(
        &mut self,
        key: KeyEvent,
        b: &dyn Backend,
    ) -> anyhow::Result<Outcome> {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let quit_pending = std::mem::take(&mut self.quit_pending);
        let quits = self.quits(&key);
        match (key.code, &mut self.popup) {
            (KeyCode::Char('c'), Some(Popup::Form { form, .. }))
                if ctrl && form.is_dirty() && !quit_pending =>
            {
                // the form ignores Ctrl+C, but drops its "discard?"
                form.handle_key(key);
                self.quit_pending = true;
                self.status = Some((
                    StatusKind::Warn,
                    "quit and discard? Ctrl+C again".to_string(),
                ));
            }
            _ if quits => return Ok(self.quit()),
            (KeyCode::Char('l'), _) if ctrl => return Ok(self.lock(b)),
            (
                code,
                Some(Popup::Chooser {
                    selected,
                    folders,
                    warning,
                }),
            ) => {
                match code {
                    KeyCode::Up => *selected = 0,
                    KeyCode::Down => *selected = CHOICES.len() - 1,
                    KeyCode::Esc => self.popup = None,
                    KeyCode::Enter => {
                        let form =
                            Form::new(CHOICES[*selected], folders.clone());
                        // this key's own status (a failed reload) wins
                        if self.status.is_none() {
                            self.status.clone_from(warning);
                        }
                        self.popup = Some(Popup::Form {
                            form: Box::new(form),
                            generator: None,
                            edit: None,
                        });
                    }
                    _ => {}
                }
            }
            (_, Some(Popup::Form { .. })) => self.form_key(key, b)?,
            (_, None) => {}
        }
        Ok(Outcome::Continue)
    }

    // the popup takes every mouse event: none reaches the panes behind it.
    // A click focuses a row; on the focused row it acts like the key that
    // changes it; an "add" row adds at once; the wheel moves the focus.
    fn popup_mouse(
        &mut self,
        kind: MouseEventKind,
        pos: Position,
        b: &dyn Backend,
    ) -> anyhow::Result<Outcome> {
        let code = match kind {
            MouseEventKind::ScrollUp => Some(KeyCode::Up),
            MouseEventKind::ScrollDown => Some(KeyCode::Down),
            MouseEventKind::Down(MouseButton::Left) => {
                let hits = self.hits.borrow();
                let row = hits
                    .popup
                    .iter()
                    .find(|&&(first, n, _)| {
                        hits.popup_area.contains(pos)
                            && (first..first.saturating_add(n))
                                .contains(&pos.y)
                    })
                    .map(|&(_, _, i)| i);
                drop(hits);
                match (row, &mut self.popup) {
                    (Some(i), Some(Popup::Chooser { selected, .. })) => {
                        if *selected == i {
                            Some(KeyCode::Enter)
                        } else {
                            *selected = i;
                            None
                        }
                    }
                    (
                        Some(i),
                        Some(Popup::Form {
                            generator: Some(g), ..
                        }),
                    ) => g.click(i),
                    (Some(i), Some(Popup::Form { form, .. })) => {
                        form.click(i)
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        code.map_or(Ok(Outcome::Continue), |code| {
            self.popup_key(KeyEvent::new(code, KeyModifiers::NONE), b)
        })
    }

    fn form_key(
        &mut self,
        key: KeyEvent,
        b: &dyn Backend,
    ) -> anyhow::Result<()> {
        let Some(Popup::Form {
            form, generator, ..
        }) = &mut self.popup
        else {
            return Ok(());
        };
        if let Some(g) = generator {
            match g.handle_key(key) {
                GenAction::None => {}
                GenAction::Status(k, s) => self.status = Some((k, s)),
                GenAction::Accept => {
                    form.set_generated(g.preview.clone());
                    if let Err(e) = b.save_generator(&g.opts) {
                        self.status = Some((
                            StatusKind::Warn,
                            format!("generator settings not saved: {e:#}"),
                        ));
                    }
                    *generator = None;
                }
                GenAction::Close => *generator = None,
            }
            return Ok(());
        }
        match form.handle_key(key) {
            FormAction::None => {}
            FormAction::Status(k, s) => self.status = Some((k, s)),
            FormAction::Close => self.popup = None,
            FormAction::Save => self.save(b)?,
            FormAction::OpenGenerator => {
                let opts = match b.generator() {
                    Ok(opts) => opts,
                    Err(e) => {
                        self.status = Some((
                            StatusKind::Warn,
                            format!("generator settings not loaded: {e:#}"),
                        ));
                        rbw::pwgen::Options::default()
                    }
                };
                *generator = Some(Generator::new(opts));
            }
        }
        Ok(())
    }

    /// Ctrl+S in the form: `create` or `update` runs exactly once, never
    /// through `act` or `ask` (both re-run their closure).
    fn save(&mut self, b: &dyn Backend) -> anyhow::Result<()> {
        let Some(Popup::Form { form, .. }) = &mut self.popup else {
            return Ok(());
        };
        if form.is_edit() && !form.is_dirty() {
            self.popup = None;
            self.status = Some((StatusKind::Ok, "no changes".to_string()));
            return Ok(());
        }
        let discarded = discarded(form);
        let draft = form.draft();
        if draft.name.trim().is_empty() {
            form.focus_name();
            self.status =
                Some((StatusKind::Err, "name is required".to_string()));
            return Ok(());
        }
        if b.is_locked() {
            if let Err(e) = suspended(b, &|| b.unlock())? {
                self.popup = None;
                self.status =
                    Some((StatusKind::Err, format!("{discarded}: {e:#}")));
                return Ok(());
            }
        }
        if let Some(Popup::Form {
            edit: Some(ctx), ..
        }) = &self.popup
        {
            let (id, opened) = (&ctx.id, &ctx.opened);
            let result = b.update(id, &opened.cipher, &opened.draft, &draft);
            b.flush_input();
            self.updated(b, result);
            return Ok(());
        }
        // as the list shows it, so bidi controls compare equal
        let name = feed::one_line(draft.name.trim());
        let before: Vec<String> = self
            .entries
            .iter()
            .filter(|e| e.name == name)
            .map(|e| e.id.clone())
            .collect();
        let result = b.create(&draft);
        b.flush_input();
        match result {
            Ok(created) => {
                self.popup = None;
                drop(draft);
                self.created(b, created)?;
            }
            Err(e) if e.is::<crate::draft::MayExist>() => {
                let synced = self.sync_reload(b);
                // keys typed meanwhile must not reach the form and a retry
                b.flush_input();
                let found = synced.map(|()| {
                    self.entries
                        .iter()
                        .any(|e| e.name == name && !before.contains(&e.id))
                });
                self.status = Some(match found {
                    Ok(true) => (
                        StatusKind::Warn,
                        format!(
                            "save failed, but {name} was created: Esc twice \
                             to discard this form"
                        ),
                    ),
                    Ok(false) => (
                        StatusKind::Err,
                        format!(
                            "save failed; {name} was not created: Ctrl+S to \
                             retry"
                        ),
                    ),
                    Err(_) => (
                        StatusKind::Err,
                        format!(
                            "save failed and sync failed: cannot tell whether \
                             {name} was created; retrying may duplicate it"
                        ),
                    ),
                });
            }
            Err(e) => self.fail(&e),
        }
        Ok(())
    }

    // the edit form's save result; once saved, a failing sync is only
    // reported, never retried
    fn updated(
        &mut self,
        b: &dyn Backend,
        result: anyhow::Result<crate::draft::Updated>,
    ) {
        let updated = match result {
            Ok(updated) => updated,
            Err(e) if e.is::<crate::draft::Stale>() => {
                self.status = Some((
                    StatusKind::Err,
                    "the item changed on the server: Esc twice, then F2 to \
                     edit the current version"
                        .to_string(),
                ));
                return;
            }
            Err(e) => {
                self.fail(&e);
                return;
            }
        };
        self.popup = None;
        if !updated.changed {
            self.status = Some((StatusKind::Ok, "no changes".to_string()));
            return;
        }
        let status = match self.sync_reload(b) {
            Ok(()) => "saved".to_string(),
            Err(e) => format!("saved; {e}"),
        };
        let kind = if status == "saved" {
            StatusKind::Ok
        } else {
            StatusKind::Warn
        };
        self.status = Some((kind, status));
    }

    // F2: opens the edit form on the selected entry
    fn open_edit(&mut self, b: &dyn Backend) -> anyhow::Result<()> {
        let Some(e) = self.current() else {
            return Ok(());
        };
        // the type numbers `kind_refusal` knows
        let ty = match e.kind {
            Kind::Card => 3,
            Kind::Identity => 4,
            Kind::SshKey => 5,
            Kind::Login | Kind::Note => 0,
        };
        if let Some(msg) = crate::draft::kind_refusal(ty) {
            self.status = Some((StatusKind::Err, msg.to_string()));
            return Ok(());
        }
        let (id, folder) = (e.id.clone(), e.folder.clone());
        if b.is_locked() {
            if let Err(e) = suspended(b, &|| b.unlock())? {
                self.fail(&e);
                return Ok(());
            }
        }
        let opened = match ask(b, &|p| b.edit_open(&id, p))? {
            Ok(opened) => opened,
            Err(e) => {
                self.fail(&e);
                return Ok(());
            }
        };
        let mut folders = self.folder_choices(b);
        if let Some(fid) = &opened.draft.folder_id {
            if !folders.iter().any(|f| f.0.as_ref() == Some(fid)) {
                let local =
                    self.db.entries.iter().any(|d| {
                        d.id == id && d.folder_id.as_ref() == Some(fid)
                    });
                let name = folder
                    .filter(|_| local)
                    .unwrap_or_else(|| "(unknown folder)".to_string());
                // before "No folder", which `folder_choices` puts last
                folders.insert(folders.len() - 1, (Some(fid.clone()), name));
            }
        }
        let form = Form::edit(&opened.draft, folders);
        self.popup = Some(Popup::Form {
            form: Box::new(form),
            generator: None,
            edit: Some(Box::new(EditCtx { id, opened })),
        });
        Ok(())
    }

    // the item exists: a failing sync is only reported, never retried
    fn created(
        &mut self,
        b: &dyn Backend,
        created: crate::draft::Created,
    ) -> anyhow::Result<()> {
        let mut kind = StatusKind::Ok;
        let status = match self.sync_reload(b) {
            Ok(()) => {
                self.query.clear();
                self.query_cursor = 0;
                self.view = View::All;
                self.filter();
                self.selected = created
                    .id
                    .and_then(|id| {
                        self.visible
                            .iter()
                            .position(|&i| self.entries[i].id == id)
                    })
                    .unwrap_or(0);
                self.on_select(b)?;
                "created".to_string()
            }
            Err(e) => {
                kind = StatusKind::Warn;
                format!("created; {e}")
            }
        };
        self.status = Some((kind, status));
        Ok(())
    }

    fn start_folders_if_due(&mut self, b: &dyn Backend) {
        if std::mem::take(&mut self.folders_due) {
            b.prefetch_folders();
        }
    }

    /// The folders the form offers: sorted by name, "No folder" last.
    /// Offline, the folders of the listed entries.
    fn folder_choices(
        &mut self,
        b: &dyn Backend,
    ) -> Vec<(Option<String>, String)> {
        self.start_folders_if_due(b);
        let mut list: Vec<_> = if let Ok((folders, old)) = b.folders() {
            if old {
                self.status = Some((
                    StatusKind::Warn,
                    "folders: last downloaded list".to_string(),
                ));
            }
            folders
                .into_iter()
                .map(|(id, name)| (Some(id), feed::one_line(&name)))
                .collect()
        } else {
            self.status =
                Some((StatusKind::Warn, "folders: offline list".to_string()));
            self.entries
                .iter()
                .filter_map(|e| {
                    let name = e.folder.clone()?;
                    let entry =
                        self.db.entries.iter().find(|d| d.id == e.id)?;
                    Some((Some(entry.folder_id.clone()?), name))
                })
                .collect()
        };
        list.sort_by(|a, b| (&a.1, &a.0).cmp(&(&b.1, &b.0)));
        list.dedup();
        list.push((None, "No folder".to_string()));
        list
    }

    fn filter(&mut self) {
        let (view, entries) = (&self.view, &self.entries);
        self.visible = query::filter(&self.query, entries)
            .into_iter()
            .filter(|&i| sidebar::in_view(view, &entries[i]))
            .collect();
    }

    // reorders without touching the agent: the selection, its details and
    // any revealed secrets stay
    fn cycle_sort(&mut self) {
        let id = self.current().map(|e| e.id.clone());
        self.sort = self.sort.next();
        sort::sort(&mut self.entries, self.sort, &self.usage);
        self.filter();
        self.selected = id
            .and_then(|id| {
                self.visible.iter().position(|&i| self.entries[i].id == id)
            })
            .unwrap_or(0);
    }

    fn refilter(&mut self, b: &dyn Backend) -> anyhow::Result<()> {
        self.filter();
        self.selected = 0;
        self.on_select(b)
    }

    // the previous selection's secrets go; a reprompt entry fetches no
    // TOTP until the user asks for it
    fn on_select(&mut self, b: &dyn Backend) -> anyhow::Result<()> {
        self.drop_secrets();
        self.field_cursor = 0;
        self.details_scroll.set(0);
        self.totp_paused = self.reprompt();
        self.details = vec![];
        let Some(id) = self.current().map(|e| e.id.clone()) else {
            return Ok(());
        };
        let db = &self.db;
        match unlock_retry(b, &mut self.unlock_declined, &|| {
            ask(b, &|p| feed::details(db, &id, &decrypt_with(b, p)))
        })? {
            Ok(details) => self.details = details,
            Err(e) => self.fail(&e),
        }
        Ok(())
    }

    // a key action, asked as `ask` does; a locked agent is unlocked and the
    // action retried once. `None`: the error is in status. `fatal`: a
    // retry still locked ends the TUI (secret actions)
    fn act<T>(
        &mut self,
        b: &dyn Backend,
        fatal: bool,
        f: &dyn Fn(bool) -> anyhow::Result<T>,
    ) -> anyhow::Result<Option<T>> {
        match ask(b, f)? {
            Ok(v) => return Ok(Some(v)),
            Err(e) if !b.is_locked() => {
                self.fail(&e);
                return Ok(None);
            }
            Err(_) => {}
        }
        if let Err(e) = suspended(b, &|| b.unlock())? {
            self.fail(&e);
            return Ok(None);
        }
        self.unlock_declined = false;
        match ask(b, f)? {
            Ok(v) => Ok(Some(v)),
            // still locked: the unlock did not take; else (a cancelled
            // reprompt) the error goes to the status line
            Err(e) if fatal && b.is_locked() => Err(e),
            Err(e) => {
                self.fail(&e);
                Ok(None)
            }
        }
    }

    fn cycle_focus(&mut self, by: usize) {
        let i = FOCUS_ORDER.iter().position(|f| *f == self.focus);
        self.focus = FOCUS_ORDER[(i.unwrap_or(0) + by) % FOCUS_ORDER.len()];
    }

    fn move_cursor(
        &mut self,
        code: KeyCode,
        b: &dyn Backend,
    ) -> anyhow::Result<()> {
        match self.focus {
            Focus::Search | Focus::List => {
                if let Some(next) =
                    step(self.selected, self.visible.len(), code)
                {
                    if next != self.selected {
                        self.selected = next;
                        self.on_select(b)?;
                    }
                }
            }
            // PgUp/PgDn scroll, so a long note or key can be read
            Focus::Details => {
                let scroll = self.details_scroll.get();
                match code {
                    KeyCode::PageUp => self
                        .details_scroll
                        .set(scroll.saturating_sub(PAGE_ROWS)),
                    KeyCode::PageDown => self
                        .details_scroll
                        .set(scroll.saturating_add(PAGE_ROWS)),
                    _ => {
                        if let Some(next) =
                            step(self.field_cursor, self.details.len(), code)
                        {
                            self.field_cursor = next;
                            self.details_scroll.set(0);
                        }
                    }
                }
            }
            Focus::Sidebar => {
                let views = sidebar::views(&self.entries);
                let cur = views.iter().position(|(v, _, _)| *v == self.view);
                if let Some(next) = step(cur.unwrap_or(0), views.len(), code)
                {
                    if Some(next) != cur {
                        self.view = views[next].0.clone();
                        self.refilter(b)?;
                    }
                }
            }
        }
        Ok(())
    }

    // after a declined unlock the details are empty: ask again on the
    // next key that needs them. Details empty for another reason (a
    // decrypt error) are left alone.
    fn retry_declined(&mut self, b: &dyn Backend) -> anyhow::Result<()> {
        if self.unlock_declined
            && self.details.is_empty()
            && self.current().is_some()
        {
            self.unlock_declined = false;
            self.on_select(b)?;
        }
        Ok(())
    }

    fn enter(&mut self, b: &dyn Backend) -> anyhow::Result<()> {
        if self.focus == Focus::Sidebar {
            self.focus = Focus::List;
            return Ok(());
        }
        self.retry_declined(b)?;
        let field = match self.focus {
            Focus::Sidebar => None,
            Focus::Details => Some(self.field_cursor),
            Focus::Search | Focus::List => {
                let mut secrets = self
                    .details
                    .iter()
                    .enumerate()
                    .filter(|(_, f)| matches!(f.value, FieldValue::Secret(_)))
                    .map(|(i, _)| i);
                // a note's own text comes after its custom fields
                if self.current().is_some_and(|e| e.kind == Kind::Note) {
                    secrets.next_back()
                } else {
                    secrets.next()
                }
            }
        };
        let value = field
            .and_then(|i| self.details.get(i))
            .map(|f| (f.label.to_lowercase(), f.value.clone()));
        self.copy(b, value, "nothing to copy")
    }

    // `value`: what to name it in the status, and the value
    fn copy(
        &mut self,
        b: &dyn Backend,
        value: Option<(String, FieldValue)>,
        missing: &str,
    ) -> anyhow::Result<()> {
        if !self.clipboard {
            self.status = Some((StatusKind::Err, NO_CLIPBOARD.to_string()));
            return Ok(());
        }
        let (Some(id), Some((what, value))) =
            (self.current().map(|e| e.id.clone()), value)
        else {
            self.status = Some((StatusKind::Err, missing.to_string()));
            return Ok(());
        };
        let done = match value {
            FieldValue::Plain(text) => {
                self.act(b, false, &|_| b.copy_text(&text))?
            }
            FieldValue::Secret(item) => {
                self.act(b, true, &|p| b.copy(item.clone(), p))?
            }
        };
        if done.is_some() {
            b.record_usage(&id);
            self.status = Some((StatusKind::Ok, format!("copied {what}")));
        }
        Ok(())
    }

    fn copy_totp(&mut self, b: &dyn Backend) -> anyhow::Result<()> {
        if !self.clipboard {
            self.status = Some((StatusKind::Err, NO_CLIPBOARD.to_string()));
            return Ok(());
        }
        let Some((id, item)) = self.current().and_then(|e| {
            feed::totp_item(&self.db, &e.id).map(|i| (e.id.clone(), i))
        }) else {
            self.status = Some((StatusKind::Err, "no TOTP".to_string()));
            return Ok(());
        };
        self.totp_paused = false;
        if self
            .act(b, true, &|p| b.copy_totp(item.clone(), p))?
            .is_some()
        {
            b.record_usage(&id);
            self.status =
                Some((StatusKind::Ok, "copied TOTP code".to_string()));
        }
        Ok(())
    }

    fn reveal(&mut self, b: &dyn Backend) -> anyhow::Result<()> {
        self.retry_declined(b)?;
        let Some(e) = self.current() else {
            return Ok(());
        };
        let totp = feed::totp_item(&self.db, &e.id);
        let items: Vec<_> = self
            .details
            .iter()
            .filter_map(|f| match &f.value {
                FieldValue::Secret(item) => Some(item.clone()),
                FieldValue::Plain(_) => None,
            })
            .collect();
        self.totp_paused = false;
        let got = self.act(b, true, &|p| {
            let revealed = feed::reveal(&items, &decrypt_with(b, p))?;
            // a bad seed must not hide the rest of the entry
            let code = match totp.clone().map(|t| b.totp(t, p)).transpose() {
                Err(e) if needs_prompt(&e) || b.is_locked() => return Err(e),
                code => code,
            };
            Ok((revealed, code))
        })?;
        if let Some((revealed, code)) = got {
            self.revealed = Some(revealed);
            match code {
                Ok(code) => {
                    self.totp = code.map(|(code, remaining)| {
                        (code, remaining, std::time::SystemTime::now())
                    });
                }
                Err(e) => {
                    self.totp_paused = true;
                    self.fail(&e.context("TOTP"));
                }
            }
        }
        Ok(())
    }

    fn open(&mut self, b: &dyn Backend) -> anyhow::Result<()> {
        let uri = self.current().and_then(|e| {
            e.uris
                .iter()
                .find(|u| {
                    let u = u.to_ascii_lowercase();
                    u.starts_with("http://") || u.starts_with("https://")
                })
                .cloned()
        });
        let Some(uri) = uri else {
            self.status =
                Some((StatusKind::Err, "no web address".to_string()));
            return Ok(());
        };
        if self.act(b, false, &|_| b.open_url(&uri))?.is_some() {
            self.status = Some((StatusKind::Ok, format!("opened {uri}")));
        }
        Ok(())
    }
}

#[cfg(test)]
pub mod test_support {
    use super::*;
    use std::cell::{Cell, RefCell};

    /// Records every call except `decrypt_many` and `is_locked`.
    #[derive(Default)]
    pub struct FakeBackend {
        pub calls: RefCell<Vec<String>>,
        /// what `reload` returns, through `db`
        pub entries: Vec<ListEntry>,
        /// every agent call fails while set; `unlock` clears it
        pub locked: Cell<bool>,
        /// `unlock` succeeds but leaves the agent locked
        pub stays_locked: bool,
        /// `unlock` fails, as when pinentry is cancelled
        pub unlock_fails: bool,
        /// `decrypt_many` fails while unlocked
        pub decrypt_fails: bool,
        /// secrets need the master password: `prompt: false` fails
        pub needs_master_password: bool,
        /// `totp(prompt: false)` fails, as outside the reprompt grace
        pub totp_fails: bool,
        /// `totp` always fails, as with a seed that isn't base32
        pub bad_seed: bool,
        /// every draft `create` was given
        pub drafts: RefCell<Vec<crate::draft::Draft>>,
        /// `create` fails with a plain error
        pub create_fails: bool,
        /// `create` fails with `MayExist`
        pub create_may_exist: bool,
        pub created_id: Option<String>,
        /// appended to what `reload` returns once a draft was created
        pub after_create: Vec<ListEntry>,
        pub sync_fails: bool,
        pub reload_fails: Cell<bool>,
        /// the db file's mtime in seconds; `sync` bumps it
        pub mtime: Cell<u64>,
        /// `reload` succeeds while locked; only the decrypt after it fails
        pub reload_ignores_lock: bool,
        /// `copy` fails after the agent call, as a cancelled reprompt
        pub copy_fails: bool,
        pub folders: Vec<(String, String)>,
        pub folders_fail: bool,
        /// `folders` returns a list from an earlier download
        pub folders_old: bool,
        /// log `folders` calls, for tests that check the order
        pub log_folders: bool,
        pub generator: rbw::pwgen::Options,
        pub generator_fails: bool,
        pub saved_generator: RefCell<Option<rbw::pwgen::Options>>,
        pub save_generator_fails: bool,
        /// what `edit_open` returns; `None` fails with "open failed"
        pub opened: Option<crate::draft::Opened>,
        /// `edit_open(prompt: false)` needs the master password
        pub open_needs_prompt: bool,
        /// every `update`: id, cipher, old, new
        #[allow(clippy::type_complexity)]
        pub updates: RefCell<
            Vec<(
                String,
                serde_json::Value,
                crate::draft::Draft,
                crate::draft::Draft,
            )>,
        >,
        pub update_fails: bool,
        pub update_stale: bool,
        pub update_unchanged: bool,
        /// how many `decrypt_many` calls were made
        pub decrypts: Cell<usize>,
    }

    impl FakeBackend {
        fn call(&self, what: String) -> anyhow::Result<()> {
            self.calls.borrow_mut().push(what);
            anyhow::ensure!(!self.locked.get(), "agent is locked");
            Ok(())
        }

        fn secret(&self, what: &str, prompt: bool) -> anyhow::Result<()> {
            self.call(format!("{what}({prompt})"))?;
            anyhow::ensure!(
                prompt || !self.needs_master_password,
                MASTER_PASSWORD_REQUIRED
            );
            Ok(())
        }
    }

    impl Backend for FakeBackend {
        fn decrypt_many(
            &self,
            items: Vec<DecryptItem>,
            prompt: bool,
        ) -> anyhow::Result<Vec<Result<String, String>>> {
            self.decrypts.set(self.decrypts.get() + 1);
            anyhow::ensure!(!self.locked.get(), "agent is locked");
            anyhow::ensure!(!self.decrypt_fails, "decrypt failed");
            let refuse = !prompt && self.needs_master_password;
            Ok(items
                .into_iter()
                .map(|i| {
                    if refuse {
                        Err(MASTER_PASSWORD_REQUIRED.to_string())
                    } else {
                        Ok(i.cipherstring)
                    }
                })
                .collect())
        }
        fn copy(
            &self,
            item: DecryptItem,
            prompt: bool,
        ) -> anyhow::Result<()> {
            self.secret(&format!("copy {}", item.cipherstring), prompt)?;
            anyhow::ensure!(!self.copy_fails, "copy failed");
            Ok(())
        }
        fn copy_text(&self, text: &str) -> anyhow::Result<()> {
            self.call(format!("copy_text {text}"))
        }
        fn totp(
            &self,
            _item: DecryptItem,
            prompt: bool,
        ) -> anyhow::Result<(String, u64)> {
            self.secret("totp", prompt)?;
            anyhow::ensure!(!self.bad_seed, "invalid base32");
            anyhow::ensure!(
                prompt || !self.totp_fails,
                MASTER_PASSWORD_REQUIRED
            );
            Ok(("123456".to_string(), 30))
        }
        fn copy_totp(
            &self,
            _item: DecryptItem,
            prompt: bool,
        ) -> anyhow::Result<()> {
            self.secret("copy_totp", prompt)
        }
        fn is_locked(&self) -> bool {
            self.locked.get()
        }
        fn suspend(&self) -> anyhow::Result<()> {
            self.calls.borrow_mut().push("suspend".to_string());
            Ok(())
        }
        fn resume(&self) -> anyhow::Result<()> {
            self.calls.borrow_mut().push("resume".to_string());
            Ok(())
        }
        fn unlock(&self) -> anyhow::Result<()> {
            self.calls.borrow_mut().push("unlock".to_string());
            anyhow::ensure!(!self.unlock_fails, "pinentry cancelled");
            self.locked.set(self.stays_locked);
            Ok(())
        }
        fn sync(&self) -> anyhow::Result<()> {
            self.call("sync".to_string())?;
            anyhow::ensure!(!self.sync_fails, "sync failed");
            self.mtime.set(self.mtime.get() + 1);
            Ok(())
        }
        fn lock(&self) -> anyhow::Result<()> {
            self.calls.borrow_mut().push("lock".to_string());
            self.locked.set(true);
            Ok(())
        }
        fn open_url(&self, url: &str) -> anyhow::Result<()> {
            self.call(format!("open {url}"))
        }
        fn reload(&self) -> anyhow::Result<rbw::db::Db> {
            if self.reload_ignores_lock {
                self.calls.borrow_mut().push("reload".to_string());
            } else {
                self.call("reload".to_string())?;
            }
            anyhow::ensure!(!self.reload_fails.get(), "disk");
            let mut entries = self.entries.clone();
            if !self.drafts.borrow().is_empty() {
                entries.extend(self.after_create.iter().cloned());
            }
            Ok(db(&entries))
        }
        fn db_mtime(&self) -> Option<std::time::SystemTime> {
            Some(
                std::time::UNIX_EPOCH
                    + std::time::Duration::from_secs(self.mtime.get()),
            )
        }
        fn record_usage(&self, id: &str) {
            self.calls.borrow_mut().push(format!("record_usage {id}"));
        }
        fn flush_input(&self) {
            self.calls.borrow_mut().push("flush_input".to_string());
        }
        fn create(
            &self,
            draft: &crate::draft::Draft,
        ) -> anyhow::Result<crate::draft::Created> {
            self.call("create".to_string())?;
            self.drafts.borrow_mut().push(draft.clone());
            anyhow::ensure!(!self.create_fails, "server said no");
            if self.create_may_exist {
                return Err(
                    crate::draft::MayExist("timed out".to_string()).into()
                );
            }
            Ok(crate::draft::Created {
                id: self.created_id.clone(),
            })
        }
        fn edit_open(
            &self,
            _id: &str,
            prompt: bool,
        ) -> anyhow::Result<crate::draft::Opened> {
            self.call(format!("edit_open({prompt})"))?;
            anyhow::ensure!(
                prompt || !self.open_needs_prompt,
                MASTER_PASSWORD_REQUIRED
            );
            self.opened
                .clone()
                .ok_or_else(|| anyhow::anyhow!("open failed"))
        }
        fn update(
            &self,
            id: &str,
            cipher: &serde_json::Value,
            old: &crate::draft::Draft,
            new: &crate::draft::Draft,
        ) -> anyhow::Result<crate::draft::Updated> {
            self.call("update".to_string())?;
            self.updates.borrow_mut().push((
                id.to_string(),
                cipher.clone(),
                old.clone(),
                new.clone(),
            ));
            anyhow::ensure!(!self.update_fails, "server said no");
            if self.update_stale {
                return Err(crate::draft::Stale.into());
            }
            Ok(crate::draft::Updated {
                changed: !self.update_unchanged,
            })
        }
        fn prefetch_folders(&self) {
            self.calls.borrow_mut().push("prefetch_folders".to_string());
        }
        fn folders(&self) -> anyhow::Result<(Vec<(String, String)>, bool)> {
            if self.log_folders {
                self.calls.borrow_mut().push("folders".to_string());
            }
            anyhow::ensure!(!self.folders_fail, "folders failed");
            Ok((self.folders.clone(), self.folders_old))
        }
        fn generator(&self) -> anyhow::Result<rbw::pwgen::Options> {
            anyhow::ensure!(!self.generator_fails, "generator failed");
            Ok(self.generator)
        }
        fn save_generator(
            &self,
            opts: &rbw::pwgen::Options,
        ) -> anyhow::Result<()> {
            self.calls.borrow_mut().push("save_generator".to_string());
            anyhow::ensure!(!self.save_generator_fails, "save failed");
            *self.saved_generator.borrow_mut() = Some(*opts);
            Ok(())
        }
    }

    /// A login with `<id>-user`, `<id>-password`, `<id>-notes` and
    /// `https://<id>.example`.
    pub fn login(id: &str, name: &str) -> ListEntry {
        ListEntry {
            id: id.to_string(),
            name: name.to_string(),
            user: Some(format!("{id}-user")),
            folder: None,
            uris: vec![format!("https://{id}.example")],
            kind: Kind::Login,
            favorite: false,
            reprompt: false,
            has_totp: false,
            field_names: vec![],
            modified: None,
        }
    }

    /// A db whose cipherstrings are the plaintexts (the fake decrypt
    /// echoes them); entries that aren't logins become secure notes.
    pub fn db(entries: &[ListEntry]) -> rbw::db::Db {
        let entries = entries
            .iter()
            .map(|e| rbw::db::Entry {
                id: e.id.clone(),
                org_id: None,
                folder: e.folder.clone(),
                folder_id: e.folder.as_ref().map(|f| format!("{f}-id")),
                name: e.name.clone(),
                data: match e.kind {
                    Kind::Login => rbw::db::EntryData::Login {
                        username: e.user.clone(),
                        password: Some(format!("{}-password", e.id)),
                        totp: e.has_totp.then(|| format!("{}-totp", e.id)),
                        uris: e
                            .uris
                            .iter()
                            .map(|uri| rbw::db::Uri {
                                uri: uri.clone(),
                                match_type: None,
                            })
                            .collect(),
                    },
                    _ => rbw::db::EntryData::SecureNote,
                },
                fields: e
                    .field_names
                    .iter()
                    .map(|name| rbw::db::Field {
                        ty: Some(rbw::api::FieldType::Text),
                        name: Some(name.clone()),
                        value: Some(format!("{}-{name}-value", e.id)),
                    })
                    .collect(),
                notes: Some(format!("{}-notes", e.id)),
                history: vec![],
                key: None,
                master_password_reprompt: if e.reprompt {
                    rbw::api::CipherRepromptType::Password
                } else {
                    rbw::api::CipherRepromptType::None
                },
                archived_date: None,
                revision_date: e
                    .modified
                    .map(|t| humantime::format_rfc3339(t).to_string()),
                favorite: e.favorite,
            })
            .collect();
        rbw::db::Db {
            entries,
            ..rbw::db::Db::default()
        }
    }

    /// An `App` over exactly these entries, with clipboard support.
    pub fn app_with(entries: Vec<ListEntry>) -> App {
        let mut app = App {
            db: db(&entries),
            entries,
            visible: vec![],
            selected: 0,
            query: Zeroizing::new(String::new()),
            query_cursor: 0,
            view: View::All,
            focus: Focus::Search,
            details: vec![],
            field_cursor: 0,
            details_scroll: std::cell::Cell::new(0),
            revealed: None,
            totp: None,
            totp_paused: false,
            status: None,
            help: false,
            clipboard: true,
            icons: rbw::config::TuiIcons::default(),
            sort: rbw::config::TuiSort::default(),
            hits: std::cell::RefCell::default(),
            list_offset: std::cell::Cell::new(0),
            sidebar_offset: std::cell::Cell::new(0),
            popup: None,
            quit_pending: false,
            lock_checked: std::time::Instant::now(),
            last_click: None,
            usage: rbw::usage::Usage::default(),
            stale: false,
            seen_mtime: None,
            unlock_declined: false,
            folders_due: false,
        };
        app.refilter(&FakeBackend::default()).unwrap();
        app
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{app_with, login, FakeBackend};
    use super::*;
    use crate::draft::DraftKind;

    fn blank_draft() -> crate::draft::Draft {
        use zeroize::Zeroizing;
        let z = || Zeroizing::new(String::new());
        crate::draft::Draft {
            kind: crate::draft::DraftKind::SecureNote,
            name: Zeroizing::new("n".to_string()),
            username: z(),
            password: z(),
            totp: z(),
            notes: z(),
            uris: vec![],
            fields: vec![],
            folder_id: None,
        }
    }

    #[test]
    fn test_fake_backend_create_records() {
        let b = FakeBackend::default();
        b.create(&blank_draft()).unwrap();
        b.create(&blank_draft()).unwrap();
        assert_eq!(b.drafts.borrow().len(), 2);
        assert_eq!(*b.calls.borrow(), ["create", "create"]);

        let b = FakeBackend {
            create_may_exist: true,
            ..Default::default()
        };
        let e = b.create(&blank_draft()).unwrap_err();
        assert!(e.is::<crate::draft::MayExist>());
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn ctrl(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
    }

    fn status(app: &App) -> Option<(StatusKind, &str)> {
        app.status.as_ref().map(|(k, s)| (*k, s.as_str()))
    }

    fn press(app: &mut App, b: &FakeBackend, keys: &[KeyEvent]) {
        for k in keys {
            assert_eq!(app.handle_key(*k, b).unwrap(), Outcome::Continue);
        }
    }

    fn calls(b: &FakeBackend) -> Vec<String> {
        b.calls.borrow_mut().drain(..).collect()
    }

    fn protected(id: &str) -> ListEntry {
        ListEntry {
            reprompt: true,
            has_totp: true,
            ..login(id, id)
        }
    }

    #[test]
    fn test_typing_filters_list() {
        let mut app = app_with(vec![
            login("a", "github"),
            login("b", "gitlab"),
            login("c", "bank"),
        ]);
        let b = FakeBackend::default();
        assert_eq!(app.visible.len(), 3);
        let keys: Vec<_> =
            "hub".chars().map(|c| key(KeyCode::Char(c))).collect();
        press(&mut app, &b, &keys);
        let names: Vec<_> = app
            .visible
            .iter()
            .map(|&i| app.entries[i].name.as_str())
            .collect();
        assert_eq!(names, ["github"]);
        press(&mut app, &b, &[key(KeyCode::Esc)]);
        assert_eq!(app.visible.len(), 3);
        assert_eq!(
            app.handle_key(key(KeyCode::Esc), &b).unwrap(),
            Outcome::Quit
        );
    }

    #[test]
    fn test_selection_change_drops_revealed() {
        let mut app = app_with(vec![login("a", "a"), login("b", "b")]);
        let b = FakeBackend::default();
        press(&mut app, &b, &[ctrl('r')]);
        let revealed = app.revealed.as_ref().unwrap();
        let values: Vec<_> = revealed.iter().map(|s| s.as_str()).collect();
        assert_eq!(values, ["a-password", "a-notes"]);
        press(&mut app, &b, &[key(KeyCode::Down)]);
        assert_eq!(app.entries[app.visible[app.selected]].id, "b");
        assert!(app.revealed.is_none());
        assert!(app.totp.is_none());
    }

    #[test]
    fn test_lock_key_quits_and_drops_secrets() {
        let mut app = app_with(vec![ListEntry {
            has_totp: true,
            ..login("a", "a")
        }]);
        let b = FakeBackend::default();
        press(&mut app, &b, &[ctrl('r')]);
        assert!(app.revealed.is_some() && app.totp.is_some());
        assert_eq!(app.handle_key(ctrl('l'), &b).unwrap(), Outcome::Quit);
        assert!(app.revealed.is_none() && app.totp.is_none());
        assert!(calls(&b).contains(&"lock".to_string()));
    }

    #[test]
    fn test_protected_totp_masks_after_grace() {
        let mut app = app_with(vec![protected("a")]);
        let b = FakeBackend {
            totp_fails: true,
            ..FakeBackend::default()
        };
        // nothing for a reprompt entry until the user asks
        app.tick(&b);
        assert_eq!(calls(&b), Vec::<String>::new());
        press(&mut app, &b, &[ctrl('r')]);
        assert_eq!(
            calls(&b),
            ["totp(false)", "suspend", "totp(true)", "resume"]
        );
        assert_eq!(app.totp.as_ref().unwrap().0, "123456");

        // the code runs out after the grace is over
        app.totp.as_mut().unwrap().2 -= std::time::Duration::from_secs(30);
        app.tick(&b);
        app.tick(&b);
        assert_eq!(calls(&b), ["totp(false)"]);
        assert!(app.totp.is_none());
        assert!(app.totp_paused);
    }

    fn totp_stamped(
        delta: std::time::Duration,
        back: bool,
    ) -> (App, FakeBackend) {
        let mut app = app_with(vec![ListEntry {
            has_totp: true,
            ..login("a", "a")
        }]);
        let b = FakeBackend::default();
        app.totp_paused = false;
        let now = std::time::SystemTime::now();
        let at = if back { now - delta } else { now + delta };
        app.totp = Some(("111111".into(), 25, at));
        calls(&b);
        (app, b)
    }

    #[test]
    fn totp_refreshes_after_sleep() {
        let (mut app, b) =
            totp_stamped(std::time::Duration::from_secs(600), true);
        app.tick(&b);
        assert_eq!(calls(&b), ["totp(false)"]);
    }

    #[test]
    fn totp_refreshes_when_clock_goes_back() {
        let (mut app, b) =
            totp_stamped(std::time::Duration::from_secs(600), false);
        app.tick(&b);
        assert_eq!(calls(&b), ["totp(false)"]);
    }

    #[test]
    fn test_reveal_off_pauses_protected_totp() {
        let mut app = app_with(vec![protected("a")]);
        let b = FakeBackend::default();
        press(&mut app, &b, &[ctrl('r')]);
        assert!(!app.totp_paused);
        press(&mut app, &b, &[ctrl('r')]);
        assert!(app.revealed.is_none() && app.totp.is_none());
        assert!(app.totp_paused);
        calls(&b);
        app.tick(&b);
        assert_eq!(calls(&b), Vec::<String>::new());
    }

    #[test]
    fn test_locked_error_suspends_and_resumes() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend::default();
        b.locked.set(true);
        press(&mut app, &b, &[key(KeyCode::Enter)]);
        assert_eq!(
            calls(&b),
            [
                "copy a-password(false)",
                "suspend",
                "unlock",
                "resume",
                "copy a-password(false)",
                "record_usage a",
            ]
        );
        // a retry that fails again ends the TUI
        let b = FakeBackend {
            stays_locked: true,
            ..FakeBackend::default()
        };
        b.locked.set(true);
        assert!(app.handle_key(key(KeyCode::Enter), &b).is_err());
    }

    #[test]
    fn test_sync_failing_after_unlock_stays_open() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend {
            stays_locked: true,
            ..FakeBackend::default()
        };
        b.locked.set(true);
        press(&mut app, &b, &[ctrl('s')]);
        assert_eq!(status(&app), Some((StatusKind::Err, "agent is locked")));
        assert_eq!(
            calls(&b),
            ["sync", "suspend", "unlock", "resume", "sync"]
        );
    }

    // a oldest, c newest; b the most used
    fn dated() -> (Vec<ListEntry>, rbw::usage::Usage) {
        let at = |secs| {
            Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs))
        };
        let entries = vec![
            ListEntry {
                modified: at(1),
                ..login("a", "a")
            },
            ListEntry {
                modified: at(2),
                ..login("b", "b")
            },
            ListEntry {
                modified: at(3),
                ..login("c", "c")
            },
        ];
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let usage = serde_json::from_str(&format!(
            r#"{{"entries":{{"b":[3.0,{now}],"c":[1.0,{now}]}}}}"#
        ))
        .unwrap();
        (entries, usage)
    }

    fn names(app: &App) -> Vec<&str> {
        app.visible
            .iter()
            .map(|&i| app.entries[i].name.as_str())
            .collect()
    }

    #[test]
    fn test_initial_sort_mode() {
        use rbw::config::TuiSort;
        for (mode, first) in [
            (TuiSort::Name, "a"),
            (TuiSort::Usage, "b"),
            (TuiSort::Modified, "c"),
        ] {
            let (entries, usage) = dated();
            let b = FakeBackend::default();
            let app = App::new(test_support::db(&entries), usage, mode, &b)
                .unwrap();
            assert_eq!(app.sort, mode);
            assert_eq!(names(&app)[0], first, "{mode:?}");
            assert!(
                matches!(&app.details[0].value, FieldValue::Plain(v) if v == first),
                "{mode:?}"
            );
        }
    }

    fn sorted(mode: rbw::config::TuiSort) -> (App, FakeBackend) {
        let (entries, usage) = dated();
        let b = FakeBackend::default();
        let app =
            App::new(test_support::db(&entries), usage, mode, &b).unwrap();
        (app, b)
    }

    #[test]
    fn test_f3_cycles_and_keeps_state() {
        use rbw::config::TuiSort;
        let (mut app, b) = sorted(TuiSort::Name);
        press(&mut app, &b, &[key(KeyCode::Down), ctrl('r')]);
        assert_eq!(app.current().unwrap().id, "b");
        assert!(app.revealed.is_some());
        app.field_cursor = 1;
        let labels =
            |app: &App| app.details.iter().map(|f| f.label.clone()).collect();
        let before: Vec<String> = labels(&app);
        let decrypts = b.decrypts.get();
        calls(&b);
        for (mode, order) in [
            (TuiSort::Usage, ["b", "c", "a"]),
            (TuiSort::Modified, ["c", "b", "a"]),
            (TuiSort::Name, ["a", "b", "c"]),
        ] {
            press(&mut app, &b, &[key(KeyCode::F(3))]);
            assert_eq!(app.sort, mode);
            assert_eq!(names(&app), order, "{mode:?}");
            assert_eq!(app.current().unwrap().id, "b", "{mode:?}");
            assert!(app.revealed.is_some());
            assert_eq!(app.field_cursor, 1);
            assert_eq!(labels(&app), before);
            assert_eq!(b.decrypts.get(), decrypts);
            assert_eq!(calls(&b), Vec::<String>::new());
        }
    }

    #[test]
    fn test_f3_in_search_box() {
        use rbw::config::TuiSort;
        let (mut app, b) = sorted(TuiSort::Name);
        typed(&mut app, &b, "!^b");
        assert_eq!(app.focus, Focus::Search);
        assert_eq!(names(&app), ["a", "c"]);
        press(&mut app, &b, &[key(KeyCode::F(3))]);
        assert_eq!(app.query.as_str(), "!^b");
        assert_eq!(app.sort, TuiSort::Usage);
        assert_eq!(names(&app), ["c", "a"]);
    }

    #[test]
    fn test_f3_ignored_under_help() {
        use rbw::config::TuiSort;
        let (mut app, b) = sorted(TuiSort::Name);
        app.help = true;
        press(&mut app, &b, &[key(KeyCode::F(3))]);
        assert_eq!(app.sort, TuiSort::Name);
        app.help = false;
        press(&mut app, &b, &[ctrl('n'), key(KeyCode::F(3))]);
        assert!(matches!(app.popup, Some(Popup::Chooser { .. })));
        assert_eq!(app.sort, TuiSort::Name);
        press(&mut app, &b, &[key(KeyCode::Enter), key(KeyCode::F(3))]);
        assert!(matches!(app.popup, Some(Popup::Form { .. })));
        assert_eq!(app.sort, TuiSort::Name);
    }

    #[test]
    fn test_reload_keeps_sort() {
        let (entries, usage) = dated();
        let b = FakeBackend {
            entries: entries.clone(),
            ..FakeBackend::default()
        };
        let mut app = App::new(
            test_support::db(&entries),
            usage,
            rbw::config::TuiSort::Modified,
            &b,
        )
        .unwrap();
        assert_eq!(names(&app), ["c", "b", "a"]);
        press(&mut app, &b, &[key(KeyCode::Down)]);
        assert_eq!(app.current().unwrap().id, "b");
        press(&mut app, &b, &[ctrl('s')]);
        assert_eq!(calls(&b), ["sync", "reload"]);
        assert_eq!(names(&app), ["c", "b", "a"]);
        assert_eq!(app.current().unwrap().id, "b");
    }

    #[test]
    fn test_cancelled_unlock_stays_open() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend {
            unlock_fails: true,
            ..FakeBackend::default()
        };
        b.locked.set(true);
        press(&mut app, &b, &[key(KeyCode::Enter)]);
        assert_eq!(
            calls(&b),
            ["copy a-password(false)", "suspend", "unlock", "resume"]
        );
        assert_eq!(
            status(&app),
            Some((StatusKind::Err, "pinentry cancelled"))
        );
    }

    #[test]
    fn test_no_prompt_first_then_suspended_retry() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend {
            needs_master_password: true,
            ..FakeBackend::default()
        };
        press(&mut app, &b, &[key(KeyCode::Enter)]);
        assert_eq!(
            calls(&b),
            [
                "copy a-password(false)",
                "suspend",
                "copy a-password(true)",
                "resume",
                "record_usage a",
            ]
        );
        // a batch decrypt too: the details of the next entry
        let mut app = app_with(vec![login("a", "a"), login("b", "b")]);
        press(&mut app, &b, &[key(KeyCode::Down)]);
        assert_eq!(calls(&b), ["suspend", "resume"]);
        assert_eq!(app.details.len(), 5);
    }

    #[test]
    fn test_no_suspend_when_no_prompt_needed() {
        let mut app = app_with(vec![protected("a")]);
        let b = FakeBackend::default();
        press(&mut app, &b, &[key(KeyCode::Enter), ctrl('y'), ctrl('t')]);
        assert_eq!(
            calls(&b),
            [
                "copy a-password(false)",
                "record_usage a",
                "copy_text a-user",
                "record_usage a",
                "copy_totp(false)",
                "record_usage a",
            ]
        );
    }

    fn alt(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::ALT)
    }

    fn typed(app: &mut App, b: &FakeBackend, s: &str) {
        for c in s.chars() {
            press(app, b, &[key(KeyCode::Char(c))]);
        }
    }

    fn with_query(q: &str, cur: usize) -> (App, FakeBackend) {
        let mut app = app_with(vec![
            login("a", "ab"),
            login("b", "cd"),
            login("c", "ab cd"),
        ]);
        let b = FakeBackend::default();
        app.query = Zeroizing::new(q.to_string());
        app.query_cursor = cur;
        app.refilter(&b).unwrap();
        (app, b)
    }

    #[test]
    fn query_cursor_edits() {
        let mut app = app_with(vec![login("a", "gitlab")]);
        let b = FakeBackend::default();
        typed(&mut app, &b, "gitlab");
        press(&mut app, &b, &[key(KeyCode::Left); 3]);
        typed(&mut app, &b, "X");
        assert_eq!(app.query.as_str(), "gitXlab");
        press(&mut app, &b, &[ctrl('a')]);
        typed(&mut app, &b, "_");
        assert_eq!(app.query.as_str(), "_gitXlab");
        press(&mut app, &b, &[ctrl('e'), alt(KeyCode::Backspace)]);
        assert_eq!(app.query.as_str(), "_");

        let back = [
            alt(KeyCode::Left),
            alt(KeyCode::Char('b')),
            alt(KeyCode::Char('B')),
            ctrl_key(KeyCode::Left),
        ];
        let fwd = [
            alt(KeyCode::Right),
            alt(KeyCode::Char('f')),
            alt(KeyCode::Char('F')),
            ctrl_key(KeyCode::Right),
        ];
        for k in back {
            let (mut app, b) = with_query("ab cd", 5);
            press(&mut app, &b, &[k]);
            typed(&mut app, &b, "|");
            assert_eq!(app.query.as_str(), "ab |cd", "{k:?}");
        }
        for k in fwd {
            let (mut app, b) = with_query("ab cd", 0);
            press(&mut app, &b, &[k]);
            typed(&mut app, &b, "|");
            assert_eq!(app.query.as_str(), "ab| cd", "{k:?}");
        }
    }

    fn ctrl_key(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::CONTROL)
    }

    #[test]
    fn query_delete_keys() {
        let cases = [
            (key(KeyCode::Delete), "ab cd", 2, "abcd"),
            (ctrl('k'), "ab cd", 2, "ab"),
            (ctrl('u'), "ab cd", 3, "cd"),
            (ctrl('w'), "ab cd", 5, "ab "),
            (ctrl('h'), "ab cd", 5, "ab "),
            (alt(KeyCode::Char('d')), "ab cd", 0, " cd"),
            (ctrl_key(KeyCode::Delete), "ab cd", 0, " cd"),
            (alt(KeyCode::Delete), "ab cd", 0, " cd"),
            (ctrl_key(KeyCode::Backspace), "ab cd", 5, "ab "),
        ];
        for (k, q, cur, want) in cases {
            let (mut app, b) = with_query(q, cur);
            press(&mut app, &b, &[k]);
            assert_eq!(app.query.as_str(), want, "{k:?}");
            let expect = query::filter(want, &app.entries);
            assert_eq!(app.visible, expect, "{k:?}");
        }
    }

    #[test]
    fn ctrl_y_copies_username() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend::default();
        press(&mut app, &b, &[key(KeyCode::Enter), ctrl('y')]);
        assert!(calls(&b).iter().any(|c| c == "copy_text a-user"));
        press(&mut app, &b, &[ctrl('u')]);
        assert!(calls(&b).iter().all(|c| !c.starts_with("copy")));
    }

    #[test]
    fn noop_delete_keeps_selection() {
        let mut app = app_with(logins(4));
        let b = FakeBackend::default();
        press(&mut app, &b, &[key(KeyCode::Down), key(KeyCode::Down)]);
        press(&mut app, &b, &[ctrl('r')]);
        let revealed = app.revealed.clone();
        let details = app.details.len();
        assert_eq!(app.selected, 2);
        press(
            &mut app,
            &b,
            &[ctrl('u'), key(KeyCode::Backspace), key(KeyCode::Delete)],
        );
        press(&mut app, &b, &[key(KeyCode::Left)]);
        assert_eq!(app.selected, 2);
        assert_eq!(app.revealed, revealed);
        assert!(app.revealed.is_some());
        assert_eq!(app.details.len(), details);
    }

    #[test]
    fn home_end_still_move_list() {
        let mut app = app_with(vec![
            login("a", "aa"),
            login("b", "ab"),
            login("c", "ac"),
        ]);
        let b = FakeBackend::default();
        typed(&mut app, &b, "a");
        press(&mut app, &b, &[key(KeyCode::Tab), key(KeyCode::End)]);
        assert_eq!(app.selected, app.visible.len() - 1);
        assert_eq!((app.query.as_str(), app.query_cursor), ("a", 1));
        press(&mut app, &b, &[key(KeyCode::Home)]);
        assert_eq!(app.selected, 0);
    }

    #[test]
    fn query_cursor_clamped_after_external_clear() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend::default();
        app.query_cursor = 5;
        app.query = Zeroizing::new("ab".into());
        press(&mut app, &b, &[key(KeyCode::Left)]);
        assert!(app.query_cursor <= 2);
    }

    #[test]
    fn test_enter_in_details_copies_field_under_cursor() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend::default();
        // Name, Username, Password, URI, Notes
        press(
            &mut app,
            &b,
            &[
                key(KeyCode::Tab),
                key(KeyCode::Tab),
                key(KeyCode::Down),
                key(KeyCode::Enter),
                key(KeyCode::Down),
                key(KeyCode::Enter),
            ],
        );
        assert_eq!(app.focus, Focus::Details);
        assert_eq!(
            calls(&b),
            [
                "copy_text a-user",
                "record_usage a",
                "copy a-password(false)",
                "record_usage a",
            ]
        );
    }

    #[test]
    fn stale_reload_keeps_field_cursor() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend {
            entries: vec![login("a", "a")],
            ..FakeBackend::default()
        };
        let tab = key(KeyCode::Tab);
        let down = key(KeyCode::Down);
        press(&mut app, &b, &[tab, tab, down, down]);
        assert_eq!(app.field_cursor, 2);
        calls(&b);
        app.mark_stale();
        press(&mut app, &b, &[key(KeyCode::Enter)]);
        assert!(calls(&b).contains(&"copy a-password(false)".to_string()));
    }

    #[test]
    fn test_password_key_ignores_custom_password_field() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend::default();
        let entry = &mut app.db.entries[0];
        if let rbw::db::EntryData::Login { password, .. } = &mut entry.data {
            *password = None;
        }
        entry.fields.push(rbw::db::Field {
            ty: Some(rbw::api::FieldType::Text),
            name: Some("Password".to_string()),
            value: Some("a-custom".to_string()),
        });
        app.on_select(&b).unwrap();
        press(&mut app, &b, &[ctrl('p')]);
        assert_eq!(calls(&b), Vec::<String>::new());
        assert_eq!(status(&app), Some((StatusKind::Err, "no password")));
    }

    #[test]
    fn test_without_clipboard_copy_reports() {
        let mut app = app_with(vec![login("a", "a")]);
        app.clipboard = false;
        let b = FakeBackend::default();
        press(&mut app, &b, &[key(KeyCode::Enter), ctrl('p')]);
        assert_eq!(calls(&b), Vec::<String>::new());
        assert_eq!(status(&app), Some((StatusKind::Err, NO_CLIPBOARD)));
    }

    #[test]
    fn test_stale_reload_keeps_selection_and_query() {
        let entries = vec![login("a", "alpha"), login("b", "beta")];
        let mut app = app_with(entries.clone());
        let b = FakeBackend {
            entries,
            ..FakeBackend::default()
        };
        press(&mut app, &b, &[key(KeyCode::Down)]);
        app.mark_stale();
        press(&mut app, &b, &[key(KeyCode::F(1))]);
        assert_eq!(calls(&b), ["reload"]);
        assert_eq!(app.entries[app.visible[app.selected]].id, "b");
        assert!(app.help);
    }

    const CHANGED: (StatusKind, &str) =
        (StatusKind::Warn, "the vault changed, press again");

    fn no_user(id: &str) -> ListEntry {
        ListEntry {
            user: None,
            ..login(id, id)
        }
    }

    fn cursor_on(app: &mut App, label: &str, nth: usize) {
        app.focus = Focus::Details;
        app.field_cursor = app
            .details
            .iter()
            .enumerate()
            .filter(|(_, f)| f.label == label)
            .nth(nth)
            .unwrap()
            .0;
    }

    #[test]
    fn sync_gone_item_flushes() {
        let mut app = app_with(vec![login("a", "Alpha"), login("b", "Beta")]);
        let b = FakeBackend {
            entries: vec![login("a", "Alpha")],
            ..fake()
        };
        press(&mut app, &b, &[key(KeyCode::Down)]);
        calls(&b);
        press(&mut app, &b, &[ctrl('s')]);
        assert_eq!(calls(&b), ["sync", "reload", "flush_input"]);
        assert_eq!(status(&app), Some(CHANGED));
    }

    #[test]
    fn sync_field_gone_flushes() {
        let mut app = app_with(vec![login("b", "Beta")]);
        let b = FakeBackend {
            entries: vec![no_user("b")],
            ..fake()
        };
        cursor_on(&mut app, "Username", 0);
        calls(&b);
        press(&mut app, &b, &[ctrl('s')]);
        assert_eq!(calls(&b), ["sync", "reload", "flush_input"]);
        assert_eq!(status(&app), Some(CHANGED));
    }

    #[test]
    fn sync_unrelated_change() {
        let mut app = app_with(vec![login("a", "Alpha"), login("b", "Beta")]);
        let b = FakeBackend {
            entries: vec![login("b", "Beta")],
            ..fake()
        };
        press(&mut app, &b, &[key(KeyCode::Down)]);
        calls(&b);
        press(&mut app, &b, &[ctrl('s')]);
        assert_eq!(calls(&b), ["sync", "reload"]);
        assert_eq!(status(&app), Some((StatusKind::Ok, "synced")));
        assert_eq!(app.current().unwrap().id, "b");
    }

    #[test]
    fn sync_first_items() {
        let mut app = app_with(vec![]);
        let b = FakeBackend {
            entries: vec![login("a", "Alpha")],
            ..fake()
        };
        press(&mut app, &b, &[ctrl('s')]);
        assert!(calls(&b).contains(&"flush_input".to_string()));
        assert_eq!(status(&app), Some((StatusKind::Ok, "synced")));
    }

    #[test]
    fn sync_reload_error_stays() {
        let mut app = app_with(vec![login("a", "Alpha")]);
        let b = FakeBackend {
            reload_fails: std::cell::Cell::new(true),
            ..fake()
        };
        press(&mut app, &b, &[ctrl('s')]);
        assert_eq!(status(&app), Some((StatusKind::Err, "disk")));
    }

    #[test]
    fn stale_gone_item_ignores_key() {
        let mut app = app_with(vec![login("a", "Alpha"), login("b", "Beta")]);
        let b = FakeBackend {
            entries: vec![login("a", "Alpha")],
            ..FakeBackend::default()
        };
        press(&mut app, &b, &[key(KeyCode::Down)]);
        calls(&b);
        app.mark_stale();
        press(&mut app, &b, &[ctrl('p')]);
        assert!(!calls(&b).iter().any(|c| c.starts_with("copy")));
        assert_eq!(status(&app), Some(CHANGED));
        press(&mut app, &b, &[ctrl('p')]);
        assert!(calls(&b).contains(&"copy a-password(false)".to_string()));
    }

    #[test]
    fn stale_field_moved_enter_copies_it() {
        let mut app = app_with(vec![no_user("a")]);
        let b = FakeBackend {
            entries: vec![login("a", "a")],
            ..FakeBackend::default()
        };
        cursor_on(&mut app, "Password", 0);
        app.mark_stale();
        press(&mut app, &b, &[key(KeyCode::Enter)]);
        assert!(calls(&b).contains(&"copy a-password(false)".to_string()));
    }

    #[test]
    fn stale_field_gone_ignores_enter() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend {
            entries: vec![no_user("a")],
            ..FakeBackend::default()
        };
        cursor_on(&mut app, "Username", 0);
        app.mark_stale();
        press(&mut app, &b, &[key(KeyCode::Enter)]);
        assert!(!calls(&b).iter().any(|c| c.starts_with("copy")));
        assert_eq!(status(&app), Some(CHANGED));
    }

    #[test]
    fn stale_second_same_label_kept() {
        let twice = |user: bool| ListEntry {
            field_names: vec!["x".into(), "x".into()],
            ..if user { login("a", "a") } else { no_user("a") }
        };
        let mut app = app_with(vec![twice(false)]);
        let b = FakeBackend {
            entries: vec![twice(true)],
            ..FakeBackend::default()
        };
        cursor_on(&mut app, "x", 1);
        app.mark_stale();
        press(&mut app, &b, &[key(KeyCode::Enter)]);
        let x = |i: usize| app.details[i].label == "x";
        assert!(x(app.field_cursor) && x(app.field_cursor - 1));
    }

    #[test]
    fn stale_shifted_same_label_drops_key() {
        let names = |n: usize| ListEntry {
            field_names: vec!["code".into(); n],
            ..login("a", "a")
        };
        let mut app = app_with(vec![names(3)]);
        let b = FakeBackend {
            entries: vec![names(2)],
            ..FakeBackend::default()
        };
        cursor_on(&mut app, "code", 1);
        app.mark_stale();
        press(&mut app, &b, &[key(KeyCode::Enter)]);
        assert!(!calls(&b).iter().any(|c| c.starts_with("copy")));
        assert_eq!(status(&app), Some(CHANGED));
    }

    #[test]
    fn stale_unrelated_change_key_acts() {
        let mut app = app_with(vec![login("a", "Alpha"), login("b", "Beta")]);
        let b = FakeBackend {
            entries: vec![
                login("a", "Alpha"),
                login("b", "Beta"),
                login("c", "Gamma"),
            ],
            ..FakeBackend::default()
        };
        press(&mut app, &b, &[key(KeyCode::Down)]);
        calls(&b);
        app.mark_stale();
        press(&mut app, &b, &[ctrl('p')]);
        assert!(calls(&b).contains(&"copy b-password(false)".to_string()));
    }

    #[test]
    fn folder_download_starts_on_tick_after_a_reload() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend::default();
        app.mark_stale();
        press(&mut app, &b, &[key(KeyCode::F(1))]);
        assert_eq!(calls(&b), ["reload"]);
        app.tick(&b);
        assert_eq!(calls(&b), ["prefetch_folders"]);
        app.tick(&b);
        assert_eq!(calls(&b), Vec::<String>::new());
    }

    #[test]
    fn folder_download_starts_after_edit_open_and_before_folders() {
        let b = FakeBackend {
            log_folders: true,
            ..edit_fake()
        };
        let mut app = app_with(b.entries.clone());
        app.mark_stale();
        press(&mut app, &b, &[key(KeyCode::F(2))]);
        assert_eq!(
            calls(&b),
            ["reload", "edit_open(false)", "prefetch_folders", "folders"]
        );
        app.tick(&b);
        assert_eq!(calls(&b), Vec::<String>::new());
    }

    #[test]
    fn failed_reload_starts_no_folder_download() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend {
            reload_fails: std::cell::Cell::new(true),
            ..FakeBackend::default()
        };
        app.mark_stale();
        press(&mut app, &b, &[key(KeyCode::F(1))]);
        calls(&b);
        app.tick(&b);
        assert_eq!(calls(&b), Vec::<String>::new());
    }

    #[test]
    fn stale_failed_reload_keeps_error() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend {
            reload_fails: std::cell::Cell::new(true),
            ..FakeBackend::default()
        };
        app.mark_stale();
        press(&mut app, &b, &[key(KeyCode::F(1))]);
        assert!(app.help);
        assert_eq!(status(&app), Some((StatusKind::Err, "disk")));
    }

    #[test]
    fn stale_change_keeps_form_key() {
        let mut app = app_with(vec![login("a", "Alpha"), login("b", "Beta")]);
        let b = FakeBackend {
            entries: vec![login("a", "Alpha")],
            ..fake()
        };
        press(&mut app, &b, &[key(KeyCode::Down)]);
        open_form(&mut app, &b, false, "ab");
        app.mark_stale();
        press(&mut app, &b, &[key(KeyCode::Char('z'))]);
        assert_eq!(form(&app).draft().name.as_str(), "abz");
    }

    #[test]
    fn stale_locked_ctrl_c_quits() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend::default();
        b.locked.set(true);
        app.mark_stale();
        assert_eq!(app.handle_key(ctrl('c'), &b).unwrap(), Outcome::Quit);
        assert_eq!(calls(&b), Vec::<String>::new());
    }

    #[test]
    fn stale_locked_esc_quits() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend::default();
        b.locked.set(true);
        app.mark_stale();
        assert_eq!(
            app.handle_key(key(KeyCode::Esc), &b).unwrap(),
            Outcome::Quit
        );
        assert_eq!(calls(&b), Vec::<String>::new());
    }

    #[test]
    fn stale_locked_ctrl_l_only_locks() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend::default();
        b.locked.set(true);
        app.mark_stale();
        app.handle_key(ctrl('l'), &b).unwrap();
        assert_eq!(calls(&b), ["lock"]);
        assert!(app.stale);
    }

    #[test]
    fn stale_esc_with_query_reloads() {
        let entries = vec![login("a", "alpha"), login("b", "beta")];
        let mut app = app_with(entries.clone());
        let b = FakeBackend {
            entries,
            ..FakeBackend::default()
        };
        press(
            &mut app,
            &b,
            &[key(KeyCode::Char('a')), key(KeyCode::Char('l'))],
        );
        calls(&b);
        app.mark_stale();
        press(&mut app, &b, &[key(KeyCode::Esc)]);
        assert_eq!(calls(&b), ["reload"]);
        assert!(app.query.is_empty());
    }

    #[test]
    fn stale_popup_ctrl_l_only_locks() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend::default();
        press(&mut app, &b, &[ctrl('n')]);
        assert!(app.popup.is_some());
        calls(&b);
        b.locked.set(true);
        app.mark_stale();
        app.handle_key(ctrl('l'), &b).unwrap();
        assert_eq!(calls(&b), ["lock"]);
    }

    fn screen(app: &App) -> String {
        let mut t = ratatui::Terminal::new(
            ratatui::backend::TestBackend::new(100, 20),
        )
        .unwrap();
        t.draw(|f| super::super::draw::draw(f, app)).unwrap();
        t.backend()
            .buffer()
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect()
    }

    #[test]
    fn test_agent_lock_drops_revealed() {
        let mut app = app_with(vec![ListEntry {
            has_totp: true,
            ..login("a", "a")
        }]);
        let b = FakeBackend::default();
        press(&mut app, &b, &[ctrl('r')]);
        assert!(screen(&app).contains("a-password"));
        // the agent locks on its own, or `rbw lock` elsewhere
        b.locked.set(true);
        app.tick(&b);
        assert!(app.revealed.is_some(), "checked at most every LOCK_CHECK");
        app.lock_checked -= LOCK_CHECK;
        app.tick(&b);
        assert!(app.revealed.is_none() && app.totp.is_none());
        let shown = screen(&app);
        assert!(!shown.contains("a-password") && !shown.contains("123456"));
        // no TOTP fetch on a locked agent
        calls(&b);
        app.tick(&b);
        assert_eq!(calls(&b), Vec::<String>::new());
    }

    #[test]
    fn test_bad_totp_seed_still_reveals() {
        let mut app = app_with(vec![ListEntry {
            has_totp: true,
            ..login("a", "a")
        }]);
        let b = FakeBackend {
            bad_seed: true,
            ..FakeBackend::default()
        };
        press(&mut app, &b, &[ctrl('r')]);
        assert!(app.revealed.is_some() && app.totp.is_none());
        assert_eq!(
            status(&app),
            Some((StatusKind::Err, "TOTP: invalid base32"))
        );
        assert!(app.totp_paused);
    }

    #[test]
    fn test_details_scroll_follows_cursor_and_pages() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend::default();
        // a long field, as an SSH key; the notes come after it
        let lines: Vec<_> =
            (0..60).map(|n| format!("key-line-{n}")).collect();
        app.db.entries[0].fields.push(rbw::db::Field {
            ty: Some(rbw::api::FieldType::Text),
            name: Some("Key".to_string()),
            value: Some(lines.join("\n")),
        });
        app.on_select(&b).unwrap();
        press(
            &mut app,
            &b,
            &[ctrl('r'), key(KeyCode::Tab), key(KeyCode::Tab)],
        );
        assert_eq!(app.focus, Focus::Details);
        let shown = screen(&app);
        assert!(shown.contains("Username:") && !shown.contains("Notes:"));
        // the last field, below the long one, comes into view
        press(&mut app, &b, &[key(KeyCode::End)]);
        let shown = screen(&app);
        assert!(shown.contains("Notes: a-notes"));
        assert!(!shown.contains("Username:"));
        // back up to the key: its start, not the rows above
        press(&mut app, &b, &[key(KeyCode::Up)]);
        let shown = screen(&app);
        assert!(shown.contains("key-line-0 ") && !shown.contains("Notes:"));
        // PgDn reads on through the key
        press(&mut app, &b, &[key(KeyCode::PageDown); 4]);
        assert!(screen(&app).contains("key-line-45"));
        press(&mut app, &b, &[key(KeyCode::Home)]);
        let shown = screen(&app);
        assert!(
            shown.contains("Username:") && !shown.contains("key-line-45")
        );
    }

    #[test]
    fn test_keys_do_nothing_while_help_is_open() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend::default();
        press(
            &mut app,
            &b,
            &[key(KeyCode::F(1)), key(KeyCode::Char('x')), ctrl('p')],
        );
        assert!(app.help && app.query.is_empty());
        assert_eq!(calls(&b), Vec::<String>::new());
        press(&mut app, &b, &[key(KeyCode::Esc)]);
        assert!(!app.help);
        press(&mut app, &b, &[key(KeyCode::F(1)), key(KeyCode::F(1))]);
        assert!(!app.help);
    }

    #[test]
    fn test_failed_stale_reload_is_retried() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend {
            unlock_fails: true,
            ..FakeBackend::default()
        };
        app.mark_stale();
        b.locked.set(true);
        press(&mut app, &b, &[key(KeyCode::Tab)]);
        assert_eq!(calls(&b), ["reload", "suspend", "unlock", "resume"]);
        b.locked.set(false);
        press(&mut app, &b, &[key(KeyCode::Tab)]);
        assert_eq!(calls(&b), ["reload"]);
        press(&mut app, &b, &[key(KeyCode::Tab)]);
        assert_eq!(calls(&b), Vec::<String>::new());
    }

    #[test]
    fn test_retry_fail_not_fatal() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend {
            copy_fails: true,
            ..FakeBackend::default()
        };
        b.locked.set(true);
        press(&mut app, &b, &[ctrl('p')]);
        assert!(calls(&b).iter().any(|c| c == "unlock"));
        assert_eq!(status(&app), Some((StatusKind::Err, "copy failed")));
    }

    #[test]
    fn test_locked_select_unlocks() {
        let mut app = app_with(logins(4));
        let b = FakeBackend::default();
        b.locked.set(true);
        press(&mut app, &b, &[key(KeyCode::Down)]);
        assert_eq!(calls(&b), ["suspend", "unlock", "resume"]);
        assert!(!app.details.is_empty());
        press(&mut app, &b, &[key(KeyCode::Enter)]);
        let c = calls(&b);
        assert!(c.iter().any(|c| c.starts_with("copy ")));
        assert!(!c.iter().any(|c| c == "unlock"));
    }

    fn unlocks(b: &FakeBackend) -> usize {
        calls(b).iter().filter(|c| *c == "unlock").count()
    }

    #[test]
    fn test_ctrl_r_hides_after_stale_reload() {
        let mut app = app_with(vec![protected("a")]);
        let b = FakeBackend {
            entries: vec![protected("a")],
            ..FakeBackend::default()
        };
        press(&mut app, &b, &[ctrl('r')]);
        assert!(app.revealed.is_some());
        calls(&b);
        app.mark_stale();
        let before = b.decrypts.get();
        press(&mut app, &b, &[ctrl('r')]);
        assert!(app.revealed.is_none());
        // the reload's own: entries and details
        assert_eq!(b.decrypts.get() - before, 2);
        assert!(!calls(&b).iter().any(|c| c.starts_with("totp(")));
    }

    #[test]
    fn test_declined_unlock_enter_retries() {
        let mut app = app_with(logins(4));
        let mut b = FakeBackend {
            unlock_fails: true,
            ..FakeBackend::default()
        };
        b.locked.set(true);
        press(&mut app, &b, &[key(KeyCode::Down)]);
        let first = unlocks(&b);
        b.unlock_fails = false;
        press(&mut app, &b, &[key(KeyCode::Enter)]);
        let c = calls(&b);
        assert_eq!(first + c.iter().filter(|c| *c == "unlock").count(), 2);
        assert!(c.iter().any(|c| c.starts_with("copy ")));
    }

    #[test]
    fn test_empty_details_unlocked_no_retry() {
        let mut app = app_with(logins(4));
        let b = FakeBackend {
            decrypt_fails: true,
            ..FakeBackend::default()
        };
        press(&mut app, &b, &[key(KeyCode::Down)]);
        assert!(app.details.is_empty() && !app.unlock_declined);
        let before = b.decrypts.get();
        press(&mut app, &b, &[key(KeyCode::Enter)]);
        assert_eq!(b.decrypts.get(), before);
    }

    #[test]
    fn test_declined_no_reprompt() {
        for stays_locked in [false, true] {
            let mut app = app_with(logins(4));
            let b = FakeBackend {
                unlock_fails: !stays_locked,
                stays_locked,
                ..FakeBackend::default()
            };
            b.locked.set(true);
            let down = key(KeyCode::Down);
            press(&mut app, &b, &[down, down, down]);
            assert_eq!(unlocks(&b), 1, "stays_locked {stays_locked}");
            assert_eq!(app.selected, 3);
            if !stays_locked {
                press(&mut app, &b, &[ctrl('p')]);
                assert_eq!(unlocks(&b), 1);
            }
        }
    }

    #[test]
    fn test_declined_clears_once_decrypting_works() {
        let mut app = app_with(logins(6));
        let b = FakeBackend {
            unlock_fails: true,
            ..FakeBackend::default()
        };
        b.locked.set(true);
        let down = key(KeyCode::Down);
        press(&mut app, &b, &[down]);
        assert_eq!(unlocks(&b), 1);
        b.locked.set(false);
        press(&mut app, &b, &[down]);
        b.locked.set(true);
        press(&mut app, &b, &[down]);
        assert_eq!(unlocks(&b), 1);
    }

    #[test]
    fn test_locked_reload_unlocks() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend {
            entries: logins(2),
            ..FakeBackend::default()
        };
        b.locked.set(true);
        app.mark_stale();
        press(&mut app, &b, &[key(KeyCode::Tab)]);
        assert_eq!(
            calls(&b),
            ["reload", "suspend", "unlock", "resume", "reload"]
        );
        assert_eq!(app.entries.len(), 2);
    }

    #[test]
    fn test_reload_decrypt_locked() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend {
            entries: logins(2),
            reload_ignores_lock: true,
            ..FakeBackend::default()
        };
        b.locked.set(true);
        app.mark_stale();
        press(&mut app, &b, &[key(KeyCode::Tab)]);
        assert_eq!(unlocks(&b), 1);
        assert_eq!(app.entries.len(), 2);
    }

    #[test]
    fn test_reload_cancel_keeps_list() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend {
            entries: logins(2),
            unlock_fails: true,
            ..FakeBackend::default()
        };
        b.locked.set(true);
        assert!(app.reload(&b).is_err());
        assert_eq!(unlocks(&b), 1);
        assert_eq!(app.entries.len(), 1);
        assert_eq!(app.entries[0].id, "a");
    }

    #[test]
    fn test_stale_declined_no_reprompt() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend {
            unlock_fails: true,
            ..FakeBackend::default()
        };
        b.locked.set(true);
        app.mark_stale();
        let tab = key(KeyCode::Tab);
        press(&mut app, &b, &[tab, tab, tab]);
        assert_eq!(unlocks(&b), 1);
    }

    fn frame(app: &App, w: u16, h: u16) {
        let mut t =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(w, h))
                .unwrap();
        t.draw(|f| super::super::draw::draw(f, app)).unwrap();
    }

    fn mouse(kind: MouseEventKind, x: u16, y: u16) -> MouseEvent {
        MouseEvent {
            kind,
            column: x,
            row: y,
            modifiers: KeyModifiers::NONE,
        }
    }

    fn send(
        app: &mut App,
        b: &FakeBackend,
        kind: MouseEventKind,
        x: u16,
        y: u16,
    ) {
        assert_eq!(
            app.handle_mouse(mouse(kind, x, y), b).unwrap(),
            Outcome::Continue
        );
    }

    fn click(app: &mut App, b: &FakeBackend, x: u16, y: u16) {
        send(app, b, MouseEventKind::Down(MouseButton::Left), x, y);
    }

    fn right(app: &mut App, b: &FakeBackend, x: u16, y: u16) {
        send(app, b, MouseEventKind::Down(MouseButton::Right), x, y);
    }

    fn wheel(app: &mut App, b: &FakeBackend, up: bool, x: u16, y: u16) {
        let kind = if up {
            MouseEventKind::ScrollUp
        } else {
            MouseEventKind::ScrollDown
        };
        send(app, b, kind, x, y);
    }

    fn logins(n: usize) -> Vec<ListEntry> {
        (0..n)
            .map(|i| login(&format!("i{i}"), &format!("n{i:02}")))
            .collect()
    }

    // (x, y) of visible list row `k`
    fn row(app: &App, k: u16) -> (u16, u16) {
        let l = app.hits.borrow().list;
        (l.x + 1, l.y + k)
    }

    fn copies(b: &FakeBackend) -> Vec<String> {
        calls(b)
            .into_iter()
            .filter(|c| c.starts_with("copy"))
            .collect()
    }

    #[test]
    fn test_click_list_row_selects_and_focuses() {
        let mut app = app_with(logins(5));
        let b = FakeBackend::default();
        frame(&app, 100, 30);
        let (x, y) = row(&app, 2);
        click(&mut app, &b, x, y);
        assert_eq!(app.focus, Focus::List);
        assert_eq!(app.selected, 2);
    }

    fn many_folders() -> App {
        let mut es: Vec<ListEntry> = (0..17)
            .map(|i| ListEntry {
                folder: Some(format!("f{i:02}")),
                ..login(&format!("a{i}"), &format!("n{i}"))
            })
            .collect();
        es.push(login("z", "nofolder"));
        let mut app = app_with(es);
        app.view = View::Folder(None);
        app
    }

    #[test]
    fn test_sidebar_click_offset() {
        let mut app = many_folders();
        let b = FakeBackend::default();
        frame(&app, 100, 12);
        let k = app.sidebar_offset.get();
        assert!(k > 0);
        let s = app.hits.borrow().sidebar;
        click(&mut app, &b, s.x, s.y + 2);
        let want = sidebar::views(&app.entries).remove(k + 2).0;
        assert_eq!(app.view, want);
    }

    #[test]
    fn test_sidebar_selected_visible() {
        let app = many_folders();
        let mut t = ratatui::Terminal::new(
            ratatui::backend::TestBackend::new(100, 12),
        )
        .unwrap();
        t.draw(|f| super::super::draw::draw(f, &app)).unwrap();
        let text: String = t
            .backend()
            .buffer()
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect();
        assert!(text.contains("No folder"));
    }

    #[test]
    fn test_click_sidebar_view_refilters() {
        let note = ListEntry {
            kind: Kind::Note,
            ..login("n", "note")
        };
        let mut app = app_with(vec![login("a", "a"), note]);
        let b = FakeBackend::default();
        frame(&app, 100, 30);
        let notes = View::Kind(Kind::Note);
        let i = sidebar::views(&app.entries)
            .iter()
            .position(|(v, _, _)| *v == notes)
            .unwrap();
        let s = app.hits.borrow().sidebar;
        click(&mut app, &b, s.x, s.y + u16::try_from(i).unwrap());
        assert_eq!(app.focus, Focus::Sidebar);
        assert_eq!(app.view, notes);
        assert_eq!(app.visible.len(), 1);
    }

    #[test]
    fn test_click_selected_view_keeps_selection() {
        let mut app = app_with(logins(5));
        let b = FakeBackend::default();
        app.selected = 2;
        frame(&app, 100, 30);
        let s = app.hits.borrow().sidebar;
        click(&mut app, &b, s.x, s.y);
        assert_eq!(app.view, View::All);
        assert_eq!(app.selected, 2);
    }

    #[test]
    fn test_click_field_moves_cursor() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend::default();
        frame(&app, 100, 30);
        let (d, f) = {
            let h = app.hits.borrow();
            (h.details, h.fields[1])
        };
        app.details_scroll.set(3);
        click(&mut app, &b, d.x, f.0);
        assert_eq!(app.focus, Focus::Details);
        assert_eq!(app.field_cursor, f.2);
        assert_eq!(app.details_scroll.get(), 0);
    }

    #[test]
    fn test_right_click_field_copies_it() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend::default();
        frame(&app, 100, 30);
        let (d, f) = {
            let h = app.hits.borrow();
            (h.details, h.fields[2])
        };
        assert_ne!(f.2, app.field_cursor);
        right(&mut app, &b, d.x, f.0);
        assert_eq!(app.field_cursor, f.2);
        assert_eq!(copies(&b).len(), 1);
        let label = app.details[f.2].label.to_lowercase();
        assert_eq!(
            app.status,
            Some((StatusKind::Ok, format!("copied {label}")))
        );
    }

    #[test]
    fn test_click_search_focuses_search() {
        let mut app = app_with(logins(2));
        let b = FakeBackend::default();
        app.focus = Focus::List;
        frame(&app, 100, 30);
        let s = app.hits.borrow().search;
        click(&mut app, &b, s.x, s.y);
        assert_eq!(app.focus, Focus::Search);
    }

    #[test]
    fn test_double_click_copies() {
        let mut app = app_with(logins(3));
        let b = FakeBackend::default();
        frame(&app, 100, 30);
        let (x, y) = row(&app, 1);
        click(&mut app, &b, x, y);
        frame(&app, 100, 30);
        click(&mut app, &b, x, y);
        assert_eq!(copies(&b), ["copy i1-password(false)"]);
    }

    #[test]
    fn test_slow_double_click_does_not_copy() {
        let mut app = app_with(logins(3));
        let b = FakeBackend::default();
        frame(&app, 100, 30);
        let (x, y) = row(&app, 1);
        click(&mut app, &b, x, y);
        app.last_click.as_mut().unwrap().0 -=
            std::time::Duration::from_millis(500);
        frame(&app, 100, 30);
        click(&mut app, &b, x, y);
        assert_eq!(copies(&b), Vec::<String>::new());
    }

    #[test]
    fn test_third_click_starts_new_pair() {
        let mut app = app_with(logins(3));
        let b = FakeBackend::default();
        frame(&app, 100, 30);
        let (x, y) = row(&app, 1);
        for _ in 0..3 {
            click(&mut app, &b, x, y);
            frame(&app, 100, 30);
        }
        assert_eq!(copies(&b).len(), 1);
    }

    #[test]
    fn test_key_between_clicks_breaks_double() {
        let mut app = app_with(logins(3));
        let b = FakeBackend::default();
        frame(&app, 100, 30);
        let (x, y) = row(&app, 1);
        click(&mut app, &b, x, y);
        press(&mut app, &b, &[key(KeyCode::Down)]);
        frame(&app, 100, 30);
        click(&mut app, &b, x, y);
        assert_eq!(copies(&b), Vec::<String>::new());
    }

    #[test]
    fn test_double_click_scrolled_list_copies_clicked_row() {
        let mut app = app_with(logins(40));
        let b = FakeBackend::default();
        press(&mut app, &b, &[key(KeyCode::Tab), key(KeyCode::End)]);
        press(&mut app, &b, &[key(KeyCode::Up); 4]);
        assert_eq!((app.focus, app.selected), (Focus::List, 35));
        frame(&app, 100, 30);
        let want = app.list_offset.get() + 2;
        assert_ne!(want, 35);
        let (x, y) = row(&app, 2);
        click(&mut app, &b, x, y);
        frame(&app, 100, 30);
        click(&mut app, &b, x, y);
        let id = &app.entries[app.visible[want]].id;
        assert_eq!(copies(&b), [format!("copy {id}-password(false)")]);
        assert_eq!(app.selected, want);
    }

    #[test]
    fn test_right_click_row_selects_and_copies() {
        let mut app = app_with(logins(5));
        let b = FakeBackend::default();
        frame(&app, 100, 30);
        let (x, y) = row(&app, 3);
        right(&mut app, &b, x, y);
        assert_eq!(app.selected, 3);
        assert_eq!(copies(&b).len(), 1);
    }

    #[test]
    fn test_double_click_view_focuses_list() {
        let mut app = app_with(logins(2));
        let b = FakeBackend::default();
        frame(&app, 100, 30);
        let s = app.hits.borrow().sidebar;
        click(&mut app, &b, s.x, s.y);
        frame(&app, 100, 30);
        click(&mut app, &b, s.x, s.y);
        assert_eq!(app.focus, Focus::List);
        assert_eq!(copies(&b), Vec::<String>::new());
    }

    #[test]
    fn test_click_on_blank_copies_nothing() {
        let mut app = app_with(logins(2));
        let b = FakeBackend::default();
        frame(&app, 100, 30);
        let h = app.hits.borrow().clone();
        let spots = [
            ((h.list.x, h.list.y + 2), Some(Focus::List)),
            ((h.search.x, h.search.y), Some(Focus::Search)),
            ((h.list.x, h.list.y - 1), Some(Focus::List)),
            ((h.list.x, h.list_area.bottom()), None),
            ((h.details.x, h.details.y), Some(Focus::Details)),
        ];
        for ((x, y), focus) in spots {
            app.focus = Focus::Sidebar;
            right(&mut app, &b, x, y);
            frame(&app, 100, 30);
            click(&mut app, &b, x, y);
            frame(&app, 100, 30);
            click(&mut app, &b, x, y);
            frame(&app, 100, 30);
            assert_eq!(app.focus, focus.unwrap_or(Focus::Sidebar));
            assert_eq!(copies(&b), Vec::<String>::new(), "{x},{y}");
        }
    }

    #[test]
    fn test_click_selected_row_keeps_revealed() {
        let mut app = app_with(logins(2));
        let b = FakeBackend::default();
        press(&mut app, &b, &[ctrl('r')]);
        frame(&app, 100, 30);
        let (x, y) = row(&app, 0);
        click(&mut app, &b, x, y);
        assert!(app.revealed.is_some());
    }

    #[test]
    fn test_wheel_moves_cursor_under_pointer() {
        let mut app = app_with(logins(3));
        let b = FakeBackend::default();
        frame(&app, 100, 30);
        let (x, y) = row(&app, 0);
        wheel(&mut app, &b, false, x, y);
        assert_eq!((app.focus, app.selected), (Focus::List, 1));
        frame(&app, 100, 30);
        let d = app.hits.borrow().details;
        wheel(&mut app, &b, false, d.x, d.y);
        assert_eq!((app.focus, app.field_cursor), (Focus::Details, 1));
    }

    #[test]
    fn test_wheel_outside_panes_does_nothing() {
        let mut app = app_with(logins(3));
        let b = FakeBackend::default();
        app.focus = Focus::List;
        frame(&app, 100, 30);
        let h = app.hits.borrow().clone();
        let bar = h.details_area.bottom();
        for (x, y) in [(h.search.x, h.search.y), (1, bar), (1, bar + 1)] {
            wheel(&mut app, &b, false, x, y);
            assert_eq!((app.focus, app.selected), (Focus::List, 0));
        }
    }

    #[test]
    fn test_click_closes_help() {
        let mut app = app_with(logins(3));
        let b = FakeBackend::default();
        frame(&app, 100, 30);
        let (x, y) = row(&app, 1);
        app.help = true;
        click(&mut app, &b, x, y);
        assert!(!app.help);
        frame(&app, 100, 30);
        click(&mut app, &b, x, y);
        assert_eq!(copies(&b), Vec::<String>::new());
        app.help = true;
        right(&mut app, &b, x, y);
        assert!(!app.help);
        app.help = true;
        let before = (app.focus, app.selected);
        wheel(&mut app, &b, false, x, y);
        assert!(app.help);
        assert_eq!((app.focus, app.selected), before);
    }

    #[test]
    fn test_click_closes_help_when_stale() {
        let entries = logins(3);
        let mut app = app_with(entries.clone());
        let b = FakeBackend {
            entries,
            ..FakeBackend::default()
        };
        frame(&app, 100, 30);
        let (x, y) = row(&app, 1);
        app.help = true;
        app.mark_stale();
        click(&mut app, &b, x, y);
        assert!(!app.help);
        assert!(calls(&b).contains(&"reload".to_string()));
        assert_eq!(app.status, None);
    }

    #[test]
    fn test_stale_reload_swallows_click() {
        let entries = logins(3);
        let mut app = app_with(entries.clone());
        let b = FakeBackend {
            entries,
            ..FakeBackend::default()
        };
        frame(&app, 100, 30);
        let (x, y) = row(&app, 1);
        app.mark_stale();
        right(&mut app, &b, x, y);
        assert_eq!(calls(&b), ["reload"]);
        assert_eq!((app.selected, app.visible.len()), (0, 3));
    }

    #[test]
    fn test_tiny_terminal_no_panic() {
        let mut app = app_with(logins(3));
        let b = FakeBackend::default();
        for (w, h) in [(1, 1), (30, 8)] {
            frame(&app, w, h);
            click(&mut app, &b, 0, 0);
            right(&mut app, &b, 0, 0);
            wheel(&mut app, &b, false, 0, 0);
        }
    }

    #[test]
    fn test_click_scrolled_details_field() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = FakeBackend::default();
        app.details = (0..30)
            .map(|i| Field {
                label: format!("L{i}"),
                custom: false,
                value: FieldValue::Plain(if i == 25 {
                    "x".repeat(300)
                } else {
                    format!("v{i}")
                }),
            })
            .collect();
        app.focus = Focus::Details;
        app.field_cursor = 27;
        frame(&app, 100, 30);
        let (d, f) = {
            let h = app.hits.borrow();
            (h.details, h.fields[0])
        };
        assert_ne!(f.2, 27);
        click(&mut app, &b, d.x, f.0);
        assert_eq!((app.focus, app.field_cursor), (Focus::Details, f.2));
    }

    #[test]
    fn test_failed_reload_click_still_acts() {
        let mut app = app_with(logins(3));
        let b = FakeBackend {
            unlock_fails: true,
            ..FakeBackend::default()
        };
        frame(&app, 100, 30);
        let (x, y) = row(&app, 1);
        b.locked.set(true);
        app.mark_stale();
        click(&mut app, &b, x, y);
        assert_eq!(app.selected, 1);
        assert_eq!(calls(&b).iter().filter(|c| *c == "unlock").count(), 1);
    }

    #[test]
    fn test_click_protected_row_suspends() {
        let mut app = app_with(vec![protected("a"), protected("b")]);
        let b = FakeBackend {
            needs_master_password: true,
            ..FakeBackend::default()
        };
        frame(&app, 100, 30);
        let (x, y) = row(&app, 1);
        click(&mut app, &b, x, y);
        assert_eq!(calls(&b), ["suspend", "resume"]);
        assert_eq!(app.selected, 1);
    }

    #[test]
    fn test_counted() {
        use MouseButton::{Left, Middle, Right};
        use MouseEventKind::{Down, Drag, Moved, ScrollDown, ScrollUp, Up};
        for kind in [Down(Left), Down(Right), ScrollUp, ScrollDown] {
            assert!(counted(mouse(kind, 0, 0)), "{kind:?}");
        }
        for kind in [Up(Left), Drag(Left), Moved, Down(Middle)] {
            assert!(!counted(mouse(kind, 0, 0)), "{kind:?}");
        }
    }

    fn chars(s: &str) -> Vec<KeyEvent> {
        s.chars().map(|c| key(KeyCode::Char(c))).collect()
    }

    // the folder list `Backend::folders` returns (Ruling 1)
    fn fake() -> FakeBackend {
        FakeBackend {
            folders: vec![("f1-id".into(), "f1".into())],
            ..FakeBackend::default()
        }
    }

    fn form(app: &App) -> &Form {
        match &app.popup {
            Some(Popup::Form { form, .. }) => form,
            _ => panic!("no form open"),
        }
    }

    fn generator(app: &App) -> Option<&Generator> {
        match &app.popup {
            Some(Popup::Form { generator, .. }) => generator.as_ref(),
            _ => None,
        }
    }

    // Ctrl+N, Enter on Login (or on Secure note), then the name typed
    fn open_form(app: &mut App, b: &FakeBackend, note: bool, name: &str) {
        press(app, b, &[ctrl('n')]);
        if note {
            press(app, b, &[key(KeyCode::Down)]);
        }
        press(app, b, &[key(KeyCode::Enter)]);
        press(app, b, &chars(name));
    }

    // a login form with the generator open on its password row
    fn open_generator(app: &mut App, b: &FakeBackend, name: &str) {
        open_form(app, b, false, name);
        press(app, b, &[key(KeyCode::Tab), key(KeyCode::Tab), ctrl('g')]);
        assert!(generator(app).is_some());
    }

    #[test]
    fn test_ctrl_n_chooser() {
        let mut app = app_with(vec![login("a", "a")]);
        let b = fake();
        press(&mut app, &b, &[ctrl('n')]);
        assert!(matches!(
            &app.popup,
            Some(Popup::Chooser { selected: 0, .. })
        ));
        // F1 is not active while a popup is open
        press(&mut app, &b, &[key(KeyCode::F(1))]);
        assert!(!app.help);
        press(&mut app, &b, &[key(KeyCode::Down), key(KeyCode::Enter)]);
        assert_eq!(form(&app).kind(), DraftKind::SecureNote);
        press(&mut app, &b, &[key(KeyCode::Esc)]);
        assert!(app.popup.is_none());
        press(&mut app, &b, &[ctrl('n'), key(KeyCode::Esc)]);
        assert!(app.popup.is_none());

        press(&mut app, &b, &[ctrl('n')]);
        assert_eq!(app.handle_key(ctrl('c'), &b).unwrap(), Outcome::Quit);
        assert!(app.popup.is_none());

        let mut app = app_with(vec![login("a", "a")]);
        press(&mut app, &b, &[ctrl('n')]);
        assert_eq!(app.handle_key(ctrl('l'), &b).unwrap(), Outcome::Quit);
        assert!(app.popup.is_none());
        assert!(calls(&b).contains(&"lock".to_string()));
    }

    #[test]
    fn test_save_calls_create_once() {
        let entries = vec![login("a", "alpha")];
        let mut app = app_with(entries.clone());
        let b = FakeBackend {
            entries,
            created_id: Some("new".to_string()),
            after_create: vec![login("new", "acme")],
            ..fake()
        };
        app.query = Zeroizing::new("zzz".to_string());
        app.view = View::Favorites;
        app.refilter(&b).unwrap();
        open_form(&mut app, &b, false, "acme");
        // Name, Username, Password, TOTP, add URI, Folder
        press(&mut app, &b, &[key(KeyCode::Tab); 5]);
        press(&mut app, &b, &[key(KeyCode::Right), ctrl('s')]);
        {
            let drafts = b.drafts.borrow();
            assert_eq!(drafts.len(), 1);
            assert_eq!(drafts[0].name.as_str(), "acme");
            assert_eq!(drafts[0].folder_id.as_deref(), Some("f1-id"));
        }
        assert_eq!(calls(&b), ["create", "flush_input", "sync", "reload"]);
        assert!(app.popup.is_none());
        assert_eq!(status(&app), Some((StatusKind::Ok, "created")));
        assert_eq!(app.query.as_str(), "");
        assert_eq!(app.view, View::All);
        assert_eq!(app.current().unwrap().id, "new");
    }

    #[test]
    fn test_name_required() {
        let mut app = app_with(vec![]);
        let b = fake();
        open_form(&mut app, &b, false, "  ");
        press(&mut app, &b, &[key(KeyCode::Tab), ctrl('s')]);
        assert_eq!(status(&app), Some((StatusKind::Err, "name is required")));
        assert_eq!(calls(&b), Vec::<String>::new());
        assert_eq!(form(&app).focused_line(), 0);
    }

    #[test]
    fn test_create_fails_keeps_form() {
        let mut app = app_with(vec![]);
        let b = FakeBackend {
            create_fails: true,
            ..fake()
        };
        open_form(&mut app, &b, true, "acme");
        press(&mut app, &b, &[ctrl('s')]);
        assert_eq!(calls(&b), ["create", "flush_input"]);
        assert_eq!(status(&app), Some((StatusKind::Err, "server said no")));
        assert_eq!(form(&app).draft().name.as_str(), "acme");
    }

    #[test]
    fn test_created_and_sync_fail() {
        let mut app = app_with(vec![]);
        let b = FakeBackend {
            sync_fails: true,
            ..fake()
        };
        open_form(&mut app, &b, true, "acme");
        press(&mut app, &b, &[ctrl('s')]);
        assert_eq!(calls(&b), ["create", "flush_input", "sync"]);
        assert_eq!(b.drafts.borrow().len(), 1);
        assert!(app.popup.is_none());
        let (kind, text) = app.status.clone().unwrap();
        assert_eq!(kind, StatusKind::Warn);
        assert!(text.starts_with("created; sync failed"), "{text}");

        let mut app = app_with(vec![]);
        let b = FakeBackend {
            reload_fails: std::cell::Cell::new(true),
            ..fake()
        };
        open_form(&mut app, &b, true, "acme");
        press(&mut app, &b, &[ctrl('s')]);
        assert_eq!(calls(&b), ["create", "flush_input", "sync", "reload"]);
        assert!(app.popup.is_none());
        assert_eq!(
            status(&app),
            Some((StatusKind::Warn, "created; reload failed: disk"))
        );
    }

    #[test]
    fn test_ambiguous_create_outcomes() {
        let run = |b: FakeBackend, name: &str| {
            let mut app = app_with(b.entries.clone());
            open_form(&mut app, &b, false, name);
            press(&mut app, &b, &[ctrl('s')]);
            let calls = calls(&b);
            assert_eq!(calls.iter().filter(|c| *c == "create").count(), 1);
            assert_eq!(calls[..3], ["create", "flush_input", "sync"]);
            assert_eq!(calls.last().unwrap(), "flush_input");
            assert_eq!(
                calls.iter().filter(|c| *c == "flush_input").count(),
                2
            );
            assert_eq!(form(&app).draft().name.as_str(), name);
            app.status.unwrap()
        };
        let may_exist = || FakeBackend {
            create_may_exist: true,
            ..fake()
        };
        assert_eq!(
            run(
                FakeBackend {
                    after_create: vec![login("new", "acme")],
                    ..may_exist()
                },
                "acme"
            ),
            (StatusKind::Warn, "save failed, but acme was created: Esc twice to discard this form".to_string())
        );
        assert_eq!(
            run(may_exist(), "acme"),
            (
                StatusKind::Err,
                "save failed; acme was not created: Ctrl+S to retry"
                    .to_string()
            )
        );
        assert_eq!(
            run(
                FakeBackend {
                    sync_fails: true,
                    ..may_exist()
                },
                "acme"
            ),
            (
                StatusKind::Err,
                "save failed and sync failed: cannot tell whether acme was \
                 created; retrying may duplicate it"
                    .to_string()
            )
        );
        // a same-name item that was there before is not the new one
        assert_eq!(
            run(
                FakeBackend {
                    entries: vec![login("old", "acme")],
                    ..may_exist()
                },
                " acme "
            ),
            (
                StatusKind::Err,
                "save failed; acme was not created: Ctrl+S to retry"
                    .to_string()
            )
        );
    }

    #[test]
    fn test_ctrl_s_while_locked() {
        let mut app = app_with(vec![]);
        let b = fake();
        open_form(&mut app, &b, true, "acme");
        b.locked.set(true);
        press(&mut app, &b, &[ctrl('s')]);
        assert_eq!(
            calls(&b),
            [
                "suspend",
                "unlock",
                "resume",
                "create",
                "flush_input",
                "sync",
                "reload"
            ]
        );

        let mut app = app_with(vec![]);
        let b = FakeBackend {
            unlock_fails: true,
            ..fake()
        };
        open_form(&mut app, &b, true, "acme");
        b.locked.set(true);
        press(&mut app, &b, &[ctrl('s')]);
        // save() drops the form itself, before any tick
        assert!(app.popup.is_none());
        let (kind, status) = app.status.clone().unwrap();
        assert_eq!(kind, StatusKind::Err);
        assert!(
            status.starts_with("vault locked: new item discarded: "),
            "{status}"
        );
        app.lock_checked -= LOCK_CHECK;
        app.tick(&b);
        assert!(app.popup.is_none());
        assert!(b.drafts.borrow().is_empty());
    }

    #[test]
    fn test_ctrl_c_confirm() {
        let b = fake();
        let ask = Some((StatusKind::Warn, "quit and discard? Ctrl+C again"));

        let mut app = app_with(vec![]);
        open_form(&mut app, &b, false, "");
        assert_eq!(app.handle_key(ctrl('c'), &b).unwrap(), Outcome::Quit);

        let mut app = app_with(vec![]);
        open_form(&mut app, &b, false, "x");
        press(&mut app, &b, &[ctrl('c')]);
        assert_eq!(status(&app), ask);
        assert_eq!(app.handle_key(ctrl('c'), &b).unwrap(), Outcome::Quit);
        assert!(app.popup.is_none());

        // another key cancels the question and acts as usual
        let mut app = app_with(vec![]);
        open_form(&mut app, &b, false, "x");
        press(&mut app, &b, &[ctrl('c'), key(KeyCode::Char('y'))]);
        assert_eq!(form(&app).draft().name.as_str(), "xy");
        press(&mut app, &b, &[ctrl('c')]);
        assert_eq!(status(&app), ask);

        // Ctrl+C cancels the form's own "discard?" question
        let mut app = app_with(vec![]);
        open_form(&mut app, &b, false, "x");
        press(&mut app, &b, &[key(KeyCode::Esc), ctrl('c')]);
        press(&mut app, &b, &[key(KeyCode::Esc)]);
        assert!(app.popup.is_some());
        assert_eq!(
            status(&app),
            Some((StatusKind::Warn, "discard? Esc again"))
        );

        // the same with the generator open over a dirty form
        let mut app = app_with(vec![]);
        open_generator(&mut app, &b, "x");
        press(&mut app, &b, &[ctrl('c'), key(KeyCode::Down)]);
        press(&mut app, &b, &[ctrl('c')]);
        assert_eq!(status(&app), ask);
        assert_eq!(app.handle_key(ctrl('c'), &b).unwrap(), Outcome::Quit);
        assert!(app.popup.is_none());
    }

    #[test]
    fn test_lock_during_form_drops_it() {
        let b = fake();
        for with_generator in [false, true] {
            let mut app = app_with(vec![]);
            if with_generator {
                open_generator(&mut app, &b, "x");
            } else {
                open_form(&mut app, &b, false, "x");
            }
            b.locked.set(true);
            app.tick(&b);
            assert!(app.popup.is_some(), "checked at most every LOCK_CHECK");
            app.lock_checked -= LOCK_CHECK;
            app.tick(&b);
            assert!(app.popup.is_none());
            assert_eq!(
                status(&app),
                Some((StatusKind::Warn, "vault locked: new item discarded"))
            );
            b.locked.set(false);
        }
        // the chooser holds no input: not polled for
        let mut app = app_with(vec![]);
        press(&mut app, &b, &[ctrl('n')]);
        b.locked.set(true);
        app.lock_checked -= LOCK_CHECK;
        app.tick(&b);
        assert!(app.popup.is_some());
    }

    #[test]
    fn test_ctrl_l_drops_form() {
        for with_generator in [false, true] {
            let b = fake();
            let mut app = app_with(vec![]);
            if with_generator {
                open_generator(&mut app, &b, "x");
            } else {
                open_form(&mut app, &b, false, "x");
            }
            assert_eq!(app.handle_key(ctrl('l'), &b).unwrap(), Outcome::Quit);
            assert!(app.popup.is_none());
            assert!(calls(&b).contains(&"lock".to_string()));
        }
    }

    #[test]
    fn test_generator_flow() {
        let saved = rbw::pwgen::Options {
            length: 20,
            ..rbw::pwgen::Options::default()
        };
        let b = FakeBackend {
            generator: saved,
            ..fake()
        };
        let mut app = app_with(vec![]);
        open_generator(&mut app, &b, "");
        let g = generator(&app).unwrap();
        assert_eq!(g.opts.length, 20);
        let preview = g.preview.clone();
        assert_eq!(preview.len(), 20);
        press(&mut app, &b, &[key(KeyCode::Enter)]);
        assert!(generator(&app).is_none());
        assert_eq!(form(&app).draft().password, preview);
        assert!(form(&app).is_dirty());
        assert_eq!(*b.saved_generator.borrow(), Some(saved));

        // Esc changes nothing and saves nothing
        let b = fake();
        let mut app = app_with(vec![]);
        open_generator(&mut app, &b, "");
        press(&mut app, &b, &[key(KeyCode::Esc)]);
        assert!(generator(&app).is_none());
        assert!(form(&app).draft().password.is_empty());
        assert!(!form(&app).is_dirty());
        assert!(b.saved_generator.borrow().is_none());

        // a failed load or save still fills the password
        for b in [
            FakeBackend {
                generator_fails: true,
                ..fake()
            },
            FakeBackend {
                save_generator_fails: true,
                ..fake()
            },
        ] {
            let mut app = app_with(vec![]);
            open_form(&mut app, &b, false, "");
            press(&mut app, &b, &[key(KeyCode::Tab), key(KeyCode::Tab)]);
            press(&mut app, &b, &[ctrl('g')]);
            if b.generator_fails {
                let (kind, status) = status(&app).unwrap();
                assert_eq!(kind, StatusKind::Warn);
                assert!(
                    status.starts_with("generator settings not loaded"),
                    "{status}"
                );
                assert_eq!(generator(&app).unwrap().opts.length, 16);
            }
            press(&mut app, &b, &[key(KeyCode::Enter)]);
            assert!(!form(&app).draft().password.is_empty());
            if b.save_generator_fails {
                let (kind, status) = status(&app).unwrap();
                assert_eq!(kind, StatusKind::Warn);
                assert!(
                    status.starts_with("generator settings not saved"),
                    "{status}"
                );
            }
        }
    }

    #[test]
    fn form_keeps_the_folder_warning() {
        let cases = [
            (true, false, Some("folders: last downloaded list")),
            (false, true, Some("folders: offline list")),
            (false, false, None),
        ];
        for (folders_old, folders_fail, want) in cases {
            let mut app = app_with(vec![]);
            let b = FakeBackend {
                folders_fail,
                folders_old,
                ..FakeBackend::default()
            };
            press(&mut app, &b, &[ctrl('n'), key(KeyCode::Enter)]);
            assert!(matches!(app.popup, Some(Popup::Form { .. })));
            assert_eq!(status(&app), want.map(|w| (StatusKind::Warn, w)));
        }

        // a reload that fails on the Enter keeps its own error
        let mut app = app_with(vec![]);
        let b = FakeBackend {
            folders_old: true,
            ..FakeBackend::default()
        };
        press(&mut app, &b, &[ctrl('n')]);
        app.stale = true;
        b.reload_fails.set(true);
        press(&mut app, &b, &[key(KeyCode::Enter)]);
        assert_eq!(status(&app), Some((StatusKind::Err, "disk")));
    }

    #[test]
    fn test_folder_choices() {
        let mut app = app_with(vec![]);
        let b = FakeBackend {
            folders: vec![
                ("z-id".into(), "zeta".into()),
                ("e-id".into(), "evil\u{1b}[31m\nname".into()),
                ("a-id".into(), "alpha".into()),
            ],
            ..FakeBackend::default()
        };
        let got = app.folder_choices(&b);
        let names: Vec<_> = got.iter().map(|f| f.1.as_str()).collect();
        assert_eq!(
            names,
            ["alpha", "evil\u{fffd}[31m name", "zeta", "No folder"]
        );
        assert_eq!(got[0].0.as_deref(), Some("a-id"));
        assert_eq!(got[3].0, None);
        assert!(app.status.is_none());

        let b = FakeBackend {
            folders: vec![("a-id".into(), "alpha".into())],
            folders_old: true,
            ..FakeBackend::default()
        };
        let got = app.folder_choices(&b);
        let names: Vec<_> = got.iter().map(|f| f.1.as_str()).collect();
        assert_eq!(names, ["alpha", "No folder"]);
        assert_eq!(
            status(&app),
            Some((StatusKind::Warn, "folders: last downloaded list"))
        );

        // offline: the folders of the listed entries
        let entries = vec![
            ListEntry {
                folder: Some("work".to_string()),
                ..login("a", "a")
            },
            ListEntry {
                folder: Some("work".to_string()),
                ..login("b", "b")
            },
            ListEntry {
                folder: Some("home".to_string()),
                ..login("c", "c")
            },
            login("d", "d"),
        ];
        let mut app = app_with(entries.clone());
        let b = FakeBackend {
            entries,
            folders_fail: true,
            ..FakeBackend::default()
        };
        press(&mut app, &b, &[ctrl('n')]);
        assert_eq!(
            status(&app),
            Some((StatusKind::Warn, "folders: offline list"))
        );
        let Some(Popup::Chooser { folders, .. }) = &app.popup else {
            panic!("no chooser");
        };
        assert_eq!(
            *folders,
            [
                (Some("home-id".to_string()), "home".to_string()),
                (Some("work-id".to_string()), "work".to_string()),
                (None, "No folder".to_string()),
            ]
        );

        // the form keeps its folder across a reload
        press(&mut app, &b, &[key(KeyCode::Enter)]);
        press(&mut app, &b, &[key(KeyCode::Tab); 5]);
        press(&mut app, &b, &[key(KeyCode::Right)]);
        app.reload(&b).unwrap();
        assert_eq!(form(&app).draft().folder_id.as_deref(), Some("home-id"));
    }

    // the screen cell of popup row `i`, from the last frame
    fn popup_cell(app: &App, i: usize) -> (u16, u16) {
        let h = app.hits.borrow();
        let &(y, _, _) = h
            .popup
            .iter()
            .find(|r| r.2 == i)
            .unwrap_or_else(|| panic!("row {i} not on screen"));
        (h.popup_area.x + 2, y)
    }

    fn form_row(app: &App, label: &str) -> usize {
        form(app)
            .lines()
            .iter()
            .position(|l| l.label == label)
            .unwrap_or_else(|| panic!("{label}"))
    }

    fn click_row(app: &mut App, b: &FakeBackend, i: usize) {
        frame(app, 100, 40);
        let (x, y) = popup_cell(app, i);
        click(app, b, x, y);
    }

    #[test]
    fn test_mouse_chooser() {
        let mut app = app_with(vec![login("a", "a"), login("b", "b")]);
        let b = fake();
        press(&mut app, &b, &[ctrl('n')]);
        // a click on the list behind the popup reaches nothing
        frame(&app, 100, 40);
        let list = app.hits.borrow().list;
        click(&mut app, &b, list.x + 1, list.y + 1);
        right(&mut app, &b, list.x + 1, list.y + 1);
        assert_eq!(app.selected, 0);
        assert!(matches!(
            &app.popup,
            Some(Popup::Chooser { selected: 0, .. })
        ));
        click_row(&mut app, &b, 1);
        assert!(matches!(
            &app.popup,
            Some(Popup::Chooser { selected: 1, .. })
        ));
        // a click on the chosen row opens its form
        click_row(&mut app, &b, 1);
        assert_eq!(form(&app).kind(), crate::draft::DraftKind::SecureNote);
        assert!(calls(&b).iter().all(|c| c != "reload"));
    }

    // Ctrl+C on an edited form, a click on a text row, Ctrl+C again
    fn quit_after_click(app: &mut App, b: &FakeBackend) {
        open_form(app, b, false, "x");
        press(app, b, &[ctrl('c')]);
        let un = form_row(app, "Username");
        click_row(app, b, un);
        assert_eq!(app.handle_key(ctrl('c'), b).unwrap(), Outcome::Continue);
        assert!(app.popup.is_some());
        assert_eq!(
            status(app),
            Some((StatusKind::Warn, "quit and discard? Ctrl+C again"))
        );
    }

    #[test]
    fn click_resets_quit_warning() {
        let mut app = app_with(vec![]);
        quit_after_click(&mut app, &fake());
    }

    #[test]
    fn stale_click_resets_quit_warning() {
        let b = fake();
        let mut app = app_with(b.entries.clone());
        app.mark_stale();
        quit_after_click(&mut app, &b);
    }

    fn event_cancels_discard(
        event: impl Fn(&mut App, &FakeBackend),
        stale: bool,
    ) {
        let b = fake();
        let mut app = app_with(b.entries.clone());
        open_form(&mut app, &b, false, "x");
        let warn = Some((StatusKind::Warn, "discard? Esc again"));
        press(&mut app, &b, &[key(KeyCode::Esc)]);
        assert_eq!(status(&app), warn);
        if stale {
            app.mark_stale();
        }
        event(&mut app, &b);
        press(&mut app, &b, &[key(KeyCode::Esc)]);
        assert!(app.popup.is_some());
        assert_eq!(status(&app), warn);
    }

    #[test]
    fn click_cancels_discard() {
        event_cancels_discard(|a, b| click(a, b, 0, 0), false);
    }

    #[test]
    fn stale_click_cancels_discard() {
        event_cancels_discard(|a, b| click(a, b, 0, 0), true);
    }

    #[test]
    fn wheel_cancels_discard() {
        event_cancels_discard(|a, b| wheel(a, b, false, 0, 0), false);
    }

    #[test]
    fn test_mouse_form() {
        let mut app = app_with(vec![]);
        let b = fake();
        open_form(&mut app, &b, false, "");
        let pw = form_row(&app, "Password");
        click_row(&mut app, &b, pw);
        assert_eq!(form(&app).focused_line(), pw);
        press(&mut app, &b, &chars("pw"));
        assert_eq!(*form(&app).draft().password, "pw");
        // "add URI" adds on the first click
        let add = form_row(&app, "add URI");
        click_row(&mut app, &b, add);
        assert_eq!(form(&app).draft().uris.len(), 1);
        // a choice changes on a click once focused
        let folder = form_row(&app, "Folder");
        click_row(&mut app, &b, folder);
        let before = form(&app).draft().folder_id;
        click_row(&mut app, &b, folder);
        assert_ne!(form(&app).draft().folder_id, before);
        // the wheel moves the focus and stops at the ends
        frame(&app, 100, 40);
        wheel(&mut app, &b, true, 0, 0);
        assert_eq!(form(&app).focused_line(), folder - 1);
        for _ in 0..50 {
            wheel(&mut app, &b, false, 0, 0);
        }
        let last = form(&app).lines().len() - 1;
        assert_eq!(form(&app).focused_line(), last);
        assert!(app.popup.is_some());
    }

    #[test]
    fn test_mouse_generator() {
        let mut app = app_with(vec![]);
        let b = fake();
        open_generator(&mut app, &b, "");
        let upper = generator(&app).unwrap().opts.upper;
        // A-Z is the third row: focus, then toggle
        click_row(&mut app, &b, 2);
        assert_eq!(generator(&app).unwrap().opts.upper, upper);
        click_row(&mut app, &b, 2);
        assert_eq!(generator(&app).unwrap().opts.upper, !upper);
        // the form under the generator takes no clicks
        assert_eq!(form(&app).focused_line(), form_row(&app, "Password"));
        wheel(&mut app, &b, true, 0, 0);
        assert!(generator(&app).is_some());
    }

    fn opened_login() -> crate::draft::Opened {
        let z = |s: &str| Zeroizing::new(s.to_string());
        crate::draft::Opened {
            cipher: serde_json::json!({
                "type": 1,
                "name": "2.name",
                "login": {"username": "2.u", "password": "2.pw"},
            }),
            draft: crate::draft::Draft {
                kind: DraftKind::Login,
                name: z("alpha"),
                username: z("u"),
                password: z("pw"),
                totp: z(""),
                notes: z("n"),
                uris: vec![],
                fields: vec![crate::draft::DraftField {
                    ty: rbw::api::FieldType::Hidden,
                    name: z("h"),
                    value: z("hv"),
                    origin: Some(0),
                }],
                folder_id: None,
            },
        }
    }

    // an edit form over entry "a" can open: F2 works
    fn edit_fake() -> FakeBackend {
        FakeBackend {
            entries: vec![login("a", "alpha")],
            opened: Some(opened_login()),
            ..fake()
        }
    }

    fn edit_ctx(app: &App) -> &EditCtx {
        match &app.popup {
            Some(Popup::Form { edit: Some(e), .. }) => e,
            _ => panic!("no edit form open"),
        }
    }

    fn form_value(app: &App, label: &str) -> String {
        form(app).lines()[form_row(app, label)].value.to_string()
    }

    // moves the form's focus to the first line labelled `label`
    fn focus_label(app: &mut App, b: &FakeBackend, label: &str) {
        let n = form(app).lines().len();
        press(app, b, &vec![key(KeyCode::Up); n]);
        let i = form_row(app, label);
        press(app, b, &vec![key(KeyCode::Down); i]);
        assert_eq!(form(app).focused_line(), i);
    }

    // F2 on "a", then a username edit
    fn open_dirty_edit(app: &mut App, b: &FakeBackend) {
        press(app, b, &[key(KeyCode::F(2))]);
        focus_label(app, b, "Username");
        press(app, b, &chars("x"));
        assert!(form(app).is_dirty());
        calls(b);
    }

    #[test]
    fn test_f2_opens_filled_form() {
        let b = edit_fake();
        let mut app = app_with(b.entries.clone());
        press(&mut app, &b, &[key(KeyCode::F(2))]);
        assert_eq!(calls(&b), ["edit_open(false)"]);
        assert!(form(&app).is_edit());
        assert!(!form(&app).is_dirty());
        assert_eq!(form(&app).draft().name.as_str(), "alpha");
        assert_eq!(form(&app).focused_line(), 0);
        assert_eq!(edit_ctx(&app).id, "a");
    }

    #[test]
    fn test_f2_refusals() {
        let b = edit_fake();
        let mut app = app_with(vec![]);
        press(&mut app, &b, &[key(KeyCode::F(2))]);
        assert_eq!(calls(&b), Vec::<String>::new());
        assert!(app.popup.is_none());

        for (kind, msg) in [
            (
                Kind::Card,
                "editing cards is not supported: use the web vault",
            ),
            (
                Kind::Identity,
                "editing identities is not supported: use the web vault",
            ),
            (
                Kind::SshKey,
                "editing SSH keys is not supported: use the web vault",
            ),
        ] {
            let mut app = app_with(vec![ListEntry {
                kind,
                ..login("a", "a")
            }]);
            press(&mut app, &b, &[key(KeyCode::F(2))]);
            assert_eq!(status(&app), Some((StatusKind::Err, msg)));
            assert_eq!(calls(&b), Vec::<String>::new());
            assert!(app.popup.is_none());
        }

        let mut app = app_with(b.entries.clone());
        app.help = true;
        press(&mut app, &b, &[key(KeyCode::F(2))]);
        assert_eq!(calls(&b), Vec::<String>::new());
        assert!(app.popup.is_none());
        assert!(app.help);

        let b = fake();
        let mut app = app_with(vec![login("a", "alpha")]);
        press(&mut app, &b, &[key(KeyCode::F(2))]);
        assert_eq!(calls(&b), ["edit_open(false)"]);
        assert_eq!(status(&app), Some((StatusKind::Err, "open failed")));
        assert!(app.popup.is_none());
    }

    #[test]
    fn test_f2_reprompt() {
        let b = FakeBackend {
            open_needs_prompt: true,
            ..edit_fake()
        };
        let mut app = app_with(b.entries.clone());
        press(&mut app, &b, &[key(KeyCode::F(2))]);
        assert_eq!(
            calls(&b),
            ["edit_open(false)", "suspend", "edit_open(true)", "resume"]
        );
        assert!(form(&app).is_edit());
    }

    #[test]
    fn test_f2_locked_unlocks() {
        let b = edit_fake();
        let mut app = app_with(b.entries.clone());
        b.locked.set(true);
        press(&mut app, &b, &[key(KeyCode::F(2))]);
        assert_eq!(
            calls(&b),
            ["suspend", "unlock", "resume", "edit_open(false)"]
        );
        assert!(form(&app).is_edit());

        let b = FakeBackend {
            unlock_fails: true,
            ..edit_fake()
        };
        let mut app = app_with(b.entries.clone());
        b.locked.set(true);
        press(&mut app, &b, &[key(KeyCode::F(2))]);
        assert_eq!(calls(&b), ["suspend", "unlock", "resume"]);
        assert_eq!(
            status(&app),
            Some((StatusKind::Err, "pinentry cancelled"))
        );
        assert!(app.popup.is_none());
    }

    #[test]
    fn test_f2_unknown_folder() {
        let with_folder = |id: &str| {
            let mut o = opened_login();
            o.draft.folder_id = Some(id.to_string());
            o
        };
        let b = FakeBackend {
            opened: Some(with_folder("gone")),
            ..edit_fake()
        };
        let mut app = app_with(b.entries.clone());
        press(&mut app, &b, &[key(KeyCode::F(2))]);
        assert_eq!(form_value(&app, "Folder"), "(unknown folder)");
        assert_eq!(form(&app).draft().folder_id.as_deref(), Some("gone"));

        // the item's folder is missing from the list: the local entry's
        // folder name, offline or not
        let entries = vec![ListEntry {
            folder: Some("Work".to_string()),
            ..login("a", "alpha")
        }];
        for folders_fail in [true, false] {
            let b = FakeBackend {
                entries: entries.clone(),
                opened: Some(with_folder("f1")),
                folders_fail,
                ..edit_fake()
            };
            let mut app = app_with(entries.clone());
            app.db.entries[0].folder_id = Some("f1".to_string());
            press(&mut app, &b, &[key(KeyCode::F(2))]);
            assert_eq!(form_value(&app, "Folder"), "Work");
            assert_eq!(form(&app).draft().folder_id.as_deref(), Some("f1"));
        }

        // a listed folder is selected as it is
        let b = FakeBackend {
            opened: Some(with_folder("f1-id")),
            ..edit_fake()
        };
        let mut app = app_with(b.entries.clone());
        press(&mut app, &b, &[key(KeyCode::F(2))]);
        assert_eq!(form_value(&app, "Folder"), "f1");
    }

    #[test]
    fn test_edit_save_calls_update_once() {
        let b = FakeBackend {
            entries: vec![login("a", "alpha"), login("b", "beta")],
            ..edit_fake()
        };
        let mut app = app_with(b.entries.clone());
        press(&mut app, &b, &chars("a"));
        press(&mut app, &b, &[key(KeyCode::Down)]);
        assert_eq!(app.current().unwrap().id, "b");
        press(&mut app, &b, &[key(KeyCode::F(2))]);
        focus_label(&mut app, &b, "Username");
        press(&mut app, &b, &chars("x"));
        calls(&b);
        press(&mut app, &b, &[ctrl('s')]);
        assert_eq!(calls(&b), ["update", "flush_input", "sync", "reload"]);
        {
            let updates = b.updates.borrow();
            assert_eq!(updates.len(), 1);
            let (id, cipher, old, new) = &updates[0];
            assert_eq!(id, "b");
            assert_eq!(*cipher, opened_login().cipher);
            assert_eq!(old.username.as_str(), "u");
            assert_eq!(new.username.as_str(), "ux");
        }
        assert!(app.popup.is_none());
        assert_eq!(status(&app), Some((StatusKind::Ok, "saved")));
        assert_eq!(app.current().unwrap().id, "b");
        assert_eq!(app.query.as_str(), "a");
    }

    #[test]
    fn test_edit_clean_save() {
        let b = edit_fake();
        let mut app = app_with(b.entries.clone());
        press(&mut app, &b, &[key(KeyCode::F(2))]);
        calls(&b);
        b.locked.set(true);
        press(&mut app, &b, &[ctrl('s')]);
        assert_eq!(calls(&b), Vec::<String>::new());
        assert!(app.popup.is_none());
        assert_eq!(status(&app), Some((StatusKind::Ok, "no changes")));

        let b = FakeBackend {
            update_unchanged: true,
            ..edit_fake()
        };
        let mut app = app_with(b.entries.clone());
        open_dirty_edit(&mut app, &b);
        press(&mut app, &b, &[ctrl('s')]);
        assert_eq!(calls(&b), ["update", "flush_input"]);
        assert!(app.popup.is_none());
        assert_eq!(status(&app), Some((StatusKind::Ok, "no changes")));
    }

    #[test]
    fn test_edit_stale_keeps_form() {
        let b = FakeBackend {
            update_stale: true,
            ..edit_fake()
        };
        let mut app = app_with(b.entries.clone());
        open_dirty_edit(&mut app, &b);
        press(&mut app, &b, &[ctrl('s')]);
        assert_eq!(form(&app).draft().username.as_str(), "ux");
        assert_eq!(
            status(&app),
            Some((
                StatusKind::Err,
                "the item changed on the server: Esc twice, then F2 to edit \
                 the current version"
            ))
        );
    }

    #[test]
    fn test_edit_retry_uses_fetched_json() {
        let b = FakeBackend {
            update_fails: true,
            ..edit_fake()
        };
        let mut app = app_with(b.entries.clone());
        press(&mut app, &b, &[key(KeyCode::F(2))]);
        focus_label(&mut app, &b, "Password");
        press(&mut app, &b, &chars("z"));
        press(&mut app, &b, &[ctrl('s'), ctrl('s')]);
        assert_eq!(status(&app), Some((StatusKind::Err, "server said no")));
        assert!(form(&app).is_edit());
        let want = opened_login();
        let updates = b.updates.borrow();
        assert_eq!(updates.len(), 2);
        for (_, cipher, old, new) in updates.iter() {
            assert_eq!(*cipher, want.cipher);
            assert_eq!(old.name, want.draft.name);
            assert_eq!(old.password, want.draft.password);
            assert_eq!(old.fields[0].value, want.draft.fields[0].value);
            assert_eq!(new.password.as_str(), "pwz");
        }
    }

    #[test]
    fn test_edit_sync_fails_after_save() {
        let b = FakeBackend {
            sync_fails: true,
            ..edit_fake()
        };
        let mut app = app_with(b.entries.clone());
        open_dirty_edit(&mut app, &b);
        press(&mut app, &b, &[ctrl('s')]);
        assert_eq!(calls(&b), ["update", "flush_input", "sync"]);
        assert_eq!(b.updates.borrow().len(), 1);
        assert!(app.popup.is_none());
        let (kind, text) = status(&app).unwrap();
        assert_eq!(kind, StatusKind::Warn);
        assert!(text.starts_with("saved; sync failed"), "{text}");
    }

    #[test]
    fn test_lock_drops_edit_form() {
        let b = edit_fake();
        let mut app = app_with(b.entries.clone());
        open_dirty_edit(&mut app, &b);
        b.locked.set(true);
        app.lock_checked -= LOCK_CHECK;
        app.tick(&b);
        assert!(app.popup.is_none());
        assert_eq!(
            status(&app),
            Some((StatusKind::Warn, "vault locked: edit discarded"))
        );

        let b = edit_fake();
        let mut app = app_with(b.entries.clone());
        open_dirty_edit(&mut app, &b);
        assert_eq!(app.handle_key(ctrl('l'), &b).unwrap(), Outcome::Quit);
        assert!(app.popup.is_none());
        assert!(calls(&b).contains(&"lock".to_string()));

        let b = FakeBackend {
            unlock_fails: true,
            ..edit_fake()
        };
        let mut app = app_with(b.entries.clone());
        open_dirty_edit(&mut app, &b);
        b.locked.set(true);
        press(&mut app, &b, &[ctrl('s')]);
        assert!(app.popup.is_none());
        assert!(b.updates.borrow().is_empty());
        let (kind, text) = status(&app).unwrap();
        assert_eq!(kind, StatusKind::Err);
        assert!(text.starts_with("vault locked: edit discarded: "), "{text}");
    }

    #[test]
    fn test_generator_fills_hidden_field() {
        let b = edit_fake();
        let mut app = app_with(b.entries.clone());
        press(&mut app, &b, &[key(KeyCode::F(2))]);
        focus_label(&mut app, &b, "Field value");
        press(&mut app, &b, &[ctrl('g')]);
        let preview = generator(&app).unwrap().preview.clone();
        press(&mut app, &b, &[key(KeyCode::Enter)]);
        assert!(generator(&app).is_none());
        let draft = form(&app).draft();
        assert_eq!(draft.fields[0].value, preview);
        assert_eq!(draft.password.as_str(), "pw");
        assert!(form(&app).is_dirty());

        // the create form too
        let b = fake();
        let mut app = app_with(vec![]);
        open_form(&mut app, &b, false, "");
        focus_label(&mut app, &b, "add field");
        press(&mut app, &b, &[key(KeyCode::Enter)]);
        focus_label(&mut app, &b, "Field type");
        press(&mut app, &b, &[key(KeyCode::Right)]);
        assert_eq!(form_value(&app, "Field type"), "Hidden");
        focus_label(&mut app, &b, "Field value");
        press(&mut app, &b, &[ctrl('g')]);
        let preview = generator(&app).unwrap().preview.clone();
        press(&mut app, &b, &[key(KeyCode::Enter)]);
        let draft = form(&app).draft();
        assert_eq!(draft.fields[0].value, preview);
        assert!(draft.password.is_empty());

        // a Text field takes no generated value
        focus_label(&mut app, &b, "Field type");
        press(&mut app, &b, &[key(KeyCode::Left)]);
        assert_eq!(form_value(&app, "Field type"), "Text");
        focus_label(&mut app, &b, "Field value");
        press(&mut app, &b, &[ctrl('g')]);
        assert!(generator(&app).is_none());
    }

    #[test]
    fn test_edit_esc_ctrl_c_confirm() {
        let b = edit_fake();
        let mut app = app_with(b.entries.clone());
        open_dirty_edit(&mut app, &b);
        press(&mut app, &b, &[key(KeyCode::Esc)]);
        assert!(app.popup.is_some());
        assert_eq!(
            status(&app),
            Some((StatusKind::Warn, "discard? Esc again"))
        );
        press(&mut app, &b, &[ctrl('c')]);
        assert!(app.popup.is_some());
        assert_eq!(
            status(&app),
            Some((StatusKind::Warn, "quit and discard? Ctrl+C again"))
        );
        assert_eq!(app.handle_key(ctrl('c'), &b).unwrap(), Outcome::Quit);
        assert!(app.popup.is_none());
    }
}
