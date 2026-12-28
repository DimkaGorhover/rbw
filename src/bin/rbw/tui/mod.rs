mod app;
mod draw;
mod edit;
mod feed;
mod form;
mod generator;
mod icons;
mod query;
mod sidebar;
mod sort;

use anyhow::Context as _;
use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicBool, Ordering};

use ratatui::crossterm::event::{self, Event, KeyEventKind};
use ratatui::crossterm::{cursor, execute, terminal};

use app::{App, Backend, Outcome};

const TICK: std::time::Duration = std::time::Duration::from_millis(250);

// set by `Real::resume`: what was on screen is gone, so the next draw
// repaints everything
static RESUMED: AtomicBool = AtomicBool::new(false);
// set on SIGTERM or SIGHUP: the loop ends and the guard restores the
// terminal
static SIGNALLED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    SIGNALLED.store(true, Ordering::Relaxed);
}

// a bad or missing config is not worth failing the tui over
fn icons_mode<E>(
    cfg: Result<&rbw::config::Config, E>,
) -> rbw::config::TuiIcons {
    cfg.map_or_else(|_| rbw::config::TuiIcons::default(), |c| c.tui_icons)
}

fn sort_mode<E>(
    cfg: Result<&rbw::config::Config, E>,
) -> rbw::config::TuiSort {
    cfg.map_or_else(|_| rbw::config::TuiSort::default(), |c| c.tui_sort)
}

pub fn run() -> anyhow::Result<()> {
    crate::commands::unlock()?;
    // before the first load: a write after it is then seen as stale
    let mtime = real_db_mtime();
    let mut db = crate::commands::load_db()?;
    if !db.favorites_synced {
        crate::commands::sync()?;
        db = crate::commands::load_db()?;
    }
    let real = Real {
        screen: Cell::new(false),
        folders: RefCell::new(None),
    };
    // before the alternate screen: a config warning shows on the normal one
    let cfg = rbw::config::Config::load();
    // feed decryption may prompt: it runs on the normal screen
    let mut app = App::new(
        db,
        rbw::usage::Usage::load(),
        sort_mode(cfg.as_ref()),
        &real,
    )?;
    app.seen_mtime = mtime;
    app.icons = icons_mode(cfg.as_ref());
    // fetched now so that ^N opens at once
    real.prefetch_folders();
    let result = run_terminal(&mut app, &real);
    // the terminal is restored on every path out of `run_terminal`
    real.wait_for_folders(std::time::Duration::from_secs(2));
    result
}

fn run_terminal(app: &mut App, real: &Real) -> anyhow::Result<()> {
    // installs a panic hook that restores the terminal first
    let mut term = ratatui::try_init().inspect_err(|_| ratatui::restore())?;
    // a log line would be printed over the screen and stay there
    log::set_max_level(log::LevelFilter::Off);
    let ratatui_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = mouse_off_and_flush();
        ratatui_hook(info);
    }));
    if let Err(e) = mouse_on(&mut std::io::stdout()) {
        let _ = mouse_off_and_flush();
        ratatui::restore();
        return Err(e.into());
    }
    real.screen.set(true);
    for sig in [libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: the handler only stores to an atomic
        #[allow(clippy::as_conversions)]
        unsafe {
            libc::signal(sig, on_signal as *const () as libc::sighandler_t);
        }
    }
    let mut err = None;
    let events = std::iter::from_fn(|| {
        let ev = if SIGNALLED.load(Ordering::Relaxed) {
            Err(std::io::Error::other("terminated by a signal"))
        } else {
            next_event()
        };
        ev.map_err(|e| err = Some(e)).ok()
    });
    // on a panic ratatui's hook has restored already: don't leave the
    // alternate screen twice
    let restore = || {
        if terminal::is_raw_mode_enabled().unwrap_or(true) {
            let _ = mouse_off_and_flush();
            ratatui::restore();
        }
    };
    run_with(&mut term, app, real, events, restore)?;
    err.map_or(Ok(()), |e| Err(e.into()))
}

/// The event loop. `None` from `events` is a tick with no event; `restore`
/// runs exactly once, on every way out.
fn run_with<B: ratatui::backend::Backend>(
    term: &mut ratatui::Terminal<B>,
    app: &mut App,
    backend: &dyn Backend,
    events: impl Iterator<Item = Option<Event>>,
    restore: impl FnOnce(),
) -> anyhow::Result<()>
where
    B::Error: Send + Sync + 'static,
{
    struct Guard<F: FnOnce()>(Option<F>);
    impl<F: FnOnce()> Drop for Guard<F> {
        fn drop(&mut self) {
            if let Some(f) = self.0.take() {
                f();
            }
        }
    }
    let _guard = Guard(Some(restore));

    let mut events = events;
    loop {
        if RESUMED.swap(false, Ordering::Relaxed) {
            term.clear()?;
        }
        term.draw(|f| draw::draw(f, app))?;
        let mut next = events.next();
        // a pointer move or release would cost a draw, a tick and a stat
        while let Some(Some(Event::Mouse(m))) = next {
            if app::counted(m) {
                break;
            }
            next = events.next();
        }
        let Some(ev) = next else {
            return Ok(());
        };
        // a background sync rewrote the db; never decrypt from here, since
        // every agent request resets the auto-lock timer
        let now = backend.db_mtime();
        if now != app.seen_mtime {
            app.seen_mtime = now;
            app.mark_stale();
        }
        // a resize needs only the redraw at the top of the loop
        let outcome = match ev {
            Some(Event::Key(key)) if key.kind == KeyEventKind::Press => {
                app.handle_key(key, backend)?
            }
            Some(Event::Mouse(m)) => app.handle_mouse(m, backend)?,
            _ => Outcome::Continue,
        };
        if outcome == Outcome::Quit {
            return Ok(());
        }
        app.tick(backend);
    }
}

// stdout is line-buffered: the bytes must leave now, and the off bytes
// before `tcflush`
fn mouse_on(w: &mut impl std::io::Write) -> std::io::Result<()> {
    w.write_all(b"\x1b[?1000h\x1b[?1006h")?;
    w.flush()
}

fn mouse_off(w: &mut impl std::io::Write) -> std::io::Result<()> {
    w.write_all(b"\x1b[?1006l\x1b[?1000l")?;
    w.flush()
}

/// reporting off, then the kernel's queued input discarded, so a pending
/// report lands neither in the shell nor in a tty pinentry. The `tcflush`
/// error is ignored (ENOTTY when stdin is not a tty); `tcflush` runs even
/// when the write fails, and the write's result is returned.
fn mouse_off_and_flush() -> std::io::Result<()> {
    let res = mouse_off(&mut std::io::stdout());
    // no crossterm poll/read drain: after a SIGHUP its read loop can spin
    // on EOF or EIO
    // SAFETY: tcflush only takes a file descriptor and a constant
    unsafe {
        libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH);
    }
    res
}

fn next_event() -> std::io::Result<Option<Event>> {
    if event::poll(TICK)? {
        event::read().map(Some)
    } else {
        Ok(None)
    }
}

fn real_db_mtime() -> Option<std::time::SystemTime> {
    let config = rbw::config::Config::load().ok()?;
    let email = config.email.as_ref()?;
    std::fs::metadata(rbw::dirs::db_file(&config.server_name(), email))
        .ok()?
        .modified()
        .ok()
}

type FolderList = Vec<(String, String)>;
type Folders = anyhow::Result<FolderList>;

struct Real {
    /// the TUI holds the alternate screen and raw mode
    screen: Cell<bool>,
    /// the folder list, fetched in the background
    folders: RefCell<Option<FolderFetch>>,
}

enum FolderFetch {
    /// the running download, and the last list before it
    Running(std::thread::JoinHandle<Folders>, Option<FolderList>),
    Done(FolderList),
}

impl FolderFetch {
    /// the newest list downloaded so far; never waits
    fn last(self) -> Option<FolderList> {
        match self {
            Self::Done(list) => Some(list),
            Self::Running(h, old) if h.is_finished() => {
                h.join().ok().and_then(Result::ok).or(old)
            }
            Self::Running(_, old) => old,
        }
    }
}

impl Real {
    // the fetch may hold a renewed token that only its thread can save
    // shortcut: a token renewal slower than 2 s, or one in a replaced download, is lost; save tokens in the agent if users hit it
    fn wait_for_folders(&self, max: std::time::Duration) {
        let end = std::time::Instant::now() + max;
        while matches!(
            &*self.folders.borrow(),
            Some(FolderFetch::Running(h, _)) if !h.is_finished()
        ) && std::time::Instant::now() < end
        {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}

fn start_fetch(old: Option<FolderList>) -> FolderFetch {
    FolderFetch::Running(std::thread::spawn(fetch_folders), old)
}

// (id, decrypted name) of every folder
fn fetch_folders() -> Folders {
    let folders = crate::commands::folders()?;
    let items = folders.iter().map(|(_, n)| feed::folder_item(n)).collect();
    let names = crate::actions::decrypt_many(items, false)?;
    anyhow::ensure!(names.len() == folders.len(), "agent answered wrongly");
    keep_folders(folders, names)
}

// A folder whose name fails to decrypt is left out, silently: a log line
// would land on the TUI's screen. All of a non-empty list failing is an
// error, so an empty list is never cached.
fn keep_folders(
    folders: Vec<(String, String)>,
    names: Vec<Result<String, String>>,
) -> Folders {
    let mut first_err = None;
    let kept: Vec<_> = folders
        .into_iter()
        .zip(names)
        .filter_map(|((id, _), name)| match name {
            Ok(n) => Some((id, n)),
            Err(e) => {
                first_err.get_or_insert(e);
                None
            }
        })
        .collect();
    match first_err {
        Some(e) if kept.is_empty() => Err(anyhow::anyhow!(e)),
        _ => Ok(kept),
    }
}

impl Backend for Real {
    fn decrypt_many(
        &self,
        items: Vec<rbw::protocol::DecryptItem>,
        prompt: bool,
    ) -> anyhow::Result<Vec<Result<String, String>>> {
        crate::actions::decrypt_many(items, prompt)
    }

    fn copy(
        &self,
        item: rbw::protocol::DecryptItem,
        prompt: bool,
    ) -> anyhow::Result<()> {
        crate::actions::copy_decrypted(item, prompt)
    }

    fn copy_text(&self, text: &str) -> anyhow::Result<()> {
        crate::actions::clipboard_store(text)
    }

    fn totp(
        &self,
        item: rbw::protocol::DecryptItem,
        prompt: bool,
    ) -> anyhow::Result<(String, u64)> {
        crate::actions::totp(item, prompt)
    }

    fn copy_totp(
        &self,
        item: rbw::protocol::DecryptItem,
        prompt: bool,
    ) -> anyhow::Result<()> {
        crate::actions::copy_totp(item, prompt)
    }

    fn create(
        &self,
        draft: &crate::draft::Draft,
    ) -> anyhow::Result<crate::draft::Created> {
        crate::commands::create(draft)
    }

    fn edit_open(
        &self,
        id: &str,
        prompt: bool,
    ) -> anyhow::Result<crate::draft::Opened> {
        crate::commands::edit_open(id, prompt, "Ctrl+S to sync, then F2")
    }

    fn update(
        &self,
        id: &str,
        cipher: &serde_json::Value,
        old: &crate::draft::Draft,
        new: &crate::draft::Draft,
    ) -> anyhow::Result<crate::draft::Updated> {
        crate::commands::update(id, cipher, old, new)
    }

    fn folders(&self) -> anyhow::Result<(FolderList, bool)> {
        let mut slot = self.folders.borrow_mut();
        // never block the UI thread: an unfinished fetch gives the old list,
        // and a failed one is started again
        match slot.take() {
            Some(FolderFetch::Done(list)) => {
                *slot = Some(FolderFetch::Done(list.clone()));
                Ok((list, false))
            }
            Some(FolderFetch::Running(h, old)) if !h.is_finished() => {
                *slot = Some(FolderFetch::Running(h, old.clone()));
                let old = old.context("folders are loading")?;
                Ok((old, true))
            }
            Some(FolderFetch::Running(h, old)) => {
                match h
                    .join()
                    .map_err(|_| anyhow::anyhow!("folder fetch panicked"))
                {
                    Ok(Ok(list)) => {
                        *slot = Some(FolderFetch::Done(list.clone()));
                        Ok((list, false))
                    }
                    Ok(Err(e)) | Err(e) => {
                        *slot = Some(start_fetch(old.clone()));
                        old.map(|list| (list, true)).ok_or(e)
                    }
                }
            }
            None => {
                *slot = Some(start_fetch(None));
                anyhow::bail!("folders are loading")
            }
        }
    }

    fn generator(&self) -> anyhow::Result<rbw::pwgen::Options> {
        Ok(rbw::config::Config::load()?
            .password_generator
            .unwrap_or_default())
    }

    fn save_generator(
        &self,
        opts: &rbw::pwgen::Options,
    ) -> anyhow::Result<()> {
        Ok(rbw::config::save_password_generator(opts)?)
    }

    fn is_locked(&self) -> bool {
        crate::actions::unlocked().is_err()
    }

    fn suspend(&self) -> anyhow::Result<()> {
        if self.screen.get() {
            mouse_off_and_flush()?;
            terminal::disable_raw_mode()?;
            execute!(
                std::io::stdout(),
                terminal::LeaveAlternateScreen,
                cursor::Show
            )?;
        }
        Ok(())
    }

    fn resume(&self) -> anyhow::Result<()> {
        if self.screen.get() {
            terminal::enable_raw_mode()?;
            execute!(
                std::io::stdout(),
                terminal::EnterAlternateScreen,
                cursor::Hide
            )?;
            RESUMED.store(true, Ordering::Relaxed);
            mouse_on(&mut std::io::stdout())?;
        }
        Ok(())
    }

    // runs suspended: it may start the agent, log in and prompt
    fn unlock(&self) -> anyhow::Result<()> {
        crate::commands::unlock()
    }

    // the agent is running and unlocked: `commands::sync` could log in and
    // open pinentry over the TUI
    fn sync(&self) -> anyhow::Result<()> {
        crate::actions::sync()
    }

    fn lock(&self) -> anyhow::Result<()> {
        crate::actions::lock()
    }

    fn open_url(&self, url: &str) -> anyhow::Result<()> {
        let lower = url.to_ascii_lowercase();
        anyhow::ensure!(
            lower.starts_with("http://") || lower.starts_with("https://"),
            "not a web address"
        );
        // a launcher that runs the browser in the foreground would freeze
        // the TUI, revealed secrets and all
        open::that_detached(url)?;
        Ok(())
    }

    fn reload(&self) -> anyhow::Result<rbw::db::Db> {
        crate::commands::load_db()
    }

    fn prefetch_folders(&self) {
        let mut slot = self.folders.borrow_mut();
        let old = slot.take().and_then(FolderFetch::last);
        *slot = Some(start_fetch(old));
    }

    fn db_mtime(&self) -> Option<std::time::SystemTime> {
        real_db_mtime()
    }

    fn record_usage(&self, id: &str) {
        // `record` warns on stderr, which would land on the TUI's screen
        let _ = rbw::usage::Usage::try_record(id);
    }

    fn flush_input(&self) {
        // errors are dropped: stderr would land on the TUI's screen
        while event::poll(std::time::Duration::ZERO).unwrap_or(false) {
            let _ = event::read();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::app::test_support::{app_with, login, FakeBackend};
    use super::*;
    use ratatui::crossterm::event::{
        Event, KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent,
        MouseEventKind,
    };
    use std::cell::Cell;

    #[test]
    fn folders_does_not_wait_for_a_running_fetch() {
        let real = Real {
            screen: Cell::new(false),
            folders: RefCell::new(Some(FolderFetch::Running(
                std::thread::spawn(|| {
                    std::thread::sleep(std::time::Duration::from_secs(1));
                    Ok(vec![])
                }),
                None,
            ))),
        };
        let start = std::time::Instant::now();
        assert!(real.folders().is_err());
        assert!(start.elapsed() < std::time::Duration::from_millis(100));
        assert!(matches!(
            *real.folders.borrow(),
            Some(FolderFetch::Running(..))
        ));
    }

    fn list(name: &str) -> FolderList {
        vec![("id".to_string(), name.to_string())]
    }

    fn fetch(
        old: Option<FolderList>,
        download: impl FnOnce() -> Folders + Send + 'static,
    ) -> FolderFetch {
        FolderFetch::Running(std::thread::spawn(download), old)
    }

    fn finished(
        old: Option<FolderList>,
        download: impl FnOnce() -> Folders + Send + 'static,
    ) -> FolderFetch {
        let f = fetch(old, download);
        while matches!(&f, FolderFetch::Running(h, _) if !h.is_finished()) {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        f
    }

    #[allow(clippy::unnecessary_wraps)] // it stands in for a download
    fn slow() -> Folders {
        std::thread::sleep(std::time::Duration::from_secs(1));
        Ok(list("new"))
    }

    #[test]
    fn fetch_keeps_the_last_list() {
        let o = || Some(list("old"));
        assert_eq!(
            finished(o(), || Ok(list("new"))).last(),
            Some(list("new"))
        );
        assert_eq!(finished(o(), || anyhow::bail!("x")).last(), o());
        assert_eq!(finished(o(), || panic!("x")).last(), o());
        assert_eq!(fetch(o(), slow).last(), o());
        assert_eq!(fetch(None, slow).last(), None);
        assert_eq!(FolderFetch::Done(list("new")).last(), Some(list("new")));
    }

    #[test]
    fn folders_offers_the_old_list_while_loading() {
        let real = Real {
            screen: Cell::new(false),
            folders: RefCell::new(Some(fetch(Some(list("old")), slow))),
        };
        let start = std::time::Instant::now();
        for _ in 0..2 {
            assert_eq!(real.folders().unwrap(), (list("old"), true));
        }
        assert!(start.elapsed() < std::time::Duration::from_millis(100));
    }

    #[test]
    fn test_icons_mode() {
        use rbw::config::{Config, TuiIcons};
        assert_eq!(icons_mode(Err(anyhow::anyhow!("x"))), TuiIcons::Emoji);
        let cfg = Config {
            tui_icons: TuiIcons::Nerd,
            ..Config::default()
        };
        assert_eq!(icons_mode(Ok::<_, anyhow::Error>(&cfg)), TuiIcons::Nerd);
    }

    #[test]
    fn test_sort_mode() {
        use rbw::config::{Config, TuiSort};
        assert_eq!(sort_mode(Err(anyhow::anyhow!("x"))), TuiSort::Name);
        let cfg = Config {
            tui_sort: TuiSort::Modified,
            ..Config::default()
        };
        assert_eq!(
            sort_mode(Ok::<_, anyhow::Error>(&cfg)),
            TuiSort::Modified
        );
    }

    fn run_events(
        b: &FakeBackend,
        events: Vec<Option<Event>>,
    ) -> (anyhow::Result<()>, u32) {
        let mut term = ratatui::Terminal::new(
            ratatui::backend::TestBackend::new(80, 24),
        )
        .unwrap();
        let mut app = app_with(vec![login("a", "Alpha")]);
        app.seen_mtime = b.db_mtime();
        let restored = Cell::new(0);
        let res =
            run_with(&mut term, &mut app, b, events.into_iter(), || {
                restored.set(restored.get() + 1);
            });
        (res, restored.get())
    }

    fn ctrl_key(c: char) -> Event {
        Event::Key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL))
    }

    fn plain_key() -> Event {
        Event::Key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE))
    }

    fn reloads(b: &FakeBackend) -> usize {
        b.calls.borrow().iter().filter(|c| *c == "reload").count()
    }

    #[test]
    fn own_sync_is_not_stale() {
        let b = FakeBackend::default();
        run_events(&b, vec![Some(ctrl_key('s')), Some(plain_key())])
            .0
            .unwrap();
        assert_eq!(reloads(&b), 1);
    }

    #[test]
    fn outside_write_is_stale() {
        let b = FakeBackend::default();
        let mut term = term();
        let mut app = app_with(vec![login("a", "Alpha")]);
        app.seen_mtime = b.db_mtime();
        let mut n = 0;
        let events = std::iter::from_fn(|| {
            n += 1;
            match n {
                1 => Some(Some(ctrl_key('s'))),
                3 => {
                    // a write by another process
                    b.mtime.set(b.mtime.get() + 5);
                    Some(Some(plain_key()))
                }
                2 | 4 => Some(Some(plain_key())),
                _ => None,
            }
        });
        run_with(&mut term, &mut app, &b, events, || {}).unwrap();
        assert_eq!(reloads(&b), 2);
    }

    #[test]
    fn startup_write_reloads_before_first_key() {
        let b = FakeBackend {
            entries: vec![login("a", "Alpha")],
            ..FakeBackend::default()
        };
        let mut term = term();
        let mut app = app_with(vec![login("a", "Alpha")]);
        app.seen_mtime = b.db_mtime();
        // a sync that finished while the TUI started
        b.mtime.set(b.mtime.get() + 1);
        run_with(
            &mut term,
            &mut app,
            &b,
            [Some(ctrl_key('p'))].into_iter(),
            || {},
        )
        .unwrap();
        let calls = b.calls.borrow();
        assert_eq!(calls.iter().filter(|c| *c == "reload").count(), 1);
        let reload = calls.iter().position(|c| c == "reload").unwrap();
        let copy = calls
            .iter()
            .position(|c| c == "copy a-password(false)")
            .unwrap();
        assert!(reload < copy);
    }

    #[test]
    fn failed_reload_retries() {
        let b = FakeBackend {
            reload_fails: Cell::new(true),
            ..FakeBackend::default()
        };
        let mut term = term();
        let mut app = app_with(vec![login("a", "Alpha")]);
        app.seen_mtime = b.db_mtime();
        let events = vec![Some(ctrl_key('s')), Some(plain_key())];
        let mut it = events.into_iter();
        // the first reload fails; let the next one succeed
        run_with(&mut term, &mut app, &b, it.by_ref().take(1), || {})
            .unwrap();
        b.reload_fails.set(false);
        run_with(&mut term, &mut app, &b, it, || {}).unwrap();
        assert_eq!(reloads(&b), 2);
    }

    #[test]
    fn test_restore_runs_on_error() {
        // locked, and the retry after unlock fails too
        let b = FakeBackend {
            locked: Cell::new(true),
            stays_locked: true,
            ..FakeBackend::default()
        };
        let ctrl_p = KeyEvent::new(KeyCode::Char('p'), KeyModifiers::CONTROL);
        let (res, restored) =
            run_events(&b, vec![None, Some(Event::Key(ctrl_p))]);
        assert!(res.is_err());
        assert_eq!(restored, 1);
    }

    #[test]
    fn test_restore_runs_once_on_panic() {
        let mut term = ratatui::Terminal::new(
            ratatui::backend::TestBackend::new(80, 24),
        )
        .unwrap();
        let mut app = app_with(vec![login("a", "Alpha")]);
        let b = FakeBackend::default();
        let restored = Cell::new(0);
        let res =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let events = std::iter::from_fn(|| panic!("in the loop"));
                run_with(&mut term, &mut app, &b, events, || {
                    restored.set(restored.get() + 1);
                })
            }));
        assert!(res.is_err());
        assert_eq!(restored.get(), 1);
    }

    #[test]
    fn test_restore_runs_on_quit() {
        let esc = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
        let (res, restored) =
            run_events(&FakeBackend::default(), vec![Some(Event::Key(esc))]);
        assert!(res.is_ok());
        assert_eq!(restored, 1);
    }

    fn mouse(kind: MouseEventKind, column: u16, row: u16) -> Event {
        Event::Mouse(MouseEvent {
            kind,
            column,
            row,
            modifiers: KeyModifiers::NONE,
        })
    }

    fn term() -> ratatui::Terminal<ratatui::backend::TestBackend> {
        ratatui::Terminal::new(ratatui::backend::TestBackend::new(80, 24))
            .unwrap()
    }

    #[test]
    fn test_mouse_sequences() {
        let mut w = Vec::new();
        mouse_on(&mut w).unwrap();
        assert_eq!(w, b"\x1b[?1000h\x1b[?1006h");
        let mut w = Vec::new();
        mouse_off(&mut w).unwrap();
        assert_eq!(w, b"\x1b[?1006l\x1b[?1000l");
    }

    #[test]
    fn test_uncounted_mouse_events_skip_draw() {
        let mut term = term();
        let mut app = app_with(vec![login("a", "Alpha")]);
        let b = FakeBackend::default();
        app.seen_mtime = b.db_mtime();
        let ctrl_p = KeyEvent::new(KeyCode::Char('p'), KeyModifiers::CONTROL);
        let events = vec![
            Some(Event::Key(ctrl_p)),
            Some(mouse(MouseEventKind::Up(MouseButton::Left), 0, 0)),
            Some(mouse(MouseEventKind::Moved, 0, 0)),
            Some(mouse(MouseEventKind::Down(MouseButton::Middle), 0, 0)),
        ];
        run_with(&mut term, &mut app, &b, events.into_iter(), || {}).unwrap();
        let (kind, status) = app.status.as_ref().unwrap();
        assert_eq!(*kind, super::app::StatusKind::Ok);
        assert!(status.starts_with("copied"));
        // one frame before the key, one after it
        assert_eq!(term.get_frame().count(), 2);
    }

    #[test]
    fn test_counted_mouse_reaches_app() {
        let mut term = term();
        let mut app = app_with(vec![login("a", "Alpha")]);
        let b = FakeBackend::default();
        app.seen_mtime = b.db_mtime();
        run_with(&mut term, &mut app, &b, std::iter::empty(), || {}).unwrap();
        let list = app.hits.borrow().list;
        let ev = Some(mouse(
            MouseEventKind::Down(MouseButton::Left),
            list.x + 1,
            list.y,
        ));
        run_with(&mut term, &mut app, &b, std::iter::once(ev), || {})
            .unwrap();
        assert_eq!(app.focus, app::Focus::List);
    }

    fn pair(
        names: Vec<Result<String, String>>,
    ) -> anyhow::Result<Vec<(String, String)>> {
        let folders = ["1", "2"]
            .iter()
            .take(names.len())
            .map(|i| (i.to_string(), String::new()))
            .collect();
        keep_folders(folders, names)
    }

    #[test]
    fn keep_folders_skips_bad() {
        let got = pair(vec![Ok("Work".into()), Err("bad".into())]).unwrap();
        assert_eq!(got, vec![("1".to_string(), "Work".to_string())]);
    }

    #[test]
    fn keep_folders_all_bad() {
        let err =
            pair(vec![Err("bad".into()), Err("worse".into())]).unwrap_err();
        assert!(err.to_string().contains("bad"));
    }

    #[test]
    fn keep_folders_empty() {
        assert_eq!(pair(vec![]).unwrap(), Vec::<(String, String)>::new());
    }
}
