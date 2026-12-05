mod app;
mod draw;
mod feed;
mod query;
mod sidebar;

use std::cell::Cell;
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

pub fn run() -> anyhow::Result<()> {
    crate::commands::unlock()?;
    let mut db = crate::commands::load_db()?;
    if !db.favorites_synced {
        crate::commands::sync()?;
        db = crate::commands::load_db()?;
    }
    let real = Real {
        screen: Cell::new(false),
    };
    // feed decryption may prompt: it runs on the normal screen
    let mut app = App::new(db, rbw::usage::Usage::load(), &real)?;

    // installs a panic hook that restores the terminal first
    let mut term = ratatui::try_init().inspect_err(|_| ratatui::restore())?;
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
            ratatui::restore();
        }
    };
    run_with(&mut term, &mut app, &real, events, restore)?;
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
    let mut mtime = db_mtime();
    loop {
        if RESUMED.swap(false, Ordering::Relaxed) {
            term.clear()?;
        }
        term.draw(|f| draw::draw(f, app))?;
        let Some(ev) = events.next() else {
            return Ok(());
        };
        // a resize needs only the redraw at the top of the loop
        if let Some(Event::Key(key)) = ev {
            if key.kind == KeyEventKind::Press
                && app.handle_key(key, backend)? == Outcome::Quit
            {
                return Ok(());
            }
        }
        app.tick(backend);
        // a background sync rewrote the db; never decrypt from here, since
        // every agent request resets the auto-lock timer
        let now = db_mtime();
        if now != mtime {
            mtime = now;
            app.mark_stale();
        }
    }
}

fn next_event() -> std::io::Result<Option<Event>> {
    if event::poll(TICK)? {
        event::read().map(Some)
    } else {
        Ok(None)
    }
}

fn db_mtime() -> Option<std::time::SystemTime> {
    let config = rbw::config::Config::load().ok()?;
    let email = config.email.as_ref()?;
    std::fs::metadata(rbw::dirs::db_file(&config.server_name(), email))
        .ok()?
        .modified()
        .ok()
}

struct Real {
    /// the TUI holds the alternate screen and raw mode
    screen: Cell<bool>,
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

    fn is_locked(&self) -> bool {
        crate::actions::unlocked().is_err()
    }

    fn suspend(&self) -> anyhow::Result<()> {
        if self.screen.get() {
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

    fn record_usage(&self, id: &str) {
        // `record` warns on stderr, which would land on the TUI's screen
        let _ = rbw::usage::Usage::try_record(id);
    }
}

#[cfg(test)]
mod tests {
    use super::app::test_support::{app_with, login, FakeBackend};
    use super::*;
    use ratatui::crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
    use std::cell::Cell;

    fn run_events(
        b: &FakeBackend,
        events: Vec<Option<Event>>,
    ) -> (anyhow::Result<()>, u32) {
        let mut term = ratatui::Terminal::new(
            ratatui::backend::TestBackend::new(80, 24),
        )
        .unwrap();
        let mut app = app_with(vec![login("a", "Alpha")]);
        let restored = Cell::new(0);
        let res =
            run_with(&mut term, &mut app, b, events.into_iter(), || {
                restored.set(restored.get() + 1);
            });
        (res, restored.get())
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
}
