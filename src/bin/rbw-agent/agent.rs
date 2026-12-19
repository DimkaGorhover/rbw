use futures_util::StreamExt as _;

pub struct Agent {
    timer_r: tokio::sync::mpsc::UnboundedReceiver<()>,
    sync_timer_r: tokio::sync::mpsc::UnboundedReceiver<()>,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
}

impl Agent {
    pub fn new(
        timer_r: tokio::sync::mpsc::UnboundedReceiver<()>,
        sync_timer_r: tokio::sync::mpsc::UnboundedReceiver<()>,
        state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    ) -> Self {
        Self {
            timer_r,
            sync_timer_r,
            state,
        }
    }

    pub async fn run(
        self,
        listener: tokio::net::UnixListener,
    ) -> anyhow::Result<()> {
        pub enum Event {
            Request(std::io::Result<tokio::net::UnixStream>),
            Timeout(()),
            Sync(()),
        }

        let notifications = self
            .state
            .lock()
            .await
            .notifications_handler
            .get_channel()
            .await;
        let notifications =
            tokio_stream::wrappers::UnboundedReceiverStream::new(
                notifications,
            )
            .map(|message| match message {
                crate::notifications::Message::Logout => Event::Timeout(()),
                crate::notifications::Message::Sync => Event::Sync(()),
            })
            .boxed();

        let mut stream = futures_util::stream::select_all([
            tokio_stream::wrappers::UnixListenerStream::new(listener)
                .map(Event::Request)
                .boxed(),
            tokio_stream::wrappers::UnboundedReceiverStream::new(
                self.timer_r,
            )
            .map(Event::Timeout)
            .boxed(),
            tokio_stream::wrappers::UnboundedReceiverStream::new(
                self.sync_timer_r,
            )
            .map(Event::Sync)
            .boxed(),
            notifications,
        ]);
        while let Some(event) = stream.next().await {
            match event {
                Event::Request(res) => {
                    let stream = match res {
                        Ok(stream) => stream,
                        Err(e) => {
                            eprintln!(
                                "failed to accept incoming connection: {e}"
                            );
                            // without a pause, EMFILE would spin this loop
                            tokio::time::sleep(
                                std::time::Duration::from_millis(100),
                            )
                            .await;
                            continue;
                        }
                    };
                    let mut sock = crate::sock::Sock::new(stream);
                    let state = self.state.clone();
                    tokio::spawn(async move {
                        let res =
                            handle_request(&mut sock, state.clone()).await;
                        if let Err(e) = res {
                            // the client may have disconnected already, in
                            // which case there is nobody left to report to
                            if let Err(e) = sock
                                .send(&rbw::protocol::Response::Error {
                                    error: format!("{e:#}"),
                                })
                                .await
                            {
                                log::warn!(
                                    "failed to send error response: {e:#}"
                                );
                            }
                        }
                    });
                }
                Event::Timeout(()) => {
                    self.state.lock().await.clear();
                }
                Event::Sync(()) => {
                    static RUNNING: std::sync::atomic::AtomicBool =
                        std::sync::atomic::AtomicBool::new(false);
                    static AGAIN: std::sync::atomic::AtomicBool =
                        std::sync::atomic::AtomicBool::new(false);
                    let state = self.state.clone();
                    let _ = spawn_coalesced(&RUNNING, &AGAIN, move || {
                        let state = state.clone();
                        async move {
                            // this could fail if we aren't logged in, but
                            // we don't care about that
                            if let Err(e) =
                                crate::actions::sync(None, state).await
                            {
                                eprintln!("failed to sync: {e:#}");
                            }
                        }
                    });
                    self.state.lock().await.set_sync_timeout();
                }
            }
        }
        Ok(())
    }
}

// Clears the running flag if the worker task dies (e.g. a panic in sync)
// while it still owns the slot.
struct SlotGuard(&'static std::sync::atomic::AtomicBool, bool);

impl Drop for SlotGuard {
    fn drop(&mut self) {
        if self.1 {
            self.0.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

// Runs at most one background sync at a time; events that arrive meanwhile
// collapse into a single follow-up run. `again` is set before `running` is
// claimed, so an event can never be lost between the worker's last check and
// its exit.
fn spawn_coalesced<F, Fut>(
    running: &'static std::sync::atomic::AtomicBool,
    again: &'static std::sync::atomic::AtomicBool,
    sync: F,
) -> Option<tokio::task::JoinHandle<()>>
where
    F: Fn() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send,
{
    use std::sync::atomic::Ordering::SeqCst;
    again.store(true, SeqCst);
    if running.swap(true, SeqCst) {
        return None;
    }
    Some(tokio::spawn(async move {
        let mut guard = SlotGuard(running, true);
        loop {
            while again.swap(false, SeqCst) {
                sync().await;
            }
            guard.1 = false;
            running.store(false, SeqCst);
            if !again.load(SeqCst) || running.swap(true, SeqCst) {
                break;
            }
            guard.1 = true;
        }
    }))
}

async fn handle_request(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    let req = sock.recv().await?;
    let req = match req {
        Ok(msg) => msg,
        Err(error) => {
            sock.send(&rbw::protocol::Response::Error { error }).await?;
            return Ok(());
        }
    };
    let (action, environment) = req.into_parts();
    let (gone_tx, gone) = tokio::sync::watch::channel(false);
    let hangup = sock.hangup()?;
    let watcher = tokio::spawn(async move {
        hangup.await;
        let _ = gone_tx.send(true);
    });
    let res = crate::actions::CLIENT_GONE
        .scope(gone, dispatch(sock, state.clone(), &action, &environment))
        .await;
    watcher.abort();
    let set_timeout = res?;

    let mut state = state.lock().await;
    if can_prompt(&action) {
        state.set_last_environment(environment);
    }
    if set_timeout {
        state.set_timeout();
    }

    Ok(())
}

// Whether the request may open a prompt, and so should move the prompt
// terminal to the requester's environment. No `_` arm: a new action must
// choose.
fn can_prompt(action: &rbw::protocol::Action) -> bool {
    use rbw::protocol::Action as A;
    match action {
        A::Unlock | A::Login { .. } | A::Decrypt { .. } | A::Register => true,
        A::DecryptMany { prompt, .. }
        | A::CopyDecrypted { prompt, .. }
        | A::Totp { prompt, .. }
        | A::CopyTotp { prompt, .. } => *prompt,
        A::CheckLock
        | A::Lock
        | A::Sync
        | A::Encrypt { .. }
        | A::ClipboardStore { .. }
        | A::Quit
        | A::Version => false,
    }
}

// Returns whether the request should restart the lock timer.
async fn dispatch(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    action: &rbw::protocol::Action,
    environment: &rbw::protocol::Environment,
) -> anyhow::Result<bool> {
    Ok(match action {
        rbw::protocol::Action::Register => {
            crate::actions::register(sock, environment).await?;
            true
        }
        rbw::protocol::Action::Login { explicit } => {
            crate::actions::login(
                sock,
                state.clone(),
                environment,
                *explicit,
            )
            .await?;
            true
        }
        rbw::protocol::Action::Unlock => {
            crate::actions::unlock(sock, state.clone(), environment).await?;
            true
        }
        rbw::protocol::Action::CheckLock => {
            crate::actions::check_lock(sock, state.clone()).await?;
            false
        }
        rbw::protocol::Action::Lock => {
            crate::actions::lock(sock, state.clone()).await?;
            false
        }
        rbw::protocol::Action::Sync => {
            crate::actions::sync(Some(sock), state.clone()).await?;
            false
        }
        rbw::protocol::Action::Decrypt {
            cipherstring,
            entry_key,
            org_id,
        } => {
            let cipherstring = cipherstring.clone();
            let entry_key = entry_key.clone();
            let org_id = org_id.clone();
            crate::actions::decrypt(
                sock,
                state.clone(),
                environment,
                &cipherstring,
                entry_key.as_deref(),
                org_id.as_deref(),
            )
            .await?;
            true
        }
        rbw::protocol::Action::DecryptMany { items, prompt } => {
            crate::actions::decrypt_many(
                sock,
                state.clone(),
                environment,
                items,
                *prompt,
            )
            .await?;
            true
        }
        rbw::protocol::Action::Encrypt {
            plaintext,
            entry_key,
            org_id,
        } => {
            crate::actions::encrypt(
                sock,
                state.clone(),
                plaintext,
                entry_key.as_deref(),
                org_id.as_deref(),
            )
            .await?;
            true
        }
        rbw::protocol::Action::ClipboardStore { text } => {
            crate::actions::clipboard_store(sock, state.clone(), text)
                .await?;
            true
        }
        rbw::protocol::Action::CopyDecrypted { item, prompt } => {
            crate::actions::copy_decrypted(
                sock,
                state.clone(),
                environment,
                item,
                *prompt,
            )
            .await?;
            true
        }
        // a live refresh (no prompt) must not keep the vault unlocked
        rbw::protocol::Action::Totp { item, prompt } => {
            crate::actions::totp(
                sock,
                state.clone(),
                environment,
                item,
                *prompt,
            )
            .await?;
            *prompt
        }
        rbw::protocol::Action::CopyTotp { item, prompt } => {
            crate::actions::copy_totp(
                sock,
                state.clone(),
                environment,
                item,
                *prompt,
            )
            .await?;
            true
        }
        rbw::protocol::Action::Quit => {
            // let a running sync finish its save, but don't hang on a stuck one
            // the guard must live until `exit` so no sync starts meanwhile
            let _sync = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                crate::actions::SYNC.lock(),
            )
            .await;
            // a signal-killed agent never gets here and leaves the clipboard
            #[cfg(feature = "clipboard")]
            {
                let mut state = state.lock().await;
                let state = &mut *state;
                if let (Some(clipboard), Some(copied)) =
                    (&mut state.clipboard, &state.clipboard_text)
                {
                    let cur = clipboard
                        .get_text()
                        .ok()
                        .map(zeroize::Zeroizing::new);
                    if crate::actions::should_clear(
                        cur.as_deref().map(String::as_str),
                        copied,
                    ) {
                        let _ = clipboard.clear();
                    }
                }
            }
            // exit runs no destructors, so TermOnDrop would not close these
            rbw::pinentry::terminate_all();
            std::process::exit(0)
        }
        rbw::protocol::Action::Version => {
            crate::actions::version(sock).await?;
            false
        }
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

    #[test]
    fn can_prompt_only_for_prompting_actions() {
        use rbw::protocol::{Action as A, DecryptItem};
        let item = || DecryptItem {
            cipherstring: String::new(),
            entry_key: None,
            org_id: None,
        };
        for a in [
            A::CheckLock,
            A::Lock,
            A::Sync,
            A::Version,
            A::Quit,
            A::Encrypt {
                plaintext: String::new(),
                entry_key: None,
                org_id: None,
            },
            A::ClipboardStore {
                text: String::new(),
            },
        ] {
            assert!(!super::can_prompt(&a), "{a:?}");
        }
        for prompt in [false, true] {
            for a in [
                A::DecryptMany {
                    items: vec![],
                    prompt,
                },
                A::CopyDecrypted {
                    item: item(),
                    prompt,
                },
                A::Totp {
                    item: item(),
                    prompt,
                },
                A::CopyTotp {
                    item: item(),
                    prompt,
                },
            ] {
                assert_eq!(super::can_prompt(&a), prompt, "{a:?}");
            }
        }
        for a in [
            A::Unlock,
            A::Login { explicit: false },
            A::Register,
            A::Decrypt {
                cipherstring: String::new(),
                entry_key: None,
                org_id: None,
            },
        ] {
            assert!(super::can_prompt(&a), "{a:?}");
        }
    }

    #[tokio::test]
    async fn coalesces_events_during_a_running_sync() {
        static RUNNING: AtomicBool = AtomicBool::new(false);
        static AGAIN: AtomicBool = AtomicBool::new(false);
        static RUNS: AtomicUsize = AtomicUsize::new(0);
        let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
        let g = gate.clone();
        let _ = super::spawn_coalesced(&RUNNING, &AGAIN, move || {
            let g = g.clone();
            async move {
                RUNS.fetch_add(1, SeqCst);
                drop(g.acquire().await.unwrap());
            }
        });
        tokio::task::yield_now().await;
        for _ in 0..10 {
            let _ = super::spawn_coalesced(&RUNNING, &AGAIN, || async {
                RUNS.fetch_add(100, SeqCst);
            });
        }
        gate.add_permits(10);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while RUNNING.load(SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("RUNNING stuck");
        assert_eq!(RUNS.load(SeqCst), 2);
    }

    #[tokio::test]
    async fn panicking_sync_frees_the_slot() {
        static RUNNING: AtomicBool = AtomicBool::new(false);
        static AGAIN: AtomicBool = AtomicBool::new(false);
        let h = super::spawn_coalesced(&RUNNING, &AGAIN, || async {
            panic!("boom");
        })
        .unwrap();
        assert!(h.await.is_err());
        assert!(!RUNNING.load(SeqCst));
    }
}
