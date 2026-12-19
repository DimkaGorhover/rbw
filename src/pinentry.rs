use crate::prelude::*;

use std::convert::TryFrom as _;

use tokio::io::AsyncWriteExt as _;

pub async fn getpin(
    pinentry: &str,
    prompt: &str,
    desc: &str,
    err: Option<&str>,
    environment: &crate::protocol::Environment,
    grab: bool,
) -> Result<crate::locked::Password> {
    let (mut child, term) = spawn(pinentry, environment, grab)?;
    // unwrap is safe because we specified stdin as piped in the command opts
    // above
    let mut stdin = child.stdin.take().unwrap();

    let mut ncommands = 1;
    stdin
        .write_all(b"SETTITLE rbw\n")
        .await
        .map_err(|source| Error::WriteStdin { source })?;
    ncommands += 1;
    stdin
        .write_all(
            format!("SETPROMPT {}\n", assuan_escape(prompt)).as_bytes(),
        )
        .await
        .map_err(|source| Error::WriteStdin { source })?;
    ncommands += 1;
    stdin
        .write_all(format!("SETDESC {}\n", assuan_escape(desc)).as_bytes())
        .await
        .map_err(|source| Error::WriteStdin { source })?;
    ncommands += 1;
    if let Some(err) = err {
        stdin
            .write_all(
                format!("SETERROR {}\n", assuan_escape(err)).as_bytes(),
            )
            .await
            .map_err(|source| Error::WriteStdin { source })?;
        ncommands += 1;
    }
    stdin
        .write_all(b"GETPIN\n")
        .await
        .map_err(|source| Error::WriteStdin { source })?;
    ncommands += 1;
    drop(stdin);

    let mut buf = crate::locked::Vec::new();
    buf.zero();
    // unwrap is safe because we specified stdout as piped in the command opts
    // above
    let len = read_password(
        ncommands,
        buf.data_mut(),
        child.stdout.as_mut().unwrap(),
    )
    .await?;
    buf.truncate(len);

    child
        .wait()
        .await
        .map_err(|source| Error::PinentryWait { source })?;
    term.done();

    Ok(crate::locked::Password::new(buf))
}

fn spawn(
    pinentry: &str,
    environment: &crate::protocol::Environment,
    grab: bool,
) -> Result<(tokio::process::Child, TermOnDrop)> {
    let mut opts = tokio::process::Command::new(pinentry);
    opts.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    // no prompt may hold the agent forever, e.g. one opened for ssh
    let mut args = vec!["--timeout".into(), "120".into()];
    if let Some(tty) = environment.tty() {
        args.extend(["--ttyname".into(), tty.into()]);
    }

    let env_vars = environment.env_vars();
    // Not all pinentry appear to respect the --display flag, so we also keep the environment
    // variable.
    if let Some(display) =
        env_vars.get(std::ffi::OsString::from("DISPLAY").as_os_str())
    {
        args.extend(["--display".into(), display.clone()]);
    }
    if !grab {
        args.push("--no-global-grab".into());
    }
    opts.args(args);

    for env_var in &*crate::protocol::ENVIRONMENT_VARIABLES_OS {
        if let Some(val) = env_vars.get(env_var) {
            opts.env(env_var, val);
        } else {
            opts.env_remove(env_var);
        }
    }

    // its own session, so TermOnDrop can signal the whole group; in a mere
    // background group a terminal prompt would be stopped when it reads the tty
    // SAFETY: setsid is async-signal-safe and nothing here allocates;
    // an error of setsid makes the spawn fail (Error::Spawn)
    unsafe {
        opts.pre_exec(|| {
            rustix::process::setsid()?;
            Ok(())
        });
    }

    let child = opts.spawn().map_err(|source| Error::Spawn { source })?;
    let pid = child.id();
    prompts().extend(pid);
    Ok((child, TermOnDrop(pid)))
}

// process groups of the open prompts; a pid is removed and signalled under one
// lock, so a cancel can't signal a pid after it left the list. A small gap
// remains between `wait()` reaping the child and `done()` removing its pid:
// the pid could be reused there and `terminate_all` would signal its group
static PROMPTS: std::sync::Mutex<Vec<u32>> =
    std::sync::Mutex::new(Vec::new());

fn prompts() -> std::sync::MutexGuard<'static, Vec<u32>> {
    PROMPTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Closes every open prompt, for an exit that runs no destructors.
pub fn terminate_all() {
    for &pid in prompts().iter() {
        term_group(pid);
    }
}

fn term_group(pid: u32) {
    if let Ok(pid) = i32::try_from(pid) {
        // SAFETY: kill has no memory effects; the pid is our unreaped
        // child, which leads its own group since spawn
        unsafe {
            libc::kill(-pid, libc::SIGTERM);
        }
    }
}

// SIGTERM, not kill_on_drop's SIGKILL: pinentry-curses restores the tty on
// SIGTERM. Fires when the prompt is dropped, e.g. its client went away. A
// wrapper such as rbw-pinentry-keyring starts the real pinentry, so the whole
// group is told.
struct TermOnDrop(Option<u32>);

impl TermOnDrop {
    /// The prompt has exited and was reaped: forget it without a signal.
    /// Until this runs the reaped pid is still listed (see `PROMPTS`).
    fn done(mut self) {
        if let Some(pid) = self.0.take() {
            prompts().retain(|&p| p != pid);
        }
    }
}

impl Drop for TermOnDrop {
    fn drop(&mut self) {
        if let Some(pid) = self.0 {
            let mut prompts = prompts();
            prompts.retain(|&p| p != pid);
            term_group(pid);
        }
    }
}

/// Shows an OK/Cancel dialog. `Ok(true)` is OK, `Ok(false)` is Cancel.
pub async fn confirm(
    pinentry: &str,
    title: &str,
    desc: &str,
    ok: &str,
    cancel: &str,
    environment: &crate::protocol::Environment,
) -> Result<bool> {
    // declared after child in spawn's tuple, so dropped first: the pid is
    // not yet reaped
    let (mut child, term) = spawn(pinentry, environment, false)?;
    // unwrap is safe because we specified stdin as piped in spawn
    let mut stdin = child.stdin.take().unwrap();
    for cmd in [
        format!("SETTITLE {}\n", assuan_escape(title)),
        format!("SETDESC {}\n", assuan_escape(desc)),
        format!("SETOK {}\n", assuan_escape(ok)),
        format!("SETCANCEL {}\n", assuan_escape(cancel)),
        "CONFIRM\n".to_string(),
    ] {
        stdin
            .write_all(cmd.as_bytes())
            .await
            .map_err(|source| Error::WriteStdin { source })?;
    }
    drop(stdin);

    // the greeting plus one OK per command
    let answer = read_confirm(6, child.stdout.as_mut().unwrap()).await?;
    child
        .wait()
        .await
        .map_err(|source| Error::PinentryWait { source })?;
    term.done();
    Ok(answer)
}

async fn read_confirm<R>(mut ncommands: u8, r: R) -> Result<bool>
where
    R: tokio::io::AsyncRead + Unpin + Send,
{
    use tokio::io::AsyncBufReadExt as _;
    let mut lines = tokio::io::BufReader::new(r).lines();
    while let Some(line) = lines
        .next_line()
        .await
        .map_err(|source| Error::PinentryReadOutput { source })?
    {
        if line == "OK" || line.starts_with("OK ") {
            ncommands -= 1;
            if ncommands == 0 {
                return Ok(true);
            }
        } else if line.starts_with("S ") {
            // status line
        } else if let Some(err) = line.strip_prefix("ERR ") {
            let mut split = err.splitn(2, ' ');
            return match split.next() {
                // cancelled, not confirmed
                Some("83886179" | "83886194") => Ok(false),
                _ => Err(Error::PinentryErrorMessage {
                    error: split
                        .next()
                        .unwrap_or("unknown error")
                        .to_string(),
                }),
            };
        } else {
            return Err(Error::FailedToParsePinentry { out: line });
        }
    }
    Err(Error::PinentryReadOutput {
        source: std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "unexpected EOF",
        ),
    })
}

// Assuan percent-escapes; a raw newline would start a new command.
fn assuan_escape(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

async fn read_password<R>(
    mut ncommands: u8,
    data: &mut [u8],
    mut r: R,
) -> Result<usize>
where
    R: tokio::io::AsyncRead + tokio::io::AsyncReadExt + Unpin + Send,
{
    let mut len = 0;
    loop {
        let nl = data.iter().take(len).position(|c| *c == b'\n');
        if let Some(nl) = nl {
            if data.starts_with(b"OK") {
                if ncommands == 1 {
                    len = 0;
                    break;
                }
                data.copy_within((nl + 1).., 0);
                len -= nl + 1;
                ncommands -= 1;
            } else if data.starts_with(b"D ") {
                data.copy_within(2..nl, 0);
                len = nl - 2;
                break;
            } else if data.starts_with(b"S ") {
                data.copy_within((nl + 1).., 0);
                len -= nl + 1;
            } else if data.starts_with(b"ERR ") {
                let line = String::from_utf8_lossy(&data[..nl]);
                let mut split = line.splitn(3, ' ');
                let _ = split.next(); // ERR
                let code = split.next();
                match code {
                    Some("83886179") => {
                        return Err(Error::PinentryCancelled);
                    }
                    Some(code) => {
                        if let Some(error) = split.next() {
                            return Err(Error::PinentryErrorMessage {
                                error: error.to_string(),
                            });
                        }
                        return Err(Error::PinentryErrorMessage {
                            error: format!("unknown error ({code})"),
                        });
                    }
                    None => {
                        return Err(Error::PinentryErrorMessage {
                            error: "unknown error".to_string(),
                        });
                    }
                }
            } else {
                return Err(Error::FailedToParsePinentry {
                    out: String::from_utf8_lossy(&data[..nl]).to_string(),
                });
            }
        } else {
            let bytes = r
                .read(&mut data[len..])
                .await
                .map_err(|source| Error::PinentryReadOutput { source })?;
            if bytes == 0 {
                return Err(Error::PinentryReadOutput {
                    source: std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "unexpected EOF",
                    ),
                });
            }
            len += bytes;
        }
    }

    len = percent_decode(&mut data[..len]);

    Ok(len)
}

// not using the percent-encoding crate because it doesn't provide a way to do
// this in-place, and we want the password to always live within the locked
// vec. should really move something like this into the percent-encoding crate
// at some point.
fn percent_decode(buf: &mut [u8]) -> usize {
    let mut read_idx = 0;
    let mut write_idx = 0;
    let len = buf.len();

    while read_idx < len {
        let mut c = buf[read_idx];

        if c == b'%' && read_idx + 2 < len {
            if let Some(h) = char::from(buf[read_idx + 1]).to_digit(16) {
                if let Some(l) = char::from(buf[read_idx + 2]).to_digit(16) {
                    // h and l were parsed from a single hex digit, so they
                    // must be in the range 0-15, so these unwraps are safe
                    c = u8::try_from(h).unwrap() * 0x10
                        + u8::try_from(l).unwrap();
                    read_idx += 2;
                }
            }
        }

        buf[write_idx] = c;
        read_idx += 1;
        write_idx += 1;
    }

    write_idx
}

#[test]
fn test_parse_error_hides_later_lines() {
    let mut buf = [0; 64];
    let err = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(read_password(
            0,
            &mut buf,
            &b"# comment\nD hunter2\nOK\n"[..],
        ))
        .unwrap_err();
    let msg = err.to_string();
    assert!(!msg.contains("hunter2"), "{msg}");
}

#[test]
fn test_read_password() {
    let good_inputs = &[
        (0, &b"D super secret password\n"[..]),
        (4, &b"OK\nOK\nOK\nD super secret password\nOK\n"[..]),
        (12, &b"OK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nD super secret password\nOK\n"[..]),
        (24, &b"OK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nOK\nD super secret password\nOK\n"[..]),
    ];
    for (ncommands, input) in good_inputs {
        let mut buf = [0; 64];
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let len = read_password(*ncommands, &mut buf, &input[..])
                .await
                .unwrap();
            assert_eq!(&buf[0..len], b"super secret password");
        });
    }

    let match_inputs = &[
        (&b"OK\nOK\nOK\nOK\n"[..], &b""[..]),
        (&b"D foo%25bar\n"[..], &b"foo%bar"[..]),
        (&b"D foo%0abar\n"[..], &b"foo\nbar"[..]),
        (&b"D foo%0Abar\n"[..], &b"foo\nbar"[..]),
        (&b"D foo%0Gbar\n"[..], &b"foo%0Gbar"[..]),
        (&b"D foo%0\n"[..], &b"foo%0"[..]),
        (&b"D foo%\n"[..], &b"foo%"[..]),
        (&b"D %25foo\n"[..], &b"%foo"[..]),
        (&b"D %25\n"[..], &b"%"[..]),
    ];

    for (input, output) in match_inputs {
        let mut buf = [0; 64];
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let len = read_password(4, &mut buf, &input[..]).await.unwrap();
            assert_eq!(&buf[0..len], &output[..]);
        });
    }
}

#[test]
fn read_password_non_utf8_err_is_cancel() {
    let input = b"ERR 83886179 Abbruch \xe4\n";
    let mut buf = [0; 64];
    let err = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(read_password(0, &mut buf, &input[..]))
        .unwrap_err();
    assert!(
        matches!(err, Error::PinentryCancelled),
        "expected PinentryCancelled, got {err}"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn script(body: &str) -> (tempfile::TempDir, String) {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pinentry");
        std::fs::write(&path, format!("#!/bin/sh\n{body}")).unwrap();
        std::fs::set_permissions(
            &path,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let path = path.to_str().unwrap().to_string();
        (dir, path)
    }

    #[tokio::test]
    async fn test_dropped_prompt_terminates_pinentry() {
        use std::os::unix::process::ExitStatusExt as _;
        let (_dir, path) = script("exec sleep 60\n");
        let (mut child, term) =
            spawn(&path, &crate::protocol::Environment::default(), true)
                .unwrap();
        drop(term);
        let status = child.wait().await.unwrap();
        assert_eq!(status.signal(), Some(libc::SIGTERM));
    }

    #[tokio::test]
    async fn dropped_prompt_terminates_group() {
        let (dir, path) = script(
            "sleep 60 &\necho $! > \"$0.tmp\"\nmv \"$0.tmp\" \"${0%/*}/pid\"\nwait\n",
        );
        let (mut child, term) =
            spawn(&path, &crate::protocol::Environment::default(), true)
                .unwrap();
        let timeout = std::time::Duration::from_secs(5);
        let tick = std::time::Duration::from_millis(10);
        let grandchild: i32 = tokio::time::timeout(timeout, async {
            loop {
                if let Ok(pid) =
                    std::fs::read_to_string(dir.path().join("pid"))
                {
                    break pid.trim().parse().unwrap();
                }
                tokio::time::sleep(tick).await;
            }
        })
        .await
        .unwrap();
        drop(term);
        child.wait().await.unwrap();
        let err = tokio::time::timeout(timeout, async {
            // SAFETY: signal 0 only checks that the process exists
            while unsafe { libc::kill(grandchild, 0) } == 0 {
                tokio::time::sleep(tick).await;
            }
            std::io::Error::last_os_error()
        })
        .await
        .expect("the grandchild outlived the prompt");
        assert_eq!(err.raw_os_error(), Some(libc::ESRCH));
    }

    fn listed(pid: u32) -> bool {
        prompts().contains(&pid)
    }

    #[tokio::test]
    async fn open_prompt_is_listed_until_dropped() {
        let (_dir, path) = script("exec sleep 60\n");
        let (child, term) =
            spawn(&path, &crate::protocol::Environment::default(), true)
                .unwrap();
        let pid = child.id().unwrap();
        assert!(listed(pid));
        drop(term);
        assert!(!listed(pid));
    }

    #[tokio::test]
    async fn finished_prompt_is_unlisted() {
        let (_dir, path) = script("exit 0\n");
        let (mut child, term) =
            spawn(&path, &crate::protocol::Environment::default(), true)
                .unwrap();
        let pid = child.id().unwrap();
        assert!(listed(pid));
        child.wait().await.unwrap();
        term.done();
        assert!(!listed(pid));
    }

    #[tokio::test]
    async fn spawned_pinentry_answers() {
        let (_dir, path) = script(
            "cat > /dev/null\nprintf 'OK\\nOK\\nOK\\nOK\\nD secret\\nOK\\n'\n",
        );
        let env = crate::protocol::Environment::default();
        let password =
            getpin(&path, "p", "d", None, &env, true).await.unwrap();
        assert_eq!(password.password(), b"secret");
    }

    #[test]
    fn test_assuan_escape() {
        assert_eq!(assuan_escape("a%b\r\nc"), "a%25b%0D%0Ac");
        assert_eq!(assuan_escape("API key client__id"), "API key client__id");
    }

    #[tokio::test]
    async fn confirm_ok() {
        assert!(read_confirm(3, &b"OK\nS foo\nOK\nOK\n"[..]).await.unwrap());
    }

    #[tokio::test]
    async fn confirm_cancel() {
        let r =
            read_confirm(2, &b"OK\nERR 83886179 Operation cancelled\n"[..]);
        assert!(!r.await.unwrap());
    }

    #[tokio::test]
    async fn confirm_not_confirmed() {
        let r = read_confirm(2, &b"OK\nERR 83886194 Not confirmed\n"[..]);
        assert!(!r.await.unwrap());
    }

    #[tokio::test]
    async fn confirm_timeout_is_error() {
        let r = read_confirm(2, &b"OK\nERR 83886142 Timeout\n"[..]);
        assert!(r.await.is_err());
    }

    #[tokio::test]
    async fn confirm_eof_is_error() {
        assert!(read_confirm(3, &b"OK\n"[..]).await.is_err());
    }
}
