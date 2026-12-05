use std::{io::Read as _, os::unix::ffi::OsStringExt as _};

use anyhow::Context as _;

/// The agent answered but could not decrypt (bad data); unlike a connection
/// error, the caller may skip such an entry.
#[derive(Debug, thiserror::Error)]
#[error("failed to decrypt: {0}")]
pub struct DecryptRejected(pub String);

pub fn register() -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::Register)
}

pub fn login(explicit: bool) -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::Login { explicit })
}

pub fn unlock() -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::Unlock)
}

pub fn unlocked() -> anyhow::Result<()> {
    match crate::sock::Sock::connect() {
        Ok(mut sock) => {
            sock.send(&rbw::protocol::Request::new(
                get_environment(),
                rbw::protocol::Action::CheckLock,
            ))?;

            let res = sock.recv()?;
            match res {
                rbw::protocol::Response::Ack => Ok(()),
                rbw::protocol::Response::Error { error } => {
                    Err(anyhow::anyhow!("{error}"))
                }
                _ => {
                    Err(anyhow::anyhow!("unexpected message: {}", res.kind()))
                }
            }
        }
        Err(e) => {
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::NotFound
            ) {
                anyhow::bail!("agent not running");
            }
            Err(e.into())
        }
    }
}

pub fn sync() -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::Sync)
}

pub fn lock() -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::Lock)
}

pub fn quit() -> anyhow::Result<()> {
    match crate::sock::Sock::connect() {
        Ok(mut sock) => {
            let pidfile = rbw::dirs::pid_file();
            let mut pid = String::new();
            std::fs::File::open(pidfile)?.read_to_string(&mut pid)?;
            let Some(pid) =
                rustix::process::Pid::from_raw(pid.trim_end().parse()?)
            else {
                anyhow::bail!("failed to read pid from pidfile");
            };
            sock.send(&rbw::protocol::Request::new(
                get_environment(),
                rbw::protocol::Action::Quit,
            ))?;
            wait_for_exit(pid);
            Ok(())
        }
        Err(e) => match e.kind() {
            // if the socket doesn't exist, or the socket exists but nothing
            // is listening on it, the agent must already be not running
            std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::NotFound => Ok(()),
            _ => Err(e.into()),
        },
    }
}

pub fn decrypt(
    cipherstring: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<String> {
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::new(
        get_environment(),
        rbw::protocol::Action::Decrypt {
            cipherstring: cipherstring.to_string(),
            entry_key: entry_key.map(std::string::ToString::to_string),
            org_id: org_id.map(std::string::ToString::to_string),
        },
    ))?;

    let res = sock.recv()?;
    match res {
        rbw::protocol::Response::Decrypt { plaintext } => Ok(plaintext),
        rbw::protocol::Response::Error { error } => {
            Err(DecryptRejected(error).into())
        }
        _ => Err(anyhow::anyhow!("unexpected message: {}", res.kind())),
    }
}

// one round trip; an item the agent can't decrypt is an `Err` of its own
// prompt: false never prompts: an item that needs the master password is
// an `Err` of "master password required"
pub fn decrypt_many(
    items: Vec<rbw::protocol::DecryptItem>,
    prompt: bool,
) -> anyhow::Result<Vec<Result<String, String>>> {
    let len = items.len();
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::new(
        get_environment(),
        rbw::protocol::Action::DecryptMany { items, prompt },
    ))?;

    decrypt_many_response(sock.recv()?, len)
}

// a DecryptMany reply holds plaintexts: never Debug-format it
fn decrypt_many_response(
    res: rbw::protocol::Response,
    len: usize,
) -> anyhow::Result<Vec<Result<String, String>>> {
    match res {
        rbw::protocol::Response::DecryptMany { plaintexts } => {
            if plaintexts.len() == len {
                Ok(plaintexts)
            } else {
                Err(anyhow::anyhow!(
                    "agent returned {} plaintexts for {len} items",
                    plaintexts.len()
                ))
            }
        }
        rbw::protocol::Response::Error { error } => {
            Err(anyhow::anyhow!("failed to decrypt: {error}"))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {}", res.kind())),
    }
}

pub fn encrypt(
    plaintext: &str,
    org_id: Option<&str>,
) -> anyhow::Result<String> {
    encrypt_with_key(plaintext, None, org_id)
}

pub fn encrypt_with_key(
    plaintext: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<String> {
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::new(
        get_environment(),
        rbw::protocol::Action::Encrypt {
            plaintext: plaintext.to_string(),
            entry_key: entry_key.map(std::string::ToString::to_string),
            org_id: org_id.map(std::string::ToString::to_string),
        },
    ))?;

    let res = sock.recv()?;
    match res {
        rbw::protocol::Response::Encrypt { cipherstring } => Ok(cipherstring),
        rbw::protocol::Response::Error { error } => {
            Err(anyhow::anyhow!("failed to encrypt: {error}"))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {}", res.kind())),
    }
}

pub fn clipboard_store(text: &str) -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::ClipboardStore {
        text: text.to_string(),
    })
}

#[allow(dead_code)] // used by Task 10
pub fn copy_decrypted(
    item: rbw::protocol::DecryptItem,
    prompt: bool,
) -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::CopyDecrypted { item, prompt })
}

// the code and how many seconds it stays valid. prompt: false never prompts
// and fails if the entry needs the master password
#[allow(dead_code)] // used by Task 10
pub fn totp(
    item: rbw::protocol::DecryptItem,
    prompt: bool,
) -> anyhow::Result<(String, u64)> {
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::new(
        get_environment(),
        rbw::protocol::Action::Totp { item, prompt },
    ))?;

    let res = sock.recv()?;
    match res {
        rbw::protocol::Response::Totp { code, remaining } => {
            Ok((code, remaining))
        }
        rbw::protocol::Response::Error { error } => {
            Err(anyhow::anyhow!("{error}"))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {}", res.kind())),
    }
}

pub fn copy_totp(
    item: rbw::protocol::DecryptItem,
    prompt: bool,
) -> anyhow::Result<()> {
    simple_action(rbw::protocol::Action::CopyTotp { item, prompt })
}

pub fn version() -> anyhow::Result<u32> {
    let mut sock = connect()?;
    sock.send(&rbw::protocol::Request::new(
        get_environment(),
        rbw::protocol::Action::Version,
    ))?;

    let res = sock.recv()?;
    match res {
        rbw::protocol::Response::Version { version } => Ok(version),
        rbw::protocol::Response::Error { error } => {
            Err(anyhow::anyhow!("failed to get version: {error}"))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {}", res.kind())),
    }
}

fn simple_action(action: rbw::protocol::Action) -> anyhow::Result<()> {
    let mut sock = connect()?;

    sock.send(&rbw::protocol::Request::new(get_environment(), action))?;

    let res = sock.recv()?;
    match res {
        rbw::protocol::Response::Ack => Ok(()),
        rbw::protocol::Response::Error { error } => {
            Err(anyhow::anyhow!("{error}"))
        }
        _ => Err(anyhow::anyhow!("unexpected message: {}", res.kind())),
    }
}

fn connect() -> anyhow::Result<crate::sock::Sock> {
    crate::sock::Sock::connect().with_context(|| {
        let log = rbw::dirs::agent_stderr_file();
        format!(
            "failed to connect to rbw-agent \
            (this often means that the agent failed to start; \
            check {} for agent logs)",
            log.display()
        )
    })
}

fn wait_for_exit(pid: rustix::process::Pid) {
    loop {
        if rustix::process::test_kill_process(pid).is_err() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn get_environment() -> rbw::protocol::Environment {
    let tty = std::env::var_os("RBW_TTY").or_else(|| {
        rustix::termios::ttyname(std::io::stdin(), vec![])
            .ok()
            .map(|p| std::ffi::OsString::from_vec(p.as_bytes().to_vec()))
    });
    rbw::protocol::Environment::from_process(tty)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decrypt_many_mismatch_hides_plaintexts() {
        let res = rbw::protocol::Response::DecryptMany {
            plaintexts: vec![Ok("s3cret".to_string())],
        };
        let e = decrypt_many_response(res, 2).unwrap_err();
        let msg = format!("{e:#} {e:?}");
        assert!(!msg.contains("s3cret"), "{msg}");
        assert!(msg.contains("agent returned 1 plaintexts for 2 items"));
    }

    #[test]
    fn test_misrouted_reply_hides_secret() {
        let e = decrypt_many_response(
            rbw::protocol::Response::Decrypt {
                plaintext: "s3cret".to_string(),
            },
            1,
        )
        .unwrap_err();
        let msg = format!("{e:#} {e:?}");
        assert!(!msg.contains("s3cret"), "{msg}");
        assert!(msg.contains("unexpected message: Decrypt"), "{msg}");

        let e = decrypt_many_response(
            rbw::protocol::Response::Totp {
                code: "424242".to_string(),
                remaining: 1,
            },
            1,
        )
        .unwrap_err();
        let msg = format!("{e:#} {e:?}");
        assert!(!msg.contains("424242"), "{msg}");
        assert!(msg.contains("unexpected message: Totp"), "{msg}");
    }
}
