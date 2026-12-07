use crate::prelude::*;

use std::io::Write as _;

use std::io::IsTerminal as _;

// when editing existing contents, empty piped input is refused, since it is
// much more likely to come from running in a context without any stdin than
// from actually wanting to clear everything
pub fn edit(contents: &str, help: &str, existing: bool) -> Result<String> {
    if !std::io::stdin().is_terminal() {
        // directly read from piped content
        let res = std::io::read_to_string(std::io::stdin())
            .map_err(|err| Error::FailedToReadFromStdin { err })?;
        if existing && res.trim().is_empty() {
            return Err(Error::EmptyStdin);
        }
        return Ok(res);
    }

    let mut var = "VISUAL";
    let editor = std::env::var_os(var).unwrap_or_else(|| {
        var = "EDITOR";
        std::env::var_os(var).unwrap_or_else(|| "/usr/bin/vim".into())
    });

    let dir =
        tempfile::tempdir().map_err(|err| Error::EditTempFile { err })?;
    let file = dir.path().join("rbw");
    let mut fh = std::fs::File::create(&file)
        .map_err(|err| Error::EditTempFile { err })?;
    fh.write_all(contents.as_bytes())
        .and_then(|()| fh.write_all(help.as_bytes()))
        .map_err(|err| Error::EditTempFile { err })?;
    drop(fh);

    let (cmd, args) = if contains_shell_metacharacters(&editor) {
        let mut cmdline = std::ffi::OsString::new();
        cmdline.extend([
            editor.as_ref(),
            std::ffi::OsStr::new(" "),
            file.as_os_str(),
        ]);

        let editor_args = vec![std::ffi::OsString::from("-c"), cmdline];
        (std::path::Path::new("/bin/sh"), editor_args)
    } else {
        let editor = std::path::Path::new(&editor);
        let mut editor_args = vec![];

        #[allow(clippy::single_match_else)] // more to come
        match editor.file_name() {
            Some(editor) => match editor.to_str() {
                Some("vim" | "nvim") => {
                    // disable swap, undo and backup files and viminfo for
                    // password entry
                    editor_args.push(std::ffi::OsString::from("-ni"));
                    editor_args.push(std::ffi::OsString::from("NONE"));
                    editor_args.push(std::ffi::OsString::from("-c"));
                    editor_args.push(std::ffi::OsString::from(
                        "set noundofile nobackup nowritebackup",
                    ));
                }
                _ => {
                    // other editor support welcomed
                }
            },
            None => {
                return Err(Error::InvalidEditor {
                    var: var.to_string(),
                    editor: editor.as_os_str().to_os_string(),
                })
            }
        }
        editor_args.push(file.clone().into_os_string());
        (editor, editor_args)
    };

    let mut child = std::process::Command::new(cmd)
        .args(&args)
        .spawn()
        .map_err(|err| Error::FailedToFindEditor {
            editor: cmd.to_owned(),
            err,
        })?;
    // a signal would kill rbw before the tempdir's Drop deletes the secret;
    // the child started first, so it keeps its own handlers
    let signals = IgnoreSignals::new();
    let res = child.wait();
    drop(signals);
    let res = res.map_err(|err| Error::FailedToFindEditor {
        editor: cmd.to_owned(),
        err,
    })?;
    if !res.success() {
        return Err(Error::FailedToRunEditor {
            editor: cmd.to_owned(),
            args,
            res,
        });
    }

    let bytes =
        std::fs::read(&file).map_err(|err| Error::EditTempFile { err })?;
    String::from_utf8(bytes).map_err(|_| Error::EditNotUtf8)
}

struct IgnoreSignals([libc::sighandler_t; 3]);

impl IgnoreSignals {
    const SIGNALS: [libc::c_int; 3] =
        [libc::SIGINT, libc::SIGHUP, libc::SIGQUIT];

    fn new() -> Self {
        let mut old = [libc::SIG_DFL; 3];
        for (slot, sig) in old.iter_mut().zip(Self::SIGNALS) {
            // SAFETY: signal() with SIG_IGN is always valid for these signals
            *slot = unsafe { libc::signal(sig, libc::SIG_IGN) };
        }
        Self(old)
    }
}

impl Drop for IgnoreSignals {
    fn drop(&mut self) {
        for (old, sig) in self.0.iter().zip(Self::SIGNALS) {
            // SAFETY: restores a handler previously returned by signal()
            unsafe { libc::signal(sig, *old) };
        }
    }
}

fn contains_shell_metacharacters(cmd: &std::ffi::OsStr) -> bool {
    cmd.to_str()
        .is_some_and(|s| s.contains(&[' ', '$', '\'', '"'][..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIGS: [libc::c_int; 3] =
        [libc::SIGINT, libc::SIGHUP, libc::SIGQUIT];

    fn dispositions() -> Vec<libc::sighandler_t> {
        SIGS.iter()
            .map(|&sig| {
                // SAFETY: a zeroed sigaction is a valid out-parameter, and a
                // null new action only reads the current one.
                let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
                unsafe {
                    libc::sigaction(sig, std::ptr::null(), &raw mut old)
                };
                old.sa_sigaction
            })
            .collect()
    }

    // one test only: signal dispositions are process-global
    #[test]
    fn ignore_signals_restores_handlers() {
        let before = dispositions();
        let guard = IgnoreSignals::new();
        assert_eq!(dispositions(), vec![libc::SIG_IGN; 3]);
        drop(guard);
        assert_eq!(dispositions(), before);
    }
}
