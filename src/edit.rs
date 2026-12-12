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

    let dir = tempfile::Builder::new()
        .tempdir_in(temp_parent())
        .or_else(|_| tempfile::tempdir())
        .map_err(|err| Error::EditTempFile { err })?;
    let file = dir.path().join("rbw");
    let mut fh = std::fs::File::create(&file)
        .map_err(|err| Error::EditTempFile { err })?;
    fh.write_all(contents.as_bytes())
        .and_then(|()| fh.write_all(help.as_bytes()))
        .map_err(|err| Error::EditTempFile { err })?;
    drop(fh);

    let Some((cmd, args)) = editor_command(&editor, &file) else {
        return Err(Error::InvalidEditor {
            var: var.to_string(),
            editor,
        });
    };
    let cmd = cmd.as_path();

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

// the runtime dir is private to the user and usually a tmpfs
fn temp_parent() -> std::path::PathBuf {
    std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map_or_else(std::env::temp_dir, std::path::PathBuf::from)
}

// disable swap, undo and backup files and viminfo for password entry
const VIM_FLAGS: [&str; 4] =
    ["-ni", "NONE", "-c", "set noundofile nobackup nowritebackup"];

fn is_vim(name: &std::ffi::OsStr) -> bool {
    matches!(
        name.to_str(),
        Some(
            "vi" | "vim"
                | "nvim"
                | "gvim"
                | "mvim"
                | "vimx"
                | "vim.basic"
                | "vim.tiny"
        )
    )
}

fn editor_command(
    editor: &std::ffi::OsStr,
    file: &std::path::Path,
) -> Option<(std::path::PathBuf, Vec<std::ffi::OsString>)> {
    if contains_shell_metacharacters(editor) {
        // to_str() is Some, as contains_shell_metacharacters checked
        let editor = editor.to_str()?.trim_start();
        let (first, rest) = editor
            .split_once(char::is_whitespace)
            .unwrap_or((editor, ""));
        let name = std::path::Path::new(first).file_name()?;
        let mut cmdline = std::ffi::OsString::from(first);
        if is_vim(name) {
            cmdline
                .push(" -ni NONE -c 'set noundofile nobackup nowritebackup'");
        }
        cmdline.push(" ");
        cmdline.push(rest);
        // the path is an argument, not part of the script, so it needs no quoting
        cmdline.push(" \"$@\"");
        Some((
            "/bin/sh".into(),
            vec!["-c".into(), cmdline, "sh".into(), file.into()],
        ))
    } else {
        let path = std::path::Path::new(editor);
        let mut args = vec![];
        if is_vim(path.file_name()?) {
            args.extend(VIM_FLAGS.map(std::ffi::OsString::from));
        }
        args.push(file.as_os_str().to_owned());
        Some((path.to_path_buf(), args))
    }
}

fn contains_shell_metacharacters(cmd: &std::ffi::OsStr) -> bool {
    cmd.to_str()
        .is_some_and(|s| s.contains(&[' ', '$', '\'', '"'][..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_editor_command() {
        let f = std::path::Path::new("/t/rbw");
        let vim = |c: &str| {
            let mut a: Vec<std::ffi::OsString> =
                VIM_FLAGS.map(Into::into).into();
            a.push("/t/rbw".into());
            (std::path::PathBuf::from(c), a)
        };
        let sh = |c: &str| {
            Some((
                std::path::PathBuf::from("/bin/sh"),
                vec![
                    "-c".into(),
                    std::ffi::OsString::from(c),
                    "sh".into(),
                    "/t/rbw".into(),
                ],
            ))
        };
        let cmd = |e: &str| editor_command(e.as_ref(), f);
        assert_eq!(cmd("vi"), Some(vim("vi")));
        assert_eq!(cmd("/usr/bin/vim"), Some(vim("/usr/bin/vim")));
        assert_eq!(
            cmd("vim -f"),
            sh("vim -ni NONE -c 'set noundofile nobackup nowritebackup' -f \"$@\"")
        );
        assert_eq!(cmd("vim.basic"), Some(vim("vim.basic")));
        assert_eq!(
            cmd("gvim -f"),
            sh("gvim -ni NONE -c 'set noundofile nobackup nowritebackup' -f \"$@\"")
        );
        assert_eq!(cmd("nano"), Some(("nano".into(), vec!["/t/rbw".into()])));
        assert_eq!(cmd("code --wait"), sh("code --wait \"$@\""));
        let spaced = std::path::Path::new("/t/my dir/rbw");
        assert_eq!(
            editor_command("code --wait".as_ref(), spaced),
            Some((
                "/bin/sh".into(),
                vec![
                    "-c".into(),
                    "code --wait \"$@\"".into(),
                    "sh".into(),
                    "/t/my dir/rbw".into()
                ]
            ))
        );
        assert_eq!(cmd(" vim -f"), cmd("vim -f"));
        assert_eq!(cmd(" "), None);
        assert_eq!(cmd(""), None);
    }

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
