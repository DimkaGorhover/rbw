# Changelog

## [1.26.11] - 2026-12-28

## 🐛 Fixed

* 🔑 Changing the encryption key settings (KDF) in the web vault no longer locks
  you out. `rbw` kept the old settings after a sync and then refused the right
  master password.
  * If you are locked out already, run `rbw sync` once after the update.
  * A server that does not send these settings with a sync, such as an older
    Vaultwarden, still needs `rbw purge` and a new login.
* 📝 `rbw add` and `rbw edit` no longer save the help text of the editor as the
  password when you delete the empty first line.
* 🗑️ `rbw rm` no longer fails with an outdated login token when finding the item
  started a sync.
* 📁 `rbw get`, `rbw code`, `rbw history`, `rbw edit`, `rbw rm` and `rbw search`
  find an item whose folder name can't be decrypted. It counts as an item
  without a folder, and a warning is printed.
* 🖥️ `rbw tui` no longer shows log lines on top of the screen, for example when
  the server answers with an error page.
* 🐚 Shell completion of `rbw get`:
  * zsh offers vault items on the first Tab of a new shell when the completion is
    installed as a `_rbw` file. Create that file again after the update;
  * bash understands `--folder=NAME` when it gets it as one word, as on macOS, and
    no longer offers item names after `--field=`;
  * names that look like numbers, such as `7` and `007`, are no longer mixed up,
    and an item or folder named `0` works.
* 🔑 The help of `rbw-pinentry-keyring` names the config file of the profile in
  `RBW_PROFILE`.

## 🔄 Changed

* 👤 An empty user or `--folder ""` finds only an item without one. `rbw get`,
  `rbw code` and `rbw history` used to accept any user or folder then, and could
  return the password of another account. `rbw rm` and `rbw edit` used to find
  nothing.
* 🌐 An item saved with `http://` is found for the `https://` address when no
  other item matches, also by `git-credential-rbw`. It is never the other way
  round. When you name a user and there is an `https://` item without a user, the
  `http://` items are not tried.

## 📚 Documentation

* 📖 README: live updates do not send the client certificate of
  `client_cert_path`. With a server that requires it, changes arrive with the
  regular sync.

## [1.26.10] - 2026-12-25

## 🐛 Fixed

* 🌐 SSO login:
  * on Linux it no longer waits for the browser to close when `rbw` had to start
    the browser itself;
  * it no longer fails when another program takes the local port just before the
    browser opens.
* ⚙️ `rbw config unset sync_interval` works. It used to say
  `invalid config key`.
* 📤 `rbw list --raw`, `rbw search --raw` and `rbw get --raw` no longer crash when
  the reader stops early, as in `rbw list --raw | head -1`.
* 🔑 `rbw-pinentry-keyring` asks for the master password when `secret-tool` is not
  installed. It used to send an empty password first.

## 🔄 Changed

* ⏱️ `rbw config set lock_timeout 0` fails with an error and changes nothing. It
  used to print the error, lock the vault and exit with code 0.
* 🌐 When the program that opens the browser fails only after a moment, SSO login
  ends after the 5-minute limit. It used to fail at once.

## 📚 Documentation

* 📖 README: `ui_url` follows `base_url` when that is set.

## [1.26.9] - 2026-12-23

## 🐛 Fixed

* 🔑 `git-credential-rbw` asks only once when you cancel the unlock window. It
  used to ask a second time when git named a user. Cancelling the extra
  password prompt of a protected item can still ask twice.
* 📥 `pass-import` imports entries whose name or username starts with `-`. It
  used to stop there.
* 🐚 Bash and zsh completion of `rbw get --archived` offer archived items, their
  users and folders. They used to offer only items that are not archived.
* 🌐 The SSO login link keeps an organization identifier with special
  characters, such as `&` or a space, whole. It used to be cut or broken.
* 🖥️ `rbw tui`:
  * the one-time code of a login with many or long fields can be scrolled into
    view;
  * the password generator shows a long password in full. It used to cut the
    preview after 46 characters.

## 🔄 Changed

* 🔒 When the vault locks while a command is still decrypting, the command fails
  with an error. `rbw get --raw` could print an empty password and `rbw list` a
  short list, both with exit code 0. `rbw tui` ends with an error when this
  happens while it starts, and otherwise asks to unlock.
* 📁 `rbw add` and `rbw generate` refuse a blank `--folder`. It used to be sent
  to the server as a folder without a name.
* 🗂️ While `rbw tui` downloads the folder list again, or when that fails, the
  form offers the list from the last download and the status line says
  `folders: last downloaded list`. It used to offer only the folders of the
  listed items. `folders: offline list` now means that no list was downloaded
  yet.

## 📚 Documentation

* 📖 README: the `client_cert_path` option is described.

## [1.26.8] - 2026-12-19

## 🔒 Security

* 👥 Switching accounts or servers while a sync runs no longer mixes the two.
  The sync could store one account's vault as the other's, and send its login
  token to the other server.
* 🪟 `rbw stop-agent` closes a password window that is still open. It used to
  stay on the screen with no agent behind it.

## 🐛 Fixed

* ✏️ `rbw add` and `rbw edit` ask to unlock again when the vault locked while
  the editor was open. The text you typed used to be lost. Cancelling that
  prompt still loses it.
* 🔑 `rbw-pinentry-keyring` returns the password you typed when it can't save
  it in the keyring, and prints a warning. Unlocking used to fail.
* 🐚 Bash completion of `rbw get` works for names and users that contain `@`
  or `:`.
* 🖥️ `rbw tui`:
  * a key no longer acts on the wrong field when a sync removed one of several
    fields with the same name;
  * a one-time code from before the machine slept is replaced after waking up.
* 🧼 `rbw history` removes terminal control characters from the dates too.
* 📋 `rbw get --list-fields` lists the `private_key` of an SSH key.
* 📖 `rbw search --help` names the `type` field.

## 🔄 Changed

* 🚫 When the extra master password prompt of a protected item is cancelled or
  gets a wrong password, the command fails with an error. It used to leave out
  the protected values and exit 0. This also applies to fields that need no
  extra password, such as `rbw get -f username`, and to `rbw tui` when it asks
  while starting.
* 🕘 A hidden custom field that you change, rename or remove in `rbw edit` or
  the TUI goes to the item's password history, as in the official clients.
* 👀 An item with a URL match type, field type or re-prompt value that `rbw`
  doesn't know is shown. It used to be missing after a sync. An unknown
  re-prompt value means the item is protected, and an unknown field type means
  the field is hidden.
* 🏢 The company of an identity is shown by `rbw get -f company`, by
  `rbw get --raw` and in the TUI. It appears after the next sync.
* 📥 `pass-import` skips an empty entry with a message and goes on. It used to
  stop there.
* 📁 `rbw tui` downloads the folder list again after each reload, so a folder
  made elsewhere shows up after Ctrl+S. Until the download ends, the status
  line says `folders: offline list`.
* 🚪 Quitting `rbw tui` waits up to 2 seconds for a running folder download.
  Quitting too early could log you out on servers that replace the login
  token.
* 🧹 The target of a "linked" custom field is no longer kept in the local
  database, where nothing read it.
* ⌨️ Bash and zsh completion of `rbw get` offer `-c`, `-l`, `--list-fields` and
  `--archived`.

## 📚 Documentation

* 📖 README: `rbw ls` logs in first when needed and then unlocks. `rbw sync`
  logs in when needed but doesn't unlock.

## [1.26.7] - 2026-12-12

## 🔒 Security

* 🗑️ `rbw rm` asks for the master password before it trashes an item marked
  "ask for master password", as `rbw get` does, with the same 60 s grace. It
  used to delete such an item without asking.
* 🔄 A new login token is saved before `rbw add`, `edit`, `rm` or the TUI
  repeat a request with it. Ctrl+C during the repeat no longer logs you out
  on servers that replace the token. Stopping the agent while a sync is
  waiting no longer loses it either.
* 🙈 The SSO email 2FA session token no longer shows up in the agent log.

## 🐛 Fixed

* 🔑 Security keys:
  * a key plugged in late gets the full time for its PIN and touch;
  * after too many failed fingerprints, the key asks for its PIN instead of
    failing;
  * passkey login works with servers that send empty options as `null`.
* 🖥️ `rbw tui`:
  * Ctrl+N and F2 no longer freeze the screen while the folder list loads;
    the form offers the folders it already knows;
  * large vaults draw faster: only the rows on screen are built.
* 🌐 SSO login ignores a stray request to its local port and keeps waiting
  for the browser, up to 5 minutes.
* ✏️ `rbw edit` also turns off undo and backup files for `vim.basic`,
  `vim.tiny`, `gvim`, `mvim` and `vimx`.
* 📋 `rbw-rofi` copies the password without a newline, and no longer empties
  the clipboard when `rbw get` fails.
* 📖 `rbw add --help` no longer shows a stray line break.

## 🔄 Changed

* ✅ `rbw add`, `generate NAME`, `edit` and `rm` exit 0 when the server saved
  the change and only the sync after it failed. They print
  `saved, but sync failed: …`. A rerun used to create a second item.
* 💾 When the new login token can't be saved, the command fails before it
  repeats the request. The "saving tokens failed" warning after a save is
  gone.
* 🔐 After an unlock prompt is cancelled or fails, other `ssh` sessions
  waiting for it give up instead of each opening a new prompt.
* 🖥️ Background requests, such as the TUI's lock checks, no longer change
  the terminal where the next password prompt opens.
* 📥 `pass-import` refuses a password store that is not a git repo. It used
  to import nothing and exit 0.

## [1.26.6] - 2026-12-10

## 🔒 Security

* ⏱️ The minute in which a protected item stays open after a master password
  re-prompt also runs while the machine sleeps. An item could still be open
  after waking up.
* 🎯 `rbw tui`: keys typed while Ctrl+S syncs are dropped when the selected
  item or field is gone afterwards, and the status line says to press again.
  They could act on another item.

## 🐛 Fixed

* 🪟 Pressing Ctrl+C on a command closes its password window when
  `rbw-pinentry-keyring` or another wrapper script opened it. The window used
  to stay for up to 2 minutes.
* 🔍 `rbw get -f NAME` finds a custom field with a built-in name, such as
  `code` or `username`, when the item has no value of its own for it.
  `rbw get --list-fields` already listed it.
* 🌐 More addresses saved without `https://` are found by `rbw get URL`: with
  the default port (`github.com:443/login`), with non-ASCII letters
  (`bücher.de/login`), and with a user (`user@github.com`).
* 🖥️ `rbw tui`:
  * an item with hundreds of fields no longer freezes the screen;
  * pressing Ctrl+S again while an unclear save is checked no longer creates
    the item twice;
  * a click after "discard?" cancels the discard, so the next Esc asks again;
  * one folder whose name can't be decrypted no longer hides all folders.
* 🔑 `rbw-pinentry-keyring`:
  * `--help` works without `XDG_CONFIG_HOME`;
  * a confirm window that crashes counts as an error, not as OK.
* ⌨️ Completion works in the bash 3.2 of macOS, and in bash and zsh for names
  and folders with parentheses or backslashes. It no longer changes a
  variable `i` of your shell.

## 🔄 Changed

* 🐙 `git-credential-rbw` can send a custom field named `username` as the
  username when the item has none. When git asks for a certain user, such an
  item is not used.
* 🔌 A port in an address saved without `https://` counts: `github.com:443`
  matches `https://github.com`, not `http://github.com`.
* 📁 zsh completes a folder by its beginning, not by its middle, as bash does.
* 🖥️ With `rbw-agent --no-daemonize` in a terminal, Ctrl+C on the agent no
  longer closes an open password prompt in that terminal. It ends when you
  answer it, or after 2 minutes.
* 🛠️ `wt remove` and `wt merge` also delete the removed worktree's `mbx` build
  state, through a worktrunk hook in `.config/wt.toml`. It used to stay for
  30 days.

## 📚 Documentation

* 🔌 The README names the SSH agent socket path on macOS.

## [1.26.5] - 2026-12-10

## 🔒 Security

* 🔍 `rbw get`, `rbw code` and `rbw history` give an error when several items
  match a URL. They used to pick the one without a username, so a shared
  item could be returned instead of your own. Add the username, or use the
  name or UUID.
* 🐙 `git-credential-rbw` answers only for the account git asks about. It
  used to send another account's password when the one asked for was
  missing. An item with no username is still used when it is the only match
  for the address. When several items match, git asks you.
* 🎯 `rbw tui`: a key press never acts on another item or field after the
  vault changed in the background. When the selected one is gone, the key is
  ignored and the status line says to press again.

## 🐛 Fixed

* 🔑 `rbw-pinentry-keyring`:
  * a mistyped master password is no longer reused from the keyring: you are
    asked again and the new value replaces the stored one;
  * Cancel works as a cancel, and the prompt shows the error text.
* 🌐 Addresses saved without `https://`, such as `github.com/login` or
  `GitHub.com`, are found by `rbw get URL`.
* 🤖 Two commands that start the agent at the same moment both work. One of
  them could fail with "failed to connect".
* 🪪 Pressing Ctrl+C during an SSO login no longer blocks the next login for
  up to 5 minutes.
* 📁 `rbw add --folder` works when the name of another folder can't be
  decrypted. That folder is skipped with a warning.
* 🖥️ `rbw tui`:
  * a sync that finishes while it starts is shown at the first key press;
  * quitting or locking no longer asks for the master password first;
  * a click after "quit and discard?" cancels the quit, so the next Ctrl+C
    warns again;
  * a tab in a password or note is shown as a space. Copied and saved values
    keep the tab.
* 📥 `pass-import` imports entries with non-ASCII characters or quotes in the
  name, which it used to skip. A name with a line break stops the import with
  an error.
* ⌨️ bash and zsh completion offer folders with spaces in full, and `-f`
  completes like `--field`. In bash, names with spaces complete after the
  first word.

## 🔄 Changed

* 📥 `pass-import` adds a top-level entry (`email`, not in a folder) with no
  username. The entry name used to be saved as the username too.

## [1.26.4] - 2026-12-09

## 🔒 Security

* ⏱️ The agent starts the auto-lock timer as soon as the vault is unlocked.
  Pressing Ctrl+C during `rbw unlock` or `rbw login` used to leave the vault
  unlocked with no timer.
* 📁 The agent's socket directory (`$XDG_RUNTIME_DIR/rbw`, or
  `/tmp/rbw-<uid>` without it) is refused when it is a symlink or belongs
  to another user. Another user on the machine could point it at a folder
  of yours and then stand in for the agent. A runtime directory you
  symlinked yourself now gives an error too.
* 🔁 A master password re-prompt must match the key the unlocked agent
  holds, not only the database on disk. A process that rewrote the
  database could open protected items with no prompt.
* 🔑 `rbw-pinentry-keyring` no longer answers the per-item master password
  re-prompt from the keyring, so protected items ask you again.
* 📋 Stopping the agent (`rbw stop-agent`, and `rbw config set` or
  `rbw purge` that stop it) clears a secret it copied, if the clipboard
  still holds it. An agent killed by a signal still leaves it.
* 🔐 An API key that is not valid UTF-8 gives "incorrect API key" instead
  of a crash that wrote the key to the agent's log.

## 🐛 Fixed

* 🔍 `rbw get NAME USER` returns the item named exactly NAME whose user
  contains USER, instead of an item whose name only contains NAME.
* 📝 Piping a new password into `rbw edit` (`printf 'pw\n' | rbw edit
  item`) keeps the notes. It used to delete them. Notes can still be
  cleared in the editor.
* 📋 `rbw get --full -c` exits with an error when the copy fails, as
  `rbw get -c` does.
* 💾 The agent and `rbw` commands no longer overwrite each other's new login
  tokens when they save at the same moment, which could log you out. Saves
  now take a lock on `<db>.json.lock` next to the database. The empty lock
  file stays after `rbw logout` and `rbw purge`. On a filesystem without
  file locks, rbw warns once and saves as before.
* 🏢 Items of an organization you just joined can be read after the next
  sync, without `rbw lock` and `rbw unlock`.
* 🪪 Passkey login works with servers that don't send a credential id for
  the key unlock option. On such a server, unlocking with the security key
  works until the next sync if the sync also leaves the id out.
* 🌐 SSO login also tries port 8070, the last one the server allows.
* 🖥️ `rbw tui`:
  * after the vault changes in the background, Enter copies the field the
    cursor is on, instead of the name;
  * saving, creating an item or syncing no longer reloads the list a
    second time, which also ignored the next click; a failed reload is
    tried again.

## [1.26.3] - 2026-12-09

## 🔒 Security

* 👁️ `rbw tui`: Ctrl+R to hide secrets always hides them. When the item had
  changed on the server, the reload cleared the secrets and the same key
  press showed them again.
* 🔁 A reprompt-protected secret stays protected after the item is changed.
  A sync used to forget older copies, so a password copied before the
  change could be read without the master password. Copies taken before an
  agent restart are still not protected.
* 📝 The path of the editor's temporary file is passed to `sh` as an
  argument instead of being pasted into the command line.
* 📦 `serde`, `serde_core` and `serde_derive` are updated to 1.0.230, as
  1.0.229 was yanked.

## 🐛 Fixed

* 🔍 `rbw get NAME` errors when two items have exactly that name, instead of
  showing a third item whose name only contains it.
* 🔑 The SSH agent skips an item whose private key doesn't match the
  requested public key, or that can't be read or decrypted, and tries the
  next one. A shared item with a bad key used to break signing for every
  key. Cancelling a master password prompt still fails the signature.
* 🔒 A wrong master password three times stops `rbw get` and other batches
  from asking again for every protected field; the remaining ones fail.
* 💾 The agent saves new login tokens as soon as the server sends them,
  before the vault download. Stopping the agent in the middle of a sync used
  to lose them and log you out.
* 📡 Live sync reads every message the server packs into one frame, so a
  logout or sync notice that came after a keepalive is no longer missed.
* 🔐 Login errors show the server's message instead of a bare status code.
  An unknown two-step login method from the server no longer breaks
  two-step login, and an account without a master password (SSO) gets a
  clear error instead of a JSON one.
* 🌐 `identity_url`, `ui_url` and `notifications_url` work with a trailing
  `/`.
* 🆔 The device id is no longer replaced with a new one when its file can't
  be read for a reason other than being missing, and a `device_id` in an
  old config is kept.
* ➕ `rbw add` and `rbw edit` read your login tokens after the editor
  closes, so a long edit no longer fails with an expired token. `rbw add
  --folder` creates the folder only once the item is ready.
* 🖥️ `rbw tui`:
  * after you cancel an unlock, Enter, Ctrl+Y and Ctrl+R ask to unlock
    again instead of doing nothing;
  * word moves and Ctrl+W in a hidden multi-line field (notes) stop at the
    line, instead of deleting the whole value.
* 📋 `rbw ls` and `rbw search` show a tab or newline in a name as a space,
  so each item stays one row for `rbw-fzf` and `rbw-rofi`.
* ✏️ `rbw edit` tells you to run `rbw sync` and edit again when the item
  changed on the server while you were editing.

## 🔄 Changed

* ✂️ `rbw rm` and `rbw edit` take a name or UUID, not a URL, and say so. An
  item whose name looks like a URL can be removed or edited only by its
  UUID. `rbw get` still finds items by URL.
* ➕ `rbw add` and `rbw generate` now save items the same way `rbw tui`
  does:
  * names are trimmed, and a blank name (`rbw add ""`, `rbw generate 20
    ""`) is refused before the editor opens or a password is printed;
  * an empty username is stored as no username.
* ✏️ `rbw edit` now saves items the same way `rbw tui` does:
  * it refuses an item with a custom field or URI it can't decrypt, which
    it used to edit;
  * it refuses an item with a blank name before the editor opens;
  * it refuses a password containing a carriage return, which it used to
    strip;
  * when the edited text changes but the values don't, it prints "no
    changes" and sends nothing.
* 🔗 A login with no URIs has no `uris` field: `rbw get -f uris` says there
  is no such field, `--list-fields` leaves it out, and `--raw` prints
  `"uris": null` instead of `[]`. A URI that fails to decrypt is skipped
  with a warning instead of hiding the others.
* ⏹️ `rbw stop-agent` and `rbw config set` may wait up to 10 s for a running
  sync to finish saving.

## [1.26.2] - 2026-12-08

## 🔒 Security

* 🔌 `rbw` checks that the agent's socket folder is yours before it
  connects. Without `XDG_RUNTIME_DIR` that folder is `/tmp/rbw-<uid>`, and
  another user on the machine could create it first, then read the new
  passwords `rbw add` sends and fake what `rbw get` shows. If the folder
  can't be created or locked down, commands now fail with an error that
  names it, instead of "agent not running".
* ⏲️ Listing SSH keys no longer restarts the lock timer. An IDE or `ssh -A`
  that lists keys every few minutes used to keep the vault unlocked for
  good; now only an unlock or a signature keeps it open.
* 📝 `vi`, and an editor given with arguments such as `EDITOR="vim -f"`,
  now get the same flags as `vim` and `nvim` that turn off undo files,
  backups and viminfo, so the password you edit is not saved there. A `vi`
  that is not Vim (nvi, busybox vi) may reject these flags.
* 📝 The editor's temporary file now goes in `$XDG_RUNTIME_DIR`, which
  lives in memory, when that is set, instead of `/tmp`, which is a real
  disk on many Linux systems.
* 🖥️ Warning lines no longer pass terminal escape sequences from vault
  data to your terminal.

## 🐛 Fixed

* ⚙️ `rbw config set` and `rbw config unset` no longer replace a config
  file they can't read with defaults. A typo in `config.json` used to wipe
  `email`, `base_url` and the rest; now the command fails and the file is
  left alone.
* 🔑 A successful token refresh clears the "refresh token rejected" mark.
  Two syncs at once could leave a valid login marked rejected, which turned
  sync off until the next `rbw login`.
* 📡 Live sync on the Bitwarden cloud stays connected. rbw now answers the
  server's keepalive, which drops clients that stay silent for 30 s.
* 🔃 Two syncs at once no longer save the older server reply over the
  newer one.
* 🆔 `rbw stop-agent` works again after the agent was started with
  `--no-daemonize` and got a shorter process id than last time. The pid
  file used to keep stale digits.
* 🔍 `rbw get` shows an item even when one of its custom fields or history
  entries fails to decrypt. The bad one is left out with a warning; it used
  to fail the whole item.
* 🖥️ `rbw tui`:
  * cancelling a master password prompt right after an unlock no longer
    closes the TUI;
  * after the agent locks itself, moving the selection asks you to unlock
    and then shows the details, instead of showing nothing. If you cancel,
    it doesn't ask again on every key until your next action;
  * Ctrl+R shows the secrets that decrypt and marks the others, instead of
    showing none when one fails;
  * the sidebar scrolls, so every folder and "No folder" can be seen and
    clicked;
  * a `lock_timeout` of 0 in the config warns once, not four times a
    second over the screen.
* 🔢 `rbw generate` with a length from 5 to 128 always includes an upper
  case letter, a lower case letter, a digit and (unless `--no-symbols`) a
  symbol. It used to leave out the digit in about 1 run in 6 at length 16.
* 📝 An `$EDITOR` that starts with a space works again.

## 🔄 Changed

* ✂️ `rbw rm` and `rbw edit` refuse a name that matches two items exactly
  and list each match with its id. They used to pick the one with no user
  or folder. Such an item can now only be picked by its id.
* 🆔 A UUID given with a user or `--folder` that doesn't match that item
  now gives "no entry found". A UUID that matches no item still searches
  by name, as before.
* ➕ `rbw add` refuses to create an item with no password and no notes,
  including from an empty stdin (`rbw add name user </dev/null`).

## [1.26.1] - 2026-12-07

## 🔒 Security

* 🔢 `rbw generate` no longer leaves stray copies of the password in memory
  while building it, and refuses a length of 0 instead of printing an empty
  password.
* 🛡️ `rbw edit` now runs the same checks as the TUI's F2 before it opens an
  item. It refuses a reprompt item that changed on the server since the last
  sync, an item with a hidden password, and a read-only item. Cards,
  identities and SSH keys get the same "use the web vault" message as in the
  TUI.
* 🧹 `rbw edit` now ignores Ctrl-C, hangup and quit while the editor is
  open, so the temporary file holding the secret is deleted when you press
  Ctrl-C or close the terminal.
* 🖥️ `rbw get --raw`, `rbw list --raw` and `rbw search --raw` now escape control characters and
  bidi overrides as `\uXXXX` when printing to a terminal, so vault data can't
  inject escape sequences. Piped output is unchanged.

## 🐛 Fixed

* 🌐 When the server rejects the prelogin request, rbw reports the HTTP status
  instead of a JSON parse error. When adding or deleting an item, or listing or
  creating folders, fails, rbw shows the server's own error message, as `get`
  and `edit` already did, instead of a bare status code.
* 🔍 `rbw search` keeps an item whose custom field fails to decrypt. The bad
  field is left out with a warning, and the item still shows up. It used to
  drop the whole item.
* 🔢 A TOTP entry with an empty secret (a blank field, or an `otpauth://` URL
  with `secret=` and nothing after it) is now an error. It used to print a
  code computed from an empty key, which is always wrong.
* 🆔 An empty device id file (left by a crash) is now replaced with a fresh id
  instead of being used as an empty id, and the file is written atomically.
* 🌍 `base_url = https://api.bitwarden.com` (the US cloud, spelled out) now
  works. It used to get `/api` added and every request failed; the identity
  and notifications hosts are now picked correctly too.
* 📡 Live sync now works with a server on plain `http://` (a self-hosted
  test server, for example). It used to try a `https` connection and fail.
* 📡 A live-sync connection that silently died (no message for 60 s) is now
  noticed, so the next sync reconnects instead of waiting on it forever.
* 🔐 Two terminals that both need a login no longer open two login prompts.
  The second waits for the first to finish, then skips the login if it is
  already done. A client that needs a login now waits behind another
  terminal's open unlock prompt (up to the 120 s pinentry timeout).
* ✏️ Closing the editor in `rbw edit` without changes now leaves the item
  alone: no update is sent. A password with a line break is refused, because
  the editor cannot show it.
* 🔑 Fixed random forced logins. A sync that was in flight while another sync
  or the CLI renewed the login could save the old, used-up refresh token
  over the new one. Both now reload the saved data before saving tokens.
* 🔃 One item the server sends in a shape rbw does not know (for example a
  new web address match type) no longer fails the whole sync. rbw skips that
  item, logs a warning with its id, and syncs the rest.
* ✏️ `rbw edit` only edits an item whose name matches exactly. A name that
  is part of another item's name no longer opens that item for editing,
  matching `rbw remove`.
* 🐛 A pinentry error line that is not valid UTF-8 no longer crashes the
  agent. rbw treats it as a cancelled prompt when the code says so, and
  otherwise shows the error text with the bad bytes replaced.

## 🔄 Changed

* 🔑 A vault key that is not exactly 64 bytes is now rejected with a clear
  "invalid key length" error, and decrypted keys no longer keep their
  padding bytes.
* 📧 A missing email in the config now always reads "email address not set".
  The agent and the CLI used to say "failed to find email address in config".

## [1.26.0] - 2026-12-07

## ✨ Added

* 🔃 `rbw tui` lists items A–Z by name, like Bitwarden, instead of most used
  first. F3 switches between A–Z, most used first and last modified first;
  the Items title and the footer show the current order. The new
  `tui_sort` config key (`name`, `usage` or `modified`) sets the order the
  TUI starts with; changing it does not lock the vault
  ([ADR 0007](docs/adr/0007-tui-port.md)).
* 🔃 rbw now keeps each item's last-modified date from sync. Restart the
  agent (`rbw stop-agent`) and sync once after upgrading; until then the
  last-modified order lists every item by name.

## 🐛 Fixed

* 🔍 `rbw tui` search no longer lists items that do not contain what you
  typed: "gitlab" found `github.com` because its letters appeared in order
  across the name, username and web address. Every word you type must now
  appear in the name, username, folder, a custom field's name or a web
  address host. Case and accents are ignored ("zurich" finds "Zürich"), and
  `^prefix`, `suffix$` and `!not` still work. Results keep the chosen
  order. Custom field values are never searched.

## [1.25.1] - 2026-12-07

## 🐛 Fixed

* ✏️ Edits from `rbw edit` and the `rbw tui` F2 form are saved again on
  bitwarden.com. Since August 2026 the server builds an updated item from
  the stored copy of its contents when the request carries one, and rbw sent
  that copy back unchanged: the save reported success and moved the item's
  revision date, but the name, notes, login and fields stayed as they were
  ([ADR 0003](docs/adr/0003-raw-cipher-edit.md)).
* ✏️ `rbw edit` and the F2 form refuse items stored in Bitwarden's newer
  encrypted-blob format, which rbw cannot read, instead of risking their
  content.

## [1.25.0] - 2026-12-07

## ✨ Added

* ✏️ `rbw tui` edits logins and secure notes: F2 on the selected item fetches
  it from the server and opens the new-item form filled in (name, username,
  password, TOTP, URIs with match types, folder, note, custom fields).
  Ctrl+S sends only what you changed, so values you did not touch, and
  anything the form does not show (passkeys, attachments, Linked fields),
  stay as they are. A save is rejected if the item changed elsewhere while
  the form was open. The note and every Text or Hidden field value stay
  masked until Ctrl+R. Cards, identities, SSH keys, read-only and
  hidden-password items are refused
  ([ADR 0007](docs/adr/0007-tui-port.md)).
* 🎲 Ctrl+G in the `rbw tui` forms also opens the password generator on a
  Hidden custom field's value.

## 🔄 Changed

* ✏️ `rbw edit` and `rbw tui` set the item's password revision date when the
  password changes, so the web vault shows when it last changed
  ([ADR 0003](docs/adr/0003-raw-cipher-edit.md)).

## [1.24.0] - 2026-12-07

## 💥 Breaking

* ⌨️ In `rbw tui`, Ctrl+Y copies the username; Ctrl+U now deletes to the
  start of the line, which is what macOS terminals send for Cmd+Delete.

## ✨ Added

* ⌨️ The `rbw tui` search box and every new-item form field have a text
  cursor. Typing inserts at the cursor, and the usual editing keys work:
  ←/→ by character; Alt+←/→, Alt+B/F or Ctrl+←/→ by word (Option+←/→ on a
  Mac); Ctrl+A/E to the start or end of the line (Cmd+←/→), plus Home/End
  in the form; Alt+Backspace, Ctrl+Backspace, Ctrl+W or Ctrl+H delete the
  previous word; Alt+D, Ctrl+Delete or Alt+Delete the next one; Ctrl+U and
  Ctrl+K delete to the start or end of the line. On a hidden password, TOTP
  or hidden field, word keys treat the whole value as one word, so the
  cursor never shows how the secret breaks. The README lists the terminal
  settings for Option and Cmd keys
  ([ADR 0007](docs/adr/0007-tui-port.md)).

## 🔄 Changed

* ⌨️ Alt+Backspace in `rbw tui` deletes a word instead of one character.
* ⌨️ Long values in the `rbw tui` new-item form wrap at the edge of the box
  instead of at spaces, so the cursor lands where the text is drawn.
* 🛠️ Commits are faster. The commit hook runs clippy on all features only;
  the clipboard-only clippy pass moved to the push hook (`mise run lint`
  still runs both, now as `lint:main` and `lint:features`).
* 🛠️ The push hook skips `cargo test` when no Rust or Cargo file changed, and
  `cargo deny` unless `Cargo.toml`, `Cargo.lock` or `deny.toml` changed.
  `mise run ci` still runs everything.
* 🛠️ Builds go through the [mr-boxington](https://github.com/jdx/mr-boxington)
  build cache (`mbx`, a mise tool), so a new worktree reuses compiled
  dependencies instead of building them from scratch. `target/` becomes a
  link into the mbx cache.
* 🛠️ `mise run release` stops when the README's mise and cargo install pins
  are not the version being released.

## 🔒 Security

* 📦 serde_json 1.0.157 fixes RUSTSEC-2026-0649 (a `RawValue` read from a
  map skipped JSON validation) and RUSTSEC-2026-0650 (deeply nested input
  could overflow the stack).

## [1.23.0] - 2026-12-06

## ✨ Added

* 🎨 `rbw tui` is easier to scan: icons for each view, item type and field,
  badges on list rows for favorites, master-password re-prompt and TOTP,
  bold item names with the username or host dimmed, bold keys in the key
  bar, and sidebar counts dimmed and right-aligned
  ([ADR 0007](docs/adr/0007-tui-port.md)).
* 🎨 `rbw config set tui_icons emoji|nerd|none` picks the icon set: emoji
  (default), [Nerd Font](https://www.nerdfonts.com/) glyphs for terminals
  with a Nerd Font, or plain text (`*` marks favorites). Changing it does not
  lock the vault. A bad value in `config.json` falls back to emoji with a
  warning.
* 🚦 Status messages say what happened: ✅ done, ⚠ needs attention (yellow,
  for example "discard? Esc again"), ❌ failed (red). With `tui_icons none`
  they start with `warning: ` or `error: `.

## 🐛 Fixed

* 🎨 Names with wide characters (CJK, emoji) no longer overflow their row in
  `rbw tui` by one cell, which could hide the last character.
* 🎨 A login with an empty username shows its website in the `rbw tui` list.

## [1.22.0] - 2026-12-06

After upgrading, run `rbw stop-agent`: a new `rbw` cannot talk to an older
running agent.

## ✨ Added

* 🔑 `rbw login` supports WebAuthn / FIDO2 security keys (such as a YubiKey)
  as the second login step. Touch the key when asked; its PIN, if set, is
  asked for through pinentry. If no key answers within about 3 seconds, a
  "Plug in your security key" dialog appears: OK waits again, Cancel moves
  on to your other 2FA method. Ctrl+C ends the login without sending a 2FA
  email (pschmitt@fd8248fc, doy#383, [ADR 0008](docs/adr/0008-fido2-2fa.md)).
* 🔑 A `base_url` of `https://api.bitwarden.com` now uses
  `https://vault.bitwarden.com` as the web vault, as the EU URL already did.
* 🗝️ With `rbw config set fido2_unlock true`, `rbw login` logs in with a
  Bitwarden passkey on your security key (touch + PIN, no master password
  prompt, no 2FA), and `rbw unlock` and SSH-agent unlocks open the vault
  with the key instead of the master password. The passkey must be
  registered in the web vault with "use for encryption"; USB and NFC keys
  only. Any failure or Cancel falls back to the master password (Ctrl+C
  still stops), and re-prompt entries still ask for it. Off by default
  (doy#395 as reference, [ADR 0009](docs/adr/0009-passkey-login-prf-unlock.md)).

## 🔄 Changed

* 🔑 Accounts with WebAuthn plus another 2FA method that log in without the
  key (for example over SSH) now see the plug-in dialog after 3 seconds and
  press Cancel to reach the other method.
* 🔑 `rbw-pinentry-keyring` passes OK/Cancel dialogs through to the real
  pinentry.
* 📦 A default build on Linux now needs libudev and pkg-config
  (`libudev-dev`, `pkg-config`); the Debian package depends on `libudev1`.
  For musl, build with `--no-default-features --features clipboard`.

## [1.21.0] - 2026-12-06

## ✨ Added

* ➕ `rbw tui` creates items: Ctrl+N, pick Login or Secure note, fill the
  form, Ctrl+S. A login has a name, username, password, TOTP, URIs with a
  match type, a folder, a note and custom fields (text, hidden or boolean);
  a secure note has a name, folder, note and custom fields. The new item is
  synced and selected. Password, TOTP and hidden values show one star per
  character until Ctrl+R ([ADR 0007](docs/adr/0007-tui-port.md)).
* 🎲 Ctrl+G on the password row opens a password generator: 5 to 128
  characters with upper case, lower case, digits and symbols on or off (each
  chosen set appears at least once) and an "avoid ambiguous" option, or a
  passphrase of 3 to 20 words. Accepted settings are saved as
  `password_generator` in `config.json`; `rbw generate` does not use them.
* 🛡️ Esc and Ctrl+C ask before discarding a form with unsaved input. A save
  that times out is never retried by itself: the TUI syncs and says whether
  the item was created. Locking the vault (Ctrl+L or auto-lock) discards an
  unsaved form.
* 🖱️ The mouse works in the new-item popups: click a row to focus it, click
  it again to change a choice or open the chosen type, click "add URI" or
  "add field" to add one, and scroll to move. Clicks never reach the list
  behind the popup.

## [1.20.0] - 2026-12-06

## ✨ Added

* 🖱️ `rbw tui` works with the mouse. A click picks a pane, an entry, a view
  or a field. A double or right click on one does what Enter does: it copies
  the field, or the password in the list. The wheel moves the cursor in the
  pane under the pointer, and a click closes the help. Shift+drag (Option+drag
  in iTerm2) still selects text. Ported from rylos
  ([ADR 0007](docs/adr/0007-tui-port.md)).

## 🔄 Changed

* 🖱️ The `rbw tui` entry list keeps its scroll position. Moving up inside a
  page now moves the highlight, instead of scrolling so the selected entry
  sits on the bottom row.

## [1.19.1] - 2026-12-05

After upgrading, run `rbw stop-agent`: a new `rbw` cannot talk to an older
running agent.

## 🐛 Fixed

* 🔐 Pressing Ctrl+C at a password prompt (unlock, login, 2FA code, master
  password reprompt) no longer leaves pinentry running. The agent ends the
  prompt as soon as its client goes away. Before, the terminal was left
  broken and every later `rbw unlock` hung forever.
* ⏱️ A pinentry prompt now times out after 120 seconds instead of never.
* 🚦 `rbw unlock` fails at once with "unlock is pending in another terminal"
  while another terminal has the prompt open, instead of waiting for it. SSH
  agent requests still wait.

## [1.19.0] - 2026-12-05

After upgrading, run `rbw stop-agent`: a new `rbw` cannot talk to an older
running agent.

## ✨ Added

* 🖥️ `rbw tui`, a terminal vault browser: fuzzy search, a sidebar of
  favorites, types and folders, a details pane with masked secrets, copy of
  password, username, TOTP code or any field, a live TOTP code, open the web
  address, sync, lock and help ([ADR 0007](docs/adr/0007-tui-port.md)).
  Revealed secrets are hidden again when the agent locks.
* ⭐ Favorites are synced. A database from an older version syncs once to
  fill them in.
* 📈 `rbw tui` ranks entries by recent use (`rbw list` and `rbw search`
  still sort by name). The ranking is kept in `usage.json` next to the database (ids and scores only, mode
  0600); `rbw get`, `rbw code` and copies in the TUI record it.
* 🧪 `mise run e2e` runs the CLI against a throwaway Vaultwarden in docker.
  Set `E2E_CLIPBOARD=1` to include the clipboard check.

## 🔒 Security

* 🔐 Notes, every custom field value (not only hidden ones) and the password
  history of an entry that needs the master password again now need it too.
  `rbw history` on such an entry now prompts.
* 📋 `rbw code --clipboard` generates and copies the code inside the agent:
  the code never returns to the client (the client still decrypts the entry
  to find it).
* 🔎 `rbw search` no longer matches the notes and fields of protected entries
  (it still matches name, user, URIs and folder) and does not prompt for
  protected entries.

## 🔄 Changed

* 🔑 The master password reprompt asks once per entry, then trusts that entry
  for 60 seconds (restarted on each use from the CLI, cleared on lock and
  sync). `rbw get` on a
  protected entry prompts once instead of once per value.
* 🚀 `rbw list`, `rbw search` and `rbw get` decrypt the vault in one agent
  round trip. A locked agent now makes them fail with an error instead of
  skipping every entry.
* ❌ A cancelled reprompt's error text now starts with
  `master password prompt cancelled: `.
* 🦀 The minimum Rust version is 1.89.0 (existing dependencies already needed
  it). Added ratatui 0.30 and nucleo-matcher.

## [1.18.0] - 2026-12-05

## 🔒 Security

* 📝 Editing with vim or nvim no longer leaves undo or backup copies of your
  secret on disk. A failure to create or read the temporary file is now a
  clear error instead of a crash, and edited text that is not valid UTF-8 is
  refused.
* 📋 Secrets copied to the clipboard are now cleared after 45 seconds, but
  only if unchanged. If you copied something else in the meantime, it is left
  alone.
* 🧽 The memory used to derive your key (Argon2id and HMAC) is now wiped when
  it is freed. Before, pieces of key material could stay in the agent's freed
  memory.
* 🔑 The git credential helper no longer parses `rbw get --full` output.
  Before, an entry whose first line was not the password, or one with no
  password at all, could hand git a note or username as the password. It now
  reads the password and username with plain `rbw get`, and the username it
  prints always belongs to the password it prints.
* 🔏 Pinentry prompts no longer let a newline in the text they show add extra
  pinentry commands. Before, a line break in the server's error message, the
  host name or the profile name could change the dialog that asks for your
  master password.
* 🧹 Error messages no longer print terminal control characters from vault
  data. Before, an error that echoed an entry name or field could carry escape
  sequences or bidi overrides that change what your terminal shows.
* 🙈 A request that fails to parse no longer echoes its contents in the error.
  Before, a malformed request could put a value such as a password into the
  agent log and the error sent back to the client. The error now gives only
  the kind of problem and its line and column.
* 🛡️ The list of entries that need the master password again (reprompt) now
  only comes from a sync with the server. Before, a restarted agent read it
  from the database file on disk, so a local program that edited that file
  could turn reprompt off. While rbw can't sync (offline, or the login has
  expired), the first value it decrypts after unlocking asks for the master
  password once, until a sync succeeds or you run `rbw login`.

## 🐛 Fixed

* 📜 The `rbw-fzf` and `rbw-rofi` helper scripts now look entries up by id, so
  names with spaces, quotes or duplicates open the right entry. `pass-import`
  now handles entry names with spaces and keeps backslashes in passwords.
  `rbw-rofi` now needs rofi 1.7 or newer.
* 🪪 `rbw get --field` now finds the title, first, middle and last name
  and the address lines of an identity (`first_name`, `address2` and so on).
  Before, those names were accepted but never matched, and the unused
  `identityname` field is gone.
* 🪪 `rbw get --full` now shows custom fields for cards, identities and secure
  notes, not only for logins and SSH keys.
* 🔄 A burst of vault-change notifications no longer starts a pile of
  overlapping background syncs. The agent now runs one at a time and does a
  single follow-up sync if more notifications arrived meanwhile.
* 📏 A vault entry whose encrypted data is larger than the agent's protected
  memory now gives an error instead of crashing the agent.
* 🔓 Several `rbw` commands started at once while the vault is locked now open
  one unlock prompt instead of one each. The others wait and use the unlocked
  vault. If you cancel that prompt, the next waiting command opens its own.
* 🏢 One organization key that can't be decrypted no longer blocks unlock.
  That organization is skipped with a warning, and the rest of the vault still
  opens. Before, a single bad key made `rbw unlock` fail for everything.
* 🔒 Cancelling the one-time master password prompt that guards reprompt
  entries while rbw can't sync now locks the agent. Before, `rbw ls` or an
  SSH key listing opened one more prompt for every remaining entry.
* 🚦 `rbw get` (without `--full`) and `rbw code` now exit with an error when
  nothing was shown or copied. Before, a bad TOTP secret, a failed clipboard
  copy or an entry with no password still exited with success, so scripts
  carried on with no value. The error now says rbw "couldn't show or copy"
  the entry, since a failed copy is not a missing value.
* 📋 `rbw get --full -c` now copies only the main value, such as the password.
  Before, every other field the entry showed (username, TOTP secret, URIs and
  so on) was copied too, so the clipboard could end up holding one of those
  instead of the password. Those other fields (TOTP secret, hidden fields,
  card code, SSN and so on) are now printed on screen instead.
* 🗝️ One broken SSH key in the vault no longer stops the SSH agent from
  listing or using the others. Before, a key that failed to decrypt or parse
  made the whole key list fail; it is now skipped with a warning in the agent
  log.
* 🗝️ The SSH agent no longer shuts down for good when accepting a single
  connection fails (for example when the system runs out of file
  descriptors). It logs a warning, waits briefly and keeps listening.
* ⏱️ An SSH request that unlocks the agent now restarts the lock timer. Before,
  the timer could fire while the unlock prompt was open, so the agent locked
  again right after the SSH client got its keys.
* 📋 A clipboard copy now fails with an error when the agent has no clipboard
  to write to. Before, the copy reported success and the clipboard stayed
  unchanged, so scripts carried on as if the value had been copied.

## 🔧 Changed

* 🧱 `rbw add` and `rbw generate` now share one code path, and the
  `user@name` text in error messages is built in one place. No behaviour
  change.

## [1.17.2] - 2026-12-05

## 🔒 Security

* 🔐 A pinentry reply that rbw can't parse no longer ends up in the error
  message. Before, the error could include a later line holding the password.
* 🐚 Bash completion no longer runs shell code hidden in vault entry names.
  Before, pressing Tab after `rbw get` could run a command if an entry was
  named like `$(...)`. Names are now inserted as one quoted word.
* 🔑 The git credential helper now looks up the full URL only. Before, it also
  tried the bare host name, which could return the password of a lookalike
  host. Entries found only by name (no URI) no longer match; add a URI.
* 🗑️ `rbw rm` now matches the name exactly, and moves the entry to the trash
  instead of deleting it for good. Before, `rbw rm github` could delete an
  entry named `github-work` with no way back.
* ⏳ rbw now refuses a server that asks for more than 2,000,000 PBKDF2 or 10
  Argon2id iterations (Bitwarden's own maximums). Before, a bad server could
  make unlock hang for hours. Vaultwarden only enforces minimums, so a
  Vaultwarden account set above these limits through the API is now refused.
* 🔑 rbw now rejects item and organization keys shorter than 64 bytes. Before,
  a member of a shared organization could crash the agent with a short key.

## 🐛 Fixed

* 🧩 One vault entry that can't be decrypted no longer makes `get`, `edit`,
  `rm`, `search` and `list` fail. The entry is skipped with a warning. Lookups
  also stop decrypting notes and custom fields they never use. If the agent
  can't be reached, the command still stops.
* 🖥️ A bad SSO callback no longer echoes the received `state` into the
  terminal.
* 🔢 TOTP secrets that are valid but unusual no longer crash or fail. Before,
  `period=0`, `digits` of 10 or more, or a `steam:` secret without `//` could
  crash rbw, and lowercase `algorithm=sha256` or a mixed-case secret was
  rejected. A zero period now means 30 s, and `digits` must be 1 to 9.
* ⏱️ rbw no longer waits forever on a stalled server, a closed SSO browser
  tab, or a push-notification server that never answers. Connecting now gives
  up after 30 s, a silent server after 60 s, and SSO login after 5 minutes.
* 🔌 The agent keeps running when accepting a connection fails (for example
  when it runs out of file descriptors). Before, one failed `accept` stopped
  the agent for good.
* 📝 `rbw edit` no longer deletes note lines that start with `#` (such as
  `# Backup codes`). Only the help text it adds itself is removed now.
* ⏱️ `sync_interval = 0` now really means no automatic sync. Before, the first
  push notification made the agent sync nonstop.
* 🔐 Adding, editing and deleting entries now use your client certificate and
  the same headers as reading. Before, they ignored `client_cert_path`, so
  writes failed behind a client-certificate proxy.
* 🔒 rbw no longer panics when the system's locked-memory limit (`ulimit -l`)
  is reached. Before, a buffer that couldn't be locked crashed the command.
  The data stays usable, it just can be swapped to disk.
* 💾 `config.json` is now written atomically (and with mode 0600). Before, a
  crash or full disk could leave it empty. A symlinked config stays a symlink.
* 🔑 A refreshed login token is now kept even when the request that follows
  it fails. Before, servers that rotate refresh tokens could force a new
  `rbw login` after one failed request.
* 🔓 The agent no longer stalls other requests while it sends an encrypt
  reply. Before, a client that stopped reading held the state lock and blocked
  every other agent request.
* 🔎 `rbw get --field` now prefers an exact custom field name (`pin` finds
  `PIN`, not `Spinner`), and exits non-zero when the entry has no such field.
  Before, a typo or a missing username printed nothing and exited 0.

## 🔧 Changed

* 📦 Dropped four dependencies (`futures`, `futures-channel`, `is-terminal`,
  `urlencoding`) in favour of std and crates rbw already uses. No behaviour
  change.
* 📦 Dropped `axum` (and the web stack it pulled in). The SSO login callback
  is now a small listener built on tokio. It ignores stray connections such
  as a browser's favicon request and still accepts the first real callback.
* 🧹 Removed dead code: the unreachable card, identity and note branches of
  adding an entry, and an unused error. No behaviour change.
* 🧹 Unlock and the master-password re-prompt now share one prompt loop in the
  agent. No behaviour change.
* 🧹 `rbw add` and `rbw generate` now share one folder lookup. No behaviour
  change.
* 🧹 Config and db files are now loaded by one synchronous function instead
  of a sync and an async copy. No behaviour change.

## [1.17.1] - 2026-12-04

## 🔒 Security

* 🔐 Encrypted vault values without a MAC are now rejected. Before, deleting
  the MAC skipped the integrity check, and a program running as you could use
  that to read items marked "master password re-prompt" with no prompt.
* 🔑 rbw now refuses KDF settings from the server that are weaker than any
  Bitwarden or Vaultwarden account can have (PBKDF2 below 5000 iterations;
  Argon2id below 1 iteration or 15 MiB, or parallelism outside 1–16), and
  Argon2id memory above 1024 MiB. Before, a malicious server could ask for a
  hash that is cheap to brute force. Missing Argon2id settings now give an
  error instead of crashing.

## 🐛 Fixed

* ⏱️ While a master password re-prompt is open, the agent keeps working:
  other `rbw` commands and SSH requests no longer hang, and the vault still
  locks on its timeout. Connecting to the server's push notifications no
  longer blocks the agent either.

## [1.17.0] - 2026-12-04

## ✨ Added

* 🤖 `mise run renovate` runs Renovate in Docker against the fork on GitHub
  and opens update PRs per `renovate.json`; the token comes from
  `gh auth token`. Extra args pass through, e.g. `--dry-run=full`. The
  container drops all capabilities, runs with a read-only root, and has
  pid and memory limits. The image is pinned by digest, and Renovate bumps it.

## 🔧 Changed

* 🔐 HTTPS connections to the Bitwarden server are checked by the operating
  system's certificate verifier (Security.framework on macOS) instead of
  against root certificates rbw loads itself, and TLS runs on aws-lc-rs
  instead of ring. A CA you added to the system trust store keeps working.
* 📦 Dependencies are updated: the RustCrypto crates (aes 0.9, cbc 0.2,
  hmac 0.13, hkdf 0.13, pbkdf2 0.13, argon2 0.6, sha1 0.11, sha2 0.11,
  rsa 0.10, ...), rand 0.10, reqwest 0.13, tokio-tungstenite 0.30,
  totp-rs 6, ssh-agent-lib 0.6, base64 0.23, and Rust 1.100.0. Known-answer
  tests check that vault decryption, key derivation, SSH signing and TOTP
  codes come out the same
  ([ADR 0006](https://github.com/DimkaGorhover/rbw/blob/main/docs/adr/0006-dependency-updates.md)).
* 🤖 Renovate no longer pins every dependency to an exact version, and bumps
  the RustCrypto crates and the mise tools as one PR each.

## 🐛 Fixed

* 🔐 A vault entry whose MAC has the wrong length now fails to decrypt with
  an error instead of crashing the agent.

## [1.16.0] - 2026-12-04

## ✨ Added

* ℹ️ `rbw --version` also prints the fork's URL, its authors and the people
  whose upstream work was backported; `rbw -V` stays one line.

## 🔧 Changed

* 📦 The fork ships source only: no prebuilt binaries, distro packages or
  GitHub Actions. Install from a tag with mise's `cargo:` backend or
  `cargo install --git`; releases are a tag plus notes
  ([ADR 0005](https://github.com/DimkaGorhover/rbw/blob/main/docs/adr/0005-source-only-distribution.md)).
* 🛠️ The Makefile is replaced by mise tasks (`build`, `check`, `clean`,
  `completions`, `release`).
* 📝 The README describes the fork and how to install it.

## [1.15.1] - 2026-12-04

Fork of doy/rbw. Fixes are taken from other forks one reviewed commit at a
time; [docs/backports.md](https://github.com/DimkaGorhover/rbw/blob/main/docs/backports.md) lists every item evaluated and
[docs/adr/](https://github.com/DimkaGorhover/rbw/blob/main/docs/adr/) the bigger decisions. Sources are credited inline.

## 🔒 Security

* 🗄️ Items in your Bitwarden archive are no longer shown by `rbw list`,
  `rbw search` or `rbw get`, and the SSH agent no longer offers or signs with
  archived SSH keys once it has synced (doy#399,
  [ADR 0002](https://github.com/DimkaGorhover/rbw/blob/main/docs/adr/0002-archived-items.md)). **After upgrading, run
  `rbw stop-agent`** (or any `rbw` command) so the old agent is replaced. If
  `ssh` then reports no identities, run `rbw sync` (or `rbw login` if your
  session was rejected): the agent refuses SSH keys from a database written
  by an older version.
* 🖥️ Vault data printed to a terminal can no longer carry escape sequences
  or bidi overrides (neumannt@8372c9b).
* 🔐 Each `locked::Vec` gets its own page-aligned pages, so dropping one no
  longer munlocks memory that other secrets share (neumannt@f05863b,
  neumannt@1725906, [ADR 0004](https://github.com/DimkaGorhover/rbw/blob/main/docs/adr/0004-page-aligned-locked-memory.md)).
* 📦 Dependencies are updated for advisories in rustls, rustls-webpki, bytes,
  quick-xml, anyhow, rand, rustix, tokio and url, and a yanked
  pin-project-lite is replaced.

## ✨ Added

* 🗄️ `rbw list --archived`, `rbw search --archived` and `rbw get --archived`
  show only archived items. `rbw get <uuid>` finds an item whether it is
  archived or not (doy#399).

## 🐛 Fixed

* ✏️ `rbw edit` now edits the entry as the server has it. It no longer drops
  passkeys, favorite, reprompt or archive state, and it encrypts with the
  entry's own item key (neumannt@99dc658, doy#364,
  [ADR 0003](https://github.com/DimkaGorhover/rbw/blob/main/docs/adr/0003-raw-cipher-edit.md)).
* ✏️ `rbw edit` refuses empty piped input instead of wiping the password and
  notes (neumannt@842dc71, doy#377).
* ✏️ `rbw add` and `rbw edit` send `encryptedFor`, which Vaultwarden 1.37
  requires (neumannt@4019e47, doy#385).
* 🔑 Rotated refresh tokens are saved, and rbw stops retrying once the server
  rejects one. Cached entries stay readable when that happens
  (neumannt@6f3eae1, neumannt@b635571, neumannt@5ac3f99, doy#378).
* 💾 The database is saved atomically, so the first sync after login no longer
  fails (neumannt@5d70db9, doy#393).
* 🤖 The agent no longer panics when a client disconnects before an error
  response (neumannt@aebae27).
* ⏱️ Lock and sync timers keep running while the system is suspended
  (neumannt@feb7847).
* 🔐 Pinentry uses the agent's own environment until a client connects
  (neumannt@418a4f1).
* 🤖 The protocol version calculation is fixed, so a mismatched agent is
  always detected (neumannt@d153cf0).
* 💥 A malformed encrypted value no longer crashes rbw; it is reported as an
  error (idea from pschmitt@3ea5eeec).
* 🔐 `rbw-pinentry-keyring` no longer breaks when a prompt, description or
  profile name contains `%`.

## 📚 Documentation

* 🗂️ [docs/backports.md](https://github.com/DimkaGorhover/rbw/blob/main/docs/backports.md) lists every upstream and fork
  change this fork has evaluated, with its status and reason, and
  [docs/adr/](https://github.com/DimkaGorhover/rbw/blob/main/docs/adr/) records the bigger decisions.

## [1.15.0] - 2025-12-31

## Added

* Added support for `rbw get --field=private_key` for ssh key entries (#291).
* Added support for `rbw list --field=type` (Antoine Carnec, #283).
* `rbw list --raw` and `rbw search --raw` now also include entry uris (#279).

## Changed

* `rbw search` no longer searches hidden fields (#303).
* `ptrace` and core dumps are now also disabled on macos (Antoine Carnec,
  #300).
* Adjusted metadata to allow installation via `cargo binstall` (GideonBear, #275).
* More accurate shell completion for the `--field` option (Tin Lai, #287).

## Fixed

* `rbw list` and `rbw search` no longer trigger master password reprompt on
  entries with hidden fields (#303).
* `rbw unlocked` now ensures that the agent it is talking to is the correct
  version, even though it doesn't launch a new one (#276).
* A few improvements around pinentry protocol error parsing, to make logs
  more readable.

## [1.14.1] - 2025-09-01

## Added

* Basic shell completion for powershell, elvish, nushell, and fig (#271,
  jasonxue)

## Fixed

* TOTP entries with weak keys are supported again (#272, Maksim Karelov)
* Master password reprompt is no longer triggered for unrelated entries.
  (#268)
* Master password reprompt is always triggered even if no sync has happened.
* `rbw get` with a URL query can now return entries with multiple different
  URLs configured.

## [1.14.0] - 2025-08-24

## Added

* Steam Guard TOTP secrets are now supported. (#250, nikp123)
* SSH Key vault entries are now supported. (#252, Peter Kaplan)
* Master Password Reprompt is now supported.
* `rbw list` and `rbw search` now have a `--raw` option similar to `rbw get`.
* Shell completion now allows autocompleting of entry names, usernames, and
  folders. (#245, Patrick Lenihan)
* Added functionality to allow `rbw` to also act as an SSH agent by setting
  `SSH_AUTH_SOCK` appropriately. (#262, Peter Kaplan)

## Changed

* The `--clipboard` option now has a short alias of `-c`. (#258, Kedap)
* Sped up `rbw list` and `rbw search` by only decrypting fields that will
  actually be displayed.
* `rbw search` now displays results in the same format as `rbw list`, for
  consistency and easier parsing.

## Fixed

* We now automatically remove spaces from TOTP secrets, to handle different
  formatting or copy/pasting issues. (#247, foudil)
* If we create a new directory (for cache, sockets, etc), we now always
  ensure that its permissions are set correctly.
* `git-credential-rbw` now supports git's `credential.useHttpPath`. (#244,
   FoxAmes)
* `identity_url`, `ui_url`, and `notifications_url` are now set properly when
  configuring the `base_url` to be `https://api.bitwarden.eu`.
* `rbw search` now also searches configured URIs in entries.
* All subcommands which select a single entry are now consistent in how they
  allow the entry to be specified.
* Fixed some inconsistencies in how entries are selected when they have the
  same name but some entries have no username specified.
* Always write a pidfile for the agent even if it is not being daemonized, to
  allow running the agent manually during debugging.
* `rbw get` and `rbw search` now correctly return entries whose names are
  UUIDs.
* Email 2FA on the official Bitwarden server should now work again.

## [1.13.2] - 2025-01-06

## Fixed

* Try another clipboard backend to try to fix cross platform issues. (Mag
  Mell, #226)
* `rbw unlocked` no longer starts the agent if it isn't running. (#223)
* The cardholder_name field is now correctly populated for card entries.
  (#204)
* Fix ip address url matching when using the domain match type. (#211)
* Make the behavior of matching urls with no paths when using the exact match
  type more consistent. (#211)

## [1.13.1] - 2024-12-27

### Fixed

* Moved clipboard support to a (default-enabled) feature, since not all
  platforms support it (disabling this feature should allow Android builds to
  work again).

## [1.13.0] - 2024-12-26

### Fixed

* Fix preventing the password type selectors in `rbw generate` from being
  used together. (antecrescent, #198)
* Fix `--clipboard` on Wayland (Maksim Karelov, #192)
* Fix parsing vaults with entries that have non-null field types (Tin Lai, #212)
* Fix lock timeout being reset when checking version (aeber, #216)
* Update API request headers to pass new stricter validation on the official bitwarden.com server (Davide Laezza, #219)
* Make it possible to start the rbw agent process from a graphical session and then access it over SSH (Wim de With, #221)

## [1.12.1] - 2024-07-28

### Fixed

* Fix decrypting folder names of entries with individual item encryption keys.

## [1.12.0] - 2024-07-28

*NOTE: If you were affected by issue #163 (getting messages like `failed to
decrypt encrypted secret: invalid mac` when doing any operations on your
vault), you will need to `rbw sync` after upgrading in order to update your
local vault with the necessary new data.*

### Fixed

* Support decrypting entries encrypted with invididual item encryption keys,
  which are now generated by default from the official Bitwarden clients.
  (#163)
* Correctly handle lowercased and padded base32 TOTP secrets. (owl, #189)
* Make locking agent memory to RAM optional, since it appears to not always
  be available. (#143)

## [1.11.1] - 2024-06-26

### Fixed

* Updated the prelogin API endpoint to use the identity API instead of the
  base API, to correspond with upcoming changes to the official Bitwarden
  server (see https://github.com/bitwarden/server/pull/4206)

## [1.11.0] - 2024-06-20

### Added

* Support SSO login. (dezeroku, #174)
* Added `rbw search`, which finds and displays the name of entries matching a
  given search term.
* Added `--ignorecase` as an option to several subcommands. (Maximilian
  Götsch, #164)
* The JSON output given by `--raw` now also includes the field type.

### Fixed

* Fixed the client id used when logging in, which was causing problems with
  the official Bitwarden server. (Merlin Marek, #186)
* Reworked `rbw-pinentry-keyring` to support passwords with spaces and 2fa
  codes. (Henk van Maanen, #178)
* Try less hard to parse input as a url (so that using `rbw get` on an entry
  name containing a `:` works as expected).

## [1.10.2] - 2024-05-20

### Fixed

* Fix logging into the official Bitwarden server due to changes on their end
  (Gabriel Górski, #175)

## [1.10.1] - 2024-05-08

### Added

* `rbw code` supports TOTP codes which use a SHA256 or SHA512 hash (Jonas, #172)

### Fixed

* Fix `rbw code` searching by UUID (Robert Günzler, #169)

## [1.10.0] - 2024-04-20

### Added

* `rbw get` now supports searching by URL as well (proxict, #132)
* `rbw code` now supports `--clipboard`, and has an alias of `rbw totp` (#127)

### Changed

* Set a user agent for all API calls, not just logging in (#165)

### Fixed

* Also create runtime directories when running with `--no-daemonize` (Wim de With, #155)
* Fix builds on NetBSD (#105)
* Fix logging in when the configured email address differs in case from the email address used when registering (#158)
* Fix editing passwords inadvertently clearing custom field values (#142)

## [1.9.0] - 2024-01-01

### Added

* Secure notes can now be edited (Tin Lai, #137)
* Piping passwords to `rbw edit` is now possible (Tin Lai, #138)

### Fixed

* More consistent behavior from `rbw get --field`, and fix some panics (Jörg Thalheim, #131)
* Fix handling of pinentry EOF (Jörg Thalheim, #140)
* Pass a user agent header to fix logging into the official bitwarden server (Maksim Karelov, #151)
* Support the official bitwarden.eu server (Edvin Åkerfeldt, #152)

## [1.8.3] - 2023-07-20

### Fixed

* Fixed running on linux without an X11 context available. (Benjamin Jacobs,
  #126)

## [1.8.2] - 2023-07-19

### Fixed

* Fixed several issues with notification-based background syncing, it should
  be much more reliable now.

## [1.8.1] - 2023-07-18

### Fixed

* `rbw config set notifications_url` now actually works

## [1.8.0] - 2023-07-18

### Added

* `rbw get --clipboard` to copy the result to the clipboard instead of
  displaying it on stdout. (eatradish, #120)
* Background syncing now additionally happens when the server notifies the
  agent of password updates, instead of needing to wait for the 
  `sync_interval` timer. (Bernd Schoolman, #115)
* New helper script `rbw-pinentry-keyring` which can be used as an alternate
  pinentry program (via `rbw config set pinentry rbw-pinentry-keyring`) to
  automatically read the master password from the system keyring. Currently
  only supports the Gnome keyring via `secret-tool`. (Kai Frische, #122)
* Yubikeys in OTP mode are now supported for logging into a Bitwarden server.
  (troyready, #123)

### Fixed

* Better error reporting when `rbw login` or `rbw register` fail.

## [1.7.1] - 2023-03-27

### Fixed

* argon2 actually works now (#113, Bernd Schoolmann)

## [1.7.0] - 2023-03-25

### Added

* `rbw` now automatically syncs the database from the server at a specified
  interval while it is running. This defaults to once an hour, but is
  configurable via the `sync_interval` option
* Email 2FA is now supported (#111, René 'Necoro' Neumann)
* argon2 KDF is now supported (#109, Bernd Schoolmann)

### Fixed

* `rbw --version` now works again

## [1.6.0] - 2023-03-09

### Added

* `rbw get` now supports a `--raw` option to display the entire contents of
  the entry in JSON format (#97, classabbyamp)

## [1.5.0] - 2023-02-18

### Added

* Support for authenticating to self-hosted Bitwarden servers using client
  certificates (#92, Filipe Pina)
* Support multiple independent profiles via the `RBW_PROFILE` environment
  variable (#93, Skia)
* Add `rbw get --field` (#95, Jericho Keyne)

### Fixed

* Don't panic when not all stdout is read (#82, witcher)
* Fixed duplicated alias names in help output (#46)

## [1.4.3] - 2022-02-10

### Fixed

* Restored packaged scripts to the crate bundle, since they are used by some
  downstream packages (no functional changes) (#81)

## [1.4.2] - 2022-02-10

### Changed

* Device id is now stored in a separate file in the local data directory
  instead of as part of the config (#74)

### Fixed

* Fix api renaming in official bitwarden server (#80)

## [1.4.1] - 2021-10-28

### Added

* `bin/git-credential-rbw` to be used as a
  [git credential helper](https://git-scm.com/docs/gitcredentials#_custom_helpers)
  (#41, xPMo)

### Changed

* Also disable swap and viminfo files when using `EDITOR=nvim` (#70, Dophin2009)

### Fixed

* Properly handle a couple folder name edge cases in `bin/rbw-fzf` (#66,
  mattalexx)
* Support passing command line arguments via `EDITOR`/`VISUAL` (#61, xPMo)

## [1.4.0] - 2021-10-27

### Fixed

* Add `rbw register` to allow `rbw` to work with the official Bitwarden server
  again - see the README for details (#71)

## [1.3.0] - 2021-07-05

### Changed

* Use the system's native TLS certificate store when making HTTP requests.

### Fixed

* Correctly handle TOTP secret strings that copy with spaces (#56, TamasBarta, niki-on-github)

## [1.2.0] - 2021-04-18

### Added

* Shell completion for bash, zsh, and fish (#18)

### Changed

* Prebuilt binaries are now statically linked using musl, to prevent glibc
  version issues once and for all (#47)
* Standardize on RustCrypto in preference to ring or openssl

### Fixed

* `rbw generate` can now choose the same character more than once (#54, rjc)
* Improved handling of password history for entries with no password (#51/#53,
  simias)
* Fix configuring base_url with a trailing slash when using a self-hosted
  version of the official bitwarden server (#49, phylor)

## [1.1.2] - 2021-03-06

### Fixed

* Send warnings about failure to disable PTRACE_ATTACH to the agent logs rather
  than stderr

## [1.1.1] - 2021-03-05

### Fixed

* Fix non-Linux platforms (#44, rjc)

## [1.1.0] - 2021-03-02

### Added

* You can now `rbw config set pinentry pinentry-curses` to change the pinentry
  program used by `rbw` (#39, djmattyg007)

### Changed

* On Linux, the `rbw-agent` process can no longer be attached to by debuggers,
  and no longer produces core dumps (#42, oranenj)
* Suggest rotating the user's encryption key if we see an old cipherstring type
  (#40, rjc)
* Prefer the value of `$VISUAL` when trying to find an editor to run, before
  falling back to `$EDITOR` (#43, rjc)

## [1.0.0] - 2021-02-21

### Added

* Clarified the maintenance policy for this project in the README

### Fixed

* Stop hardcoding /tmp when using the fallback runtime directory (#37, pschmitt)
* Fix `rbw edit` clearing the match detection setting for websites associated
  with the edited password (#34, AdmiralNemo)
  * Note that you will need to `rbw sync` after upgrading and before running
    `rbw edit` in order to correctly update the local database.

## [0.5.2] - 2020-12-02

### Fixed

* `rbw` should once again be usable on systems with glibc-2.28 (such as Debian
  stable).

## [0.5.1] - 2020-12-02

### Fixed

* `rbw code` now always displays the correct number of digits. (#25, Tyilo)
* TOTP secrets can now also be supplied as `otpauth` urls.
* Logging into bitwarden.com with 2fa enabled now works again.

## [0.5.0] - 2020-10-12

### Added

* Add support for cipherstring type 6 (fixes some vaults using an older format
  for organizations data). (Jake Swenson)
* `rbw get --full` now displays URIs, TOTP secrets, and custom fields.
* Add `rbw code` for generating TOTP codes based on secrets stored in
  Bitwarden.
* Add `rbw unlocked` which will exit with success if the agent is unlocked and
  failure if the agent is locked.

### Fixed

* Don't display deleted items (#22, GnunuX)

## [0.4.6] - 2020-07-11

### Fixed

* Login passwords containing a `%` now work properly (albakham).

## [0.4.5] - 2020-07-11

### Fixed

* The pinentry window now no longer times out.

## [0.4.4] - 2020-06-23

### Fixed

* Fix regression in `rbw get` when not specifying a folder.

## [0.4.3] - 2020-06-23

### Added

* `rbw get` now accepts a `--folder` option to pick the folder to search in.

### Changed

* `rbw get --full` now also includes the username. (Jarkko Oranen)

### Fixed

* `rbw` should now be usable on systems with glibc-2.28 (such as Debian
  stable). (incredible-machine)

## [0.4.2] - 2020-05-30

### Fixed

* `rbw` now no longer requires the `XDG_RUNTIME_DIR` environment variable to be
  set.

## [0.4.1] - 2020-05-28

### Fixed

* More improved error messages.

## [0.4.0] - 2020-05-28

### Added

* Authenticator-based two-step login is now supported.

### Fixed

* Correctly handle password retries when entering an invalid password on the
  official Bitwarden server.
* Fix hang when giving an empty string to pinentry.
* The error message from the server is now shown when logging in fails.

## [0.3.5] - 2020-05-25

### Fixed

* Terminal-based pinentry methods should now work correctly (Glandos).
* Further error message improvements.

## [0.3.4] - 2020-05-24

### Fixed

* Handle edge case where a URI entry is set for a cipher but that entry has a
  null URI string (Adrien CLERC).

## [0.3.3] - 2020-05-23

### Fixed

* Set the correct default lock timeout when first creating the config file.
* Add a more useful error when `rbw` is run without being configured first.
* Don't throw an error when attempting to configure the base url before
  configuring the email.
* More improvements to error output.

## [0.3.2] - 2020-05-23

### Fixed

* Improve warning and error output a bit.

## [0.3.1] - 2020-05-23

### Fixed

* Fix option parsing for `rbw list --fields` and `rbw <add|generate> --uri`
  which was inadvertently broken in the previous release.

## [0.3.0] - 2020-05-22

### Fixed

* Better error message if the agent fails to start after daemonizing.
* Always automatically upgrade rbw-agent on new releases.
* Changing configuration now automatically drops in-memory keys (this should
  avoid errors when switching between different servers or accounts).
* Disallow setting `lock_timeout` to `0`, since this will cause the agent to
  immediately drop the decrypted keys before they can be used for decryption,
  even within a single run of the `rbw` client.

## [0.2.2] - 2020-05-17

### Fixed

* Fix syncing from the official Bitwarden server (thanks the_fdw).

### Added

* Added a couple example scripts to the repository for searching using fzf and
  rofi. Contributions and improvements welcome!

## [0.2.1] - 2020-05-03

### Fixed

* Properly maintain folder and URIs when editing an entry.

## [0.2.0] - 2020-05-03

### Added

* Multi-server support - you can now switch between multiple different
  bitwarden servers with `rbw config set base_url` without needing to
  redownload the password database each time.
* `rbw config unset` to reset configuration items back to the default
* `rbw list` and `rbw get` now support card, identity, and secure note entry
  types

### Fixed

* `rbw` is now able to decrypt secrets from organizations you are a member of.
* `rbw stop-agent` now waits for the agent to exit before returning.

### Changed

* Move to the `ring` crate for a bunch of the cryptographic functionality.
* The agent protocol is now versioned, to allow for seamless updates.

## [0.1.1] - 2020-05-01

### Fixed

* Some packaging changes.

## [0.1.0] - 2020-04-20

### Added

* Initial release
