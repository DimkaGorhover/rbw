# rbw

This is an unofficial command line client for
[Bitwarden](https://bitwarden.com/). Although Bitwarden does come with its own
[command line client](https://help.bitwarden.com/article/cli/), it is
limited by being stateless - to use it, you're required to manually lock and
unlock the client, and pass the temporary keys around in environment variables,
which makes it very difficult to use. `rbw` avoids this problem by
maintaining a background process which is able to hold the keys in memory,
similar to the way that `ssh-agent` or `gpg-agent` work. This allows the client
to be used in a much simpler way, with the background agent taking care of
maintaining the necessary state.

## This fork

This is a fork of [doy/rbw](https://github.com/doy/rbw), which has had no
commits or releases since 1.15.0. Besides fixes taken from other forks, it can
log in and unlock with a security key (see *Unlock with a security key*).

## Installation

There are no prebuilt binaries or distribution packages: build from source.
This needs a Rust toolchain and the
[`pinentry`](https://www.gnupg.org/related_software/pinentry/index.en.html)
program (to display password prompts). Distribution packages (Homebrew, Arch,
Debian, Nix, ...) install upstream doy/rbw, without this fork's changes.

### mise

With [mise](https://mise.jdx.dev/), pin a release tag:

```toml
[tools]
rbw = "tag:v1.26.11"

[tool_alias]
rbw = "cargo:DimkaGorhover/rbw"
```

### cargo

```sh
cargo install --locked --git https://github.com/DimkaGorhover/rbw --tag v1.26.11 rbw
```

On Linux a default build needs `libudev` and `pkg-config` (`libudev-dev` and
`pkg-config` on Debian and Ubuntu) for FIDO2 security key support. musl
builds use `--no-default-features --features clipboard`.

Releases are listed on the
[releases page](https://github.com/DimkaGorhover/rbw/releases).

## Configuration

Configuration options are set using the `rbw config` command. Available
configuration options:

* `email`: The email address to use as the account name when logging into the
  Bitwarden server. Required.
* `sso_id`: The SSO organization ID. Defaults to regular login process if unset.
* `base_url`: The URL of the Bitwarden server to use. Defaults to the official
  server at `https://api.bitwarden.com/` if unset.
* `identity_url`: The URL of the Bitwarden identity server to use. If unset,
  will use the `/identity` path on the configured `base_url`, or
  `https://identity.bitwarden.com/` if no `base_url` is set. The official
  `https://api.bitwarden.com` and `https://api.bitwarden.eu` hosts use the
  matching `identity.` host instead.
* `ui_url`: The URL of the Bitwarden UI to use. If unset, will use the
  configured `base_url`, or `https://vault.bitwarden.com/` if no `base_url` is
  set. The official `https://api.bitwarden.com` and `https://api.bitwarden.eu`
  hosts use the matching `vault.` host instead.
* `notifications_url`: The URL of the Bitwarden notifications server to use.
  If unset, will use the `/notifications` path on the configured `base_url`,
  or `https://notifications.bitwarden.com/` if no `base_url` is set. The
  official `https://api.bitwarden.com` and `https://api.bitwarden.eu` hosts
  use the matching `notifications.` host instead.
* `client_cert_path`: A PEM file with a client certificate and its private
  key, for servers that ask for one. Unset by default. The live update
  connection does not send it: with a server that requires it, changes arrive
  with the regular sync (see `sync_interval`).
* `lock_timeout`: The number of seconds to keep the master keys in memory for
  before requiring the password to be entered again. Defaults to `3600` (one
  hour).
* `sync_interval`: `rbw` will automatically sync the database from the server
  at an interval of this many seconds, while the agent is running. Setting
  this value to `0` disables this behavior. Defaults to `3600` (one hour).
* `pinentry`: The
  [pinentry](https://www.gnupg.org/related_software/pinentry/index.html)
  executable to use. Defaults to `pinentry`.
* `fido2_unlock`: Try a security key (passkey with encryption) before the
  master password for `rbw login` and `rbw unlock`. Defaults to off. See
  *Unlock with a security key*.
* `tui_icons`: Icons in `rbw tui`: `emoji` (default), `nerd` (needs a
  [Nerd Font](https://www.nerdfonts.com/) in the terminal) or `none` (plain
  text). Changing it does not lock the vault. Older builds ignore it, and
  their `rbw config set` drops it.
* `tui_sort`: Order of the list in `rbw tui`: `name` (default, A–Z),
  `usage` (most used first) or `modified` (last changed first). F3
  switches it for the session. Changing it does not lock the vault. Older
  builds ignore it, and their `rbw config set` drops it.

### Profiles

`rbw` supports different configuration profiles, which can be switched
between by using the `RBW_PROFILE` environment variable. Setting it to a name
(for example, `RBW_PROFILE=work` or `RBW_PROFILE=personal`) can be used to
switch between several different vaults - each will use its own separate
configuration, local vault, and agent.

## Usage

Commands can generally be used directly, and will handle logging in or
unlocking as necessary. For instance, running `rbw ls` will first run `rbw
login` if you are not logged in (for example after `rbw purge`), then `rbw
unlock` to unlock the password database before generating the list of entries.
`rbw sync` will run `rbw login` if needed before downloading the password
database, but will not unlock the database.

Logging into the server and unlocking the database will only be done as
necessary, so running `rbw login` when you are already logged in will do
nothing, and similarly for `rbw unlock`. If necessary, you can explicitly log
out by running `rbw purge`, and you can explicitly lock the database by running
`rbw lock` or `rbw stop-agent`.

`rbw help` can be used to get more information about the available
functionality.

Run `rbw get <name>` to get your passwords. If you also want to get the username
or the note associated, you can use the flag `--full`. You can also use the flag
`--field={field}` to get whatever default or custom field you want. The `--raw`
flag will show the output as JSON. In addition to matching against the name, you
can pass a UUID as the name to search for the entry with that id, or a URL to
search for an entry with a matching website entry. If several entries match the
URL, it is an error; add the user, or use the name or id. An item saved with
`http://` is found for the `https://` address when no other item matches, never
the other way round. With a user given, `http://` items are not tried when an
`https://` item without a user matches the address and folder. A user or
`--folder` given with a UUID must match that item, or no entry is found. An
empty user or `--folder ""` in `rbw get` finds only an item without one.

Items in the Bitwarden archive are hidden from `rbw list`, `rbw search` and
`rbw get`. Pass `--archived` to any of them to see only archived items. A
UUID passed to `rbw get` finds the item whether it is archived or not.

### Terminal UI

`rbw tui` opens a full-screen vault manager: type to filter (every word must
appear, case and accents ignored; `^prefix`, `suffix$` and `!not` work), pick
an entry, copy a value, or create or edit a login or secure note. The list is
sorted A–Z; F3 switches to most used or last modified first. A sidebar shows
favorites, types and folders. Archived items are hidden. Icons follow
`tui_icons` (emoji, Nerd Font or none).

| Key | Action |
| -- | -- |
| type | filter the list (editing keys below) |
| Up, Down, Home, End | move |
| PgUp, PgDn | move a page; in the details, scroll a long field |
| Tab, Shift+Tab | next, previous pane (search, list, details, sidebar) |
| Enter | copy the field (the password in the list) |
| Ctrl+P, Ctrl+Y, Ctrl+T | copy password, username, TOTP code |
| Ctrl+R | show or hide secrets |
| Ctrl+O | open the entry's web address |
| Ctrl+N | new item: pick Login or Secure note, then fill the form |
| F2 | edit the selected login or secure note |
| F3 | sort the list: A–Z, most used, last modified (default from `tui_sort`) |
| Ctrl+S | sync |
| Ctrl+L | lock and quit |
| F1 | help (other keys do nothing while it is open) |
| Esc | close help, clear the filter, then quit |
| Ctrl+C | quit (asks first only for an unsaved form) |

In the new item and edit forms, Tab and Shift+Tab move between rows, Ctrl+S saves and
Esc closes (it asks first when something was typed). Text rows have a
cursor and the editing keys below; Home and End also work there. Enter
adds a line in the note, or a row on "add URI" and "add field" (a new field
starts on its name). Left and Right change the folder, a URI's match type and
a field's type; on a Boolean field, Left, Right or Space toggles it. Ctrl+D
removes a URI or field, Ctrl+R shows masked rows. Saving needs the vault
unlocked and asks for the master password if it is not. Ctrl+L, the agent
locking (auto-lock), a cancelled unlock and an unreachable agent (a failed
lock poll counts as locked) discard an unsaved form without asking; Ctrl+C
asks first.

F2 fetches the selected item from the server and fills the same form; it asks
for the master password once for a protected item. In the edit form the
password, TOTP, the note and every Text or Hidden field value stays masked
until Ctrl+R. Ctrl+S sends only what changed; a changed password, and a
changed or removed hidden field, go to the password history. Cards, identities,
SSH keys, read-only items and items whose password is hidden from you are
refused, and so is a protected item changed elsewhere since the last sync,
until you sync (Ctrl+S). If the item changed on the server, the save fails:
discard the form (Esc twice) and press F2 again.

### Editing keys

These work in the search box and in the text rows of the item forms.

| Keys | Action |
| -- | -- |
| Left, Right | one character left, right |
| Alt+Left, Alt+Right, Alt+B, Alt+F, Ctrl+Left, Ctrl+Right | one word left, right |
| Ctrl+A, Ctrl+E | start, end of the line (Cmd+Left, Cmd+Right on macOS) |
| Home, End | start, end of the line (form only; in the list they move) |
| Backspace | delete the character before the cursor |
| Delete | delete the character after the cursor |
| Alt+Backspace, Ctrl+Backspace, Ctrl+H, Ctrl+W | delete the word before the cursor |
| Alt+D, Ctrl+Delete, Alt+Delete | delete the word after the cursor |
| Ctrl+U | delete to the start of the line (Cmd+Backspace on macOS) |
| Ctrl+K | delete to the end of the line |

Ctrl+U used to copy the username; that is Ctrl+Y now. Each line of a
masked row (a password, a note) counts as one word. Long form rows wrap at the edge of the
box, by character.

Terminal setup. Terminal.app needs "Use Option as Meta key" for the Alt keys.
In iTerm2, pick the "Natural Text Editing" key preset for the Cmd keys. In
kitty, add `map cmd+left send_text all \x01`, `map cmd+right send_text all
\x05` and `map cmd+backspace send_text all \x15`. Ghostty sends them by
default. Ctrl+Backspace works where the terminal reports it or sends Ctrl+H;
otherwise use Ctrl+W. If your terminal's plain Backspace sends Ctrl+H, it
deletes a word; set it to send DEL (0x7f).

Ctrl+G on the password row or a Hidden field's value opens a password
generator. Up and Down pick an option, Left and Right change it (Space toggles), PgUp and PgDn change the
length by 10, Ctrl+G makes a new one, Ctrl+R shows it, Enter uses it and Esc
leaves the row alone. Password mode: length 5 to 128, A-Z, a-z, 0-9,
symbols, and avoid ambiguous (leaves out `IOl01|`). Passphrase mode: 3 to 20
words. Enter also saves the settings in `config.json` under
`password_generator` (defaults: password, 16, all classes, 5 words). `rbw
generate` and `rbw config set` do not use it, and older builds' `rbw config
set` drop it.

The mouse works too. A click picks the pane, entry, view or field under it. A
double click or a right click on an entry, view or field does what Enter does,
and the wheel moves the cursor in the pane under the pointer. A click closes
the help. In the new-item popups a click focuses a row, a second click on it
changes a choice (folder, match, field type, boolean, a generator switch) or
opens the chosen item type, a click on "add URI" or "add field" adds one, and
the wheel moves the focus. The terminal's own text selection needs Shift+drag
(Option+drag in iTerm2).

Secrets are decrypted only when you reveal or copy them. For an entry that
asks for the master password again (reprompt), you are asked once and that
entry then stays open for 60 seconds, restarted each time you use it from the
CLI or answer the prompt, and cleared on lock and sync. Revealed secrets are
hidden again when the agent locks. The same rule applies to `rbw get`, `rbw code` and
`rbw history`.

Copying works through the agent: the value never reaches the TUI process, and
the clipboard is cleared after 45 seconds if it has not changed, and when the
agent stops. The TUI steps
aside while pinentry asks for the master password. The copy keys
need the `clipboard` build feature (on by default).

*Note to users of the official Bitwarden server (at bitwarden.com)*: The
official server has a tendency to detect command line traffic as bot traffic
(see [this issue](https://github.com/bitwarden/cli/issues/383) for details). In
order to use `rbw` with the official Bitwarden server, you will need to first
run `rbw register` to register each device using `rbw` with the Bitwarden
server. This will prompt you for your personal API key which you can find using
the instructions [here](https://bitwarden.com/help/article/personal-api-key/).

### SSH Agent

`rbw-agent` includes a built-in SSH agent for signing SSH authentication
challenges directly. To use it, ensure that rbw is running (in order to make
it start handling ssh agent requests), and then point your SSH client to the
SSH agent socket:

```sh
rbw unlock
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/rbw/ssh-agent-socket"
```

On macOS, and anywhere `XDG_RUNTIME_DIR` is not set, the socket is
`${TMPDIR:-/tmp}/rbw-$(id -u)/ssh-agent-socket` instead.

If you're using a profile, the socket will be located at
`"$XDG_RUNTIME_DIR/rbw-<profile>/ssh-agent-socket"`, or
`"${TMPDIR:-/tmp}/rbw-<profile>-$(id -u)/ssh-agent-socket"` where that
variable is not set.

The agent never offers or signs with SSH keys that are in the Bitwarden
archive. It refuses all SSH keys until the vault has been synced by this
version of rbw: if `ssh` reports no identities after an upgrade, run
`rbw sync` (or `rbw login` if the session was rejected).

### 2FA support

`rbw` supports the following 2FA mechanisms :

* Email
* Authenticator App
* Yubico OTP security key (https://support.yubico.com/hc/en-us/articles/360013712639-Testing-Yubico-OTP)
* WebAuthn / FIDO2 security key (default `fido2` feature; see Installation
  for the Linux and musl build notes)

Duo security and passkeys are unsupported 2FA mechanisms.

If you use only Duo, you need to add a supported 2FA mechanism on your
bitwarden account to use rbw. It allows you to use rbw with a supported
mechanism, and use other clients with your preferred 2FA mechanism.

If your account has WebAuthn plus another supported method, `rbw login` tries
the key first. If no key answers within about 3 seconds (for example over
SSH), a "Plug in your security key" dialog appears. OK waits for the key
again. Cancel, or Cancel at the key's PIN prompt, goes on to the next method.
Any other failure ends the login with its error, including a dialog that
cannot be shown (no display) or times out. The key's relying party is
the host of `ui_url`; on Bitwarden cloud that is `vault.bitwarden.com`.

### Unlock with a security key

With `rbw config set fido2_unlock true`, `rbw login` and `rbw unlock` try a
Bitwarden passkey on a security key before the master password. `rbw login`
logs in with the passkey (no master password prompt, no 2FA); `rbw unlock`, and every
unlock the agent does by itself (for example for the SSH agent), decrypts the
vault with the key.

Requirements:

* The passkey is registered in the Bitwarden web vault with "use for
  encryption".
* The key is a USB or NFC security key. iCloud, Google and phone passkeys do
  not work.
* The account has a master password. Accounts without one (SSO trusted
  devices, key connector) are not supported.

Everything falls back to the master password:

* When the key holds passkeys for several accounts, `rbw login` uses the one
  for the configured email. Passkey login that fails, is cancelled, finds no
  matching passkey or returns no secret goes on with the
  password login and then 2FA. If the passkey login worked but the unlock did
  not, rbw asks for the master password and the login stands.
* `rbw unlock` falls back to the master password on every failure, such as no
  key, Cancel, or a key without a usable passkey. If the vault has no
  passkey with encryption, rbw prints a hint first. Several passkeys on one
  key may return no secret; that also falls back.
* Only a client hangup (Ctrl+C) stops the attempt.
* Entries with master password re-prompt still ask for the master password.

When no client is attached (SSH agent), the PIN is asked through pinentry:
enter the PIN, then touch the key.

## Related projects

* [rofi-rbw](https://github.com/fdw/rofi-rbw): A rofi frontend for Bitwarden
* [bw-ssh](https://framagit.org/Glandos/bw-ssh/): Manage SSH key passphrases in Bitwarden
* [rbw-menu](https://github.com/rbuchberger/rbw-menu): Tiny menu picker for rbw
* [ulauncher-rbw](https://0xacab.org/varac-projects/ulauncher-rbw): [Ulauncher](https://ulauncher.io/) rbw extension
* [fuzzel-rbw](https://github.com/sammhansen/fuzzel-rbw): A fuzzel frontend for Bitwarden
