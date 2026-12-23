# 0007. Port rylos's TUI as `rbw tui`

Date: 2026-12-05. Status: accepted (stage 1 of 5 done; creating and editing logins and
secure notes done ahead of stage 2, see below).

## Context

The fork had no interactive interface. The owner wants a vault manager in the
terminal, on macOS and Linux. Of the forks, only rylos has a full one
(ratatui, about 6.8k lines) and it is maintained. neumannt's `rbw tui` is
browse-only. The design is in
[the spec](../superpowers/specs/2026-12-05-tui-port-design.md); this ADR
records what was decided and what came from where, so nothing is ported twice.

## Decision

Port rylos's TUI in five stages (browse 1.19.0, manage, edit, organise,
comfort), rebuilding its data layer on our `commands.rs`, raw-cipher edit
([ADR 0003](0003-raw-cipher-edit.md)) and locked memory
([ADR 0004](0004-page-aligned-locked-memory.md)). No wholesale merge of
`rylos/enhanced`: it conflicts in 17 files and brings protocol and agent
changes nobody reviewed.

Dropped: biometric, polkit, howdy, face unlock, PIN and soft lock,
`status --json`, rylos's agent clipboard rewrite (ours stays: 45 s auto-clear,
read-back zeroize), rylos's in-TUI edit form (not ported as such;
creating and editing logins and secure notes use our own form, see below), Windows. Not contributed upstream.

### Stage 1 (1.19.0)

- `rbw tui`: fuzzy search (nucleo; `'exact ^prefix suffix$ !not`), list
  sorted by recent use, details pane with masked secrets, reveal, copy
  password/username/TOTP/any field, live TOTP, open URL, sync, lock, help,
  sidebar of favorites, types and folders. Archived and trashed items are
  hidden. The TUI never holds a secret it does not show (except the create
  form while it is open, see below): the list decrypts name, user, URIs and
  folder only; secrets are decrypted on reveal or copy.
- Copies happen in the agent. `rbw code --clipboard`, and the TUI's copy
  keys, send the cipherstring to the agent, which decrypts, copies and
  returns nothing. TOTP generation moved into the library.
- `DecryptMany`: one agent round trip decrypts many cipherstrings, used by
  `list`, `search`, `get` and the TUI. A locked agent now makes them fail
  with an error instead of skipping every entry.
- Favorites are synced (`favorite` per entry); older dbs re-sync once.
- Usage ranking: `usage.json` in the cache dir next to the db (ids and
  scores only, mode 0600). `get`, `code` and TUI copies record it.
- E2E: a Vaultwarden harness (`mise run e2e`, docker). The clipboard check
  is opt-in (`E2E_CLIPBOARD=1`). The TUI itself is covered by ratatui
  `TestBackend` unit tests.
- New dependencies: ratatui 0.30, nucleo-matcher, open. MSRV 1.89.0, measured:
  existing dependencies (aes 0.9.4, uuid) already require it. One
  `cargo deny` skip for foldhash 0.1 ([ADR 0006](0006-dependency-updates.md)).

### Reprompt: one prompt per entry, with a grace window

A successful master password prompt now trusts the whole entry for 60 s,
restarted on each use and cleared on lock and sync. The agent maps each
protected cipherstring to its entry. Effects, on purpose also on the CLI:

- `rbw get` on a protected entry prompts once, not once per value.
- Notes, every custom field value (not only hidden ones) and the password
  history of protected entries need the master password. `rbw history` on a
  protected entry prompts.
- `rbw search` does not match notes or fields of protected entries (it still
  matches name, user, URIs, folder) and does not prompt for protected
  entries.
- `DecryptMany` asks at most once per protected entry in the batch. A cancelled
  or wrong re-prompt fails the whole `DecryptMany`, so no item looks empty. A
  vault that locks midway fails the whole `DecryptMany` too.
- A changed or removed hidden field goes to the password history as
  `name: value`, like a changed password.
- No-prompt mode: `DecryptMany`, `CopyDecrypted`, `Totp` and `CopyTotp`
  take `prompt: bool`. With `prompt: false` the agent never opens pinentry:
  an item that needs the master password fails with
  `MASTER_PASSWORD_REQUIRED` (`rbw::protocol`), and the TUI retries with
  `prompt: true` after leaving the alternate screen. A `prompt: false` read
  only checks the grace and does not restart it, so uses inside the TUI
  restart the grace only when they prompt. This is the stricter side.
- A cancelled prompt's error starts with `master password prompt cancelled: `.
- The agent still decides from the server's list of protected entries, never
  the db on disk (1.18.0).

### Upgrade

A new `rbw` cannot talk to an older running agent: run `rbw stop-agent` once
after upgrading. Dev builds share the released version, so do the same after
rebuilding.

## Map: rylos and neumannt to ours (stage 1)

| Source | Ours | What |
| -- | -- | -- |
| rylos 010d736, neumannt cfe3a59, 4f4a9b0 | 2ecc1d0, 81a9825 | `DecryptMany`, one reprompt per entry in a batch (reworked: grace window; `prompt` flag for the TUI) |
| rylos `usage.rs` | 42533ba, fa13bf2 | Usage ranking, favorites in sync |
| rylos ae376ca (part) | 3888dc0, 2a2c28e, c2279c9, a1156b3 | Data feed, search, sidebar views, app state |
| rylos affb318 (part) | 14a9337, 73f2472, 021904c | Drawing, `rbw tui` entry point |
| rylos b9aefd6 (part) | 6bec68d, faa53f6, 2bbcf0d, 12fde48, ff6f459 | Copy and TOTP in the agent, no-prompt mode, detached open |
| rylos 4a96f28 | 08285fd, bbda6ce, 731121e, 8830a2f | Mouse: click, double/right click, wheel (e2e tmux checks not taken) |
| own | fc8cb5e, 0b642a8, 3453f5a | Reprompt grace; password history and notes protected |
| own | f546bbd, 13b01a6 | TOTP into the library |
| own | d8c7f4f, 078970c | Vaultwarden e2e harness |

Still to port: the rest of stages 2 to 5 of the spec (trash, archive and
favorite actions, editing (logins and secure notes done; other types
pending), folders and attachments, drag-to-copy in notes,
typing into the previous window, settings). Mouse shipped ahead of the stage
order; see the [mouse design](../superpowers/specs/2026-12-06-tui-mouse-design.md).
Creating and editing logins and secure notes and the password generator popup
are done, see below.

## Create (ahead of stage 2)

Date: 2026-12-06. Design:
[the spec](../superpowers/specs/2026-12-06-tui-create-design.md).

The owner asked to create the two common item types without leaving the TUI.
Creating was stage 3's job, through `$VISUAL`; it was pulled forward and
changed to an in-TUI form. Stage order is otherwise unchanged.

- `rbw tui`: Ctrl+N opens a chooser (Login, Secure note), then a form. Login:
  name (required), username, password, TOTP, URIs with match types, folder,
  note, custom fields (Text, Hidden, Boolean). Secure note: name, folder, note,
  custom fields. Ctrl+S saves: the agent encrypts, the item is posted, the TUI
  syncs and selects the new item.
- The form's buffers are `Zeroizing` and dropped on save, cancel, lock and
  quit. Esc and Ctrl+C ask first on an unsaved form. Ctrl+L, the agent's lock
  timeout and a failed lock poll drop it without asking; so does a cancelled
  unlock on Ctrl+S.
- Keys typed while a save blocks are discarded once it returns, so a queued
  Ctrl+S cannot post twice.
- A save that fails with a timeout or a 5xx may have stored the item. The TUI
  syncs and compares names, then says whether the item was created, was not, or
  cannot be told, and never posts twice on its own.
- Library: `api::Client::add` takes custom fields, accepts secure notes
  (type 2) and returns the new id; `actions::add` passes them through. The
  CLI `rbw add` is unchanged. A debug-build-only subcommand drives the e2e
  test; release builds have no new command.
- The password generator popup (Ctrl+G on the password row) was pulled forward
  from stage 2: Password (5 to 128, A-Z, a-z, 0-9, symbols, avoid ambiguous,
  which drops `IOl01|`) or Passphrase (3 to 20 EFF words). Enter saves the
  settings to the `password_generator` key of `config.json`. `rbw generate`
  and `rbw config set` do not use it.
- The mouse (built ahead of this on `main`) works in the popups: they take
  every mouse event, so nothing reaches the panes behind them. A click focuses
  a row; a click on the focused row opens the chosen type, changes a choice
  (folder, match, field type, boolean) or flips a generator switch. "add URI"
  and "add field" act on one click. The wheel moves the focus.
- This breaks the port spec's CLI-parity goal on purpose: the owner chose the
  TUI only. CLI flags for notes, TOTP and custom fields are a follow-up.

Accepted:

- The folder list is fetched in a background thread when the TUI starts and
  after each list reload while unlocked, so Ctrl+N opens at once. A reload only
  marks the download as due: it starts after the key is handled (`App::tick`),
  or when the new-item or edit form asks for the folders, because the reload and
  the key's own request would otherwise spend the same one-time refresh token.
  Ctrl+N never waits for the fetch: while a download runs, or after it failed,
  the form opens at once with the last downloaded list and the status "folders:
  last downloaded list"; without one, with the folders of the listed entries and
  "folders: offline list". A failed fetch is restarted on that Ctrl+N, so the
  next one can use the downloaded list.
- Older builds ignore `password_generator`, but their `rbw config set` drops
  it.
- A token refresh that fails with a 5xx or timeout cannot be told apart from
  the post failing, so it counts as "may exist". Safe, only pessimistic.
- Vaultwarden accepts the new request keys (`fields`, `secureNote`), checked
  by e2e. The official server is unverified.
- Pasted text arrives as typed keys: no bracketed paste, and a pasted Tab
  moves focus. Text rows got a cursor later (see Text editing).

Follow-ups: SSH key (next), card, identity, CLI flags for notes, TOTP and
fields, Linked custom fields, creating empty folders, TOTP validation,
bracketed paste, `rbw generate` using the saved generator settings,
`rbw config set` for `password_generator`, and checking the official server.

Map (ours):

| Ours | What |
| -- | -- |
| 7173637 | `pwgen` generator |
| d060deb | `password_generator` config key |
| 59583a6 | API add: fields, secure note, returned id |
| a95a753 | `Draft`, `commands::create`, debug-only create command |
| 9c7505f | Backend methods: create, folders, generator settings |
| 790b308 | Form and generator state |
| fd7fdd8 | App wiring |
| 9758837 | Drawing |
| 706da64 | e2e: a login and a secure note |
| cf6053b | Final review: input flush after create, "created; reload failed" status, tests |
| 1fcccdd | Form look: stars per character, emoji labels, group rules, note indent, no background on focus; folders prefetched |
| cc2c6ef | Mouse in the chooser, form and generator |
| 4a6a087 | Icon modes (`tui_icons`: emoji, nerd, none) and ok/warn/err status; no new ADR |
| dc6df5c | Sort modes (F3, `tui_sort`) and substring search replace Stage 1's fuzzy search and recent-use order; the list also decrypts custom field names, never values; no new ADR |

## Edit (ahead of stage 2)

Date: 2026-12-07. Design:
[the spec](../superpowers/specs/2026-12-07-tui-edit-design.md).

Editing logins and secure notes in the create form, instead of `$VISUAL`.
Saving uses the server's raw cipher JSON, so fields rbw does not model survive
and a stale save is rejected through `lastKnownRevisionDate` (see
[ADR 0003](0003-raw-cipher-edit.md)).

- F2 on the selected item (any pane, no popup open) fetches it from the server
  (`GET /ciphers/{id}`), unlocks first if locked, asks for the master password
  once for a protected item, and opens the form filled in ("Edit login",
  "Edit secure note").
- Saving is raw-cipher edit ([ADR 0003](0003-raw-cipher-edit.md)): Ctrl+S
  writes only changed values into the fetched JSON with
  `lastKnownRevisionDate`. Untouched values keep their ciphertext; an
  untouched form sends nothing ("no changes"). A changed password goes into the
  password history and sets `login.passwordRevisionDate` (so does `rbw edit`
  now); a changed URI gets a fresh `uriChecksum`. Linked and unknown-type
  fields are kept but not shown. Every save starts from the JSON fetched on
  open.
- Masking: password, TOTP, the note and every Text or Hidden field value stay
  masked until Ctrl+R (the create form masks only password, TOTP and Hidden),
  since the form now holds secrets the user did not just type.
- Refused with a status: cards, identities, SSH keys; read-only items (`edit`
  false); items whose password is hidden (`viewPassword` false); items in
  Bitwarden's newer blob format ([ADR 0003](0003-raw-cipher-edit.md)); a protected
  item changed or protected elsewhere since the last sync ("item changed on
  the server: Ctrl+S to sync, then F2").
- A save rejected as stale says to press Esc twice, then F2. Other errors keep
  the form and Ctrl+S retries. Esc and Ctrl+C ask when the form is dirty;
  Ctrl+L, auto-lock and a failed lock poll discard it ("vault locked: edit
  discarded"). Ctrl+C asks first only for an unsaved form.
- Ctrl+G opens the generator on the password row and on a Hidden field's value
  row, in both forms.
- A debug-build-only `rbw debug-edit <id>` drives the e2e test; release builds
  have no new command.

Known limit: once a reprompt item's edit form is open, Ctrl+R reveals its
values without a new prompt even after the 60-second reprompt window expires
(the user authenticated to open it; locking drops the form).

Follow-ups: favorite and reprompt toggles, other item types, Linked fields.
The stale save is a manual check against bitwarden.com (e2e covers
Vaultwarden).

## Text editing (ahead of stage 5)

Date: 2026-12-07. Design:
[the spec](../superpowers/specs/2026-12-07-tui-text-editing-design.md).

The owner asked for a cursor and editing keys in the search box and the new
item form. Stage 5 (comfort) is otherwise unchanged.

- Own editor in `src/bin/rbw/tui/edit.rs`, no crate: the crates keep plain
  `String`s and leave secrets in freed memory. The buffers stay `Zeroizing`
  and grow through a fresh buffer.
- Keys follow readline and emacs: Ctrl+A, E, K, U, W, Alt+B, F, D, arrows,
  Delete and Alt+Backspace. No kitty keyboard protocol, so Cmd needs terminal
  mappings (see the README).
- Ctrl+U now deletes to the start of the line. Copy username moved to
  Ctrl+Y. This breaks the old binding on purpose.
- Ctrl+H is bound to delete word back, because some terminals send it for
  Ctrl+Backspace. Alt+Delete deletes the next word (owner's addition).
- A masked row counts as one word, so the cursor does not show where the
  secret's words break.
- Form rows wrap at the box edge by character, not at spaces, so the cursor
  position follows from the same breaking.

Out of scope: click to place the cursor, selection, undo, and Windows
terminals (not tested).
