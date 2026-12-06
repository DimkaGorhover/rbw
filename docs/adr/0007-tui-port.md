# 0007. Port rylos's TUI as `rbw tui`

Date: 2026-12-05. Status: accepted (stage 1 of 5 done).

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
read-back zeroize), the in-TUI edit form (editing stays a `$VISUAL` round
trip), Windows. Not contributed upstream.

### Stage 1 (1.19.0)

- `rbw tui`: fuzzy search (nucleo; `'exact ^prefix suffix$ !not`), list
  sorted by recent use, details pane with masked secrets, reveal, copy
  password/username/TOTP/any field, live TOTP, open URL, sync, lock, help,
  sidebar of favorites, types and folders. Archived and trashed items are
  hidden. The TUI never holds a secret it does not show: the list decrypts
  name, user, URIs and folder only; secrets are decrypted on reveal or copy.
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
- `DecryptMany` asks at most once per protected entry in the batch.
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

Still to port: stages 2 to 5 of the spec (trash, archive and favorite
actions, editing, folders and attachments, drag-to-copy in notes, typing into
the previous window, settings). Mouse shipped ahead of the stage order; see
the [mouse design](../superpowers/specs/2026-12-06-tui-mouse-design.md).
