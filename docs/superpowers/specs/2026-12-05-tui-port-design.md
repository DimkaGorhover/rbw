# `rbw tui`: port of rylos's terminal vault manager — design

Date: 2026-12-05. Status: approved by owner in conversation; builder check
done; review rounds 1–3 folded in.

## Intent

The fork has no interactive interface: every task is one `rbw` command.
The owner wants a full vault manager in the terminal, so that finding,
copying, editing and organising items happens in one place, on macOS
(daily use) and Linux.

This reverses two rows of `docs/backports.md` ("rylos tui ... skipped, out of
scope"; "neumannt `rbw tui` ... skipped"). The reason: of all the forks, only
rylos has a full manager, and it is maintained (last commit 2026-12-01).

## Research summary

| Source | TUI | Notes |
| -- | -- | -- |
| rylos `enhanced` (b6b8016) | ratatui 0.29 + nucleo-matcher, ~6.8k lines in `src/bin/rbw/{tui,items,views,settings,typer,actions}.rs` | Search, copy, TOTP, edit/new/trash/favorite/archive, generator, sidebar (favorites, types, vaults, collections, folders, archive, trash), attachments, F2 settings, mouse, typing into the previous window. Needs ~8k lines of non-TUI changes: `DecryptMany`, a `tui_*` data feed in `commands.rs` (`commands.rs:3842-4162`), `src/usage.rs`, attachment upload (reqwest `multipart`), folders/trash/collections in `api.rs`/`db.rs`, biometric/polkit/PIN/soft lock. Secrets kept in plain `String`. Editing leaves the TUI for `$VISUAL` via `rbw::edit::edit`. `git merge-tree main rylos/enhanced`: 17 conflicted files. |
| rylos `tui` | same, 16 commits older | Superseded by `enhanced`. |
| neumannt `main` (9f66a78, b349bd0, 1fa3be3) | hand-rolled on rustix, ~2.3k lines | Browse/copy only, no editing, no mouse. Ideas worth taking: lazy, reprompt-aware decryption; one reprompt per batch (4f4a9b0); `wl-copy --sensitive`. |
| torreirow, deade1e | none | — |
| pschmitt, natsukagami, NanShanFish, nadzyah, lvadla | no evidence (branch names only; GitHub rate limit) | — |
| doy/rbw | no TUI issue or PR | Only the old `rbw-fzf` script. |

## Goals

- G1. `rbw tui`: full-screen vault manager with rylos's feature set minus
  the dropped parts below, on macOS and Linux.
- G2. Each feature the TUI gains also exists as a CLI command sharing the
  same library/agent code (closes ledger rows "rylos folders, trash,
  attachments" and "`DecryptMany` batch decrypt").
  *Note: creating logins and secure notes is TUI only, on purpose; see
  [the create spec](2026-12-06-tui-create-design.md).*
- G3. Shipped in five releases, each usable on its own.
- G4. Long-lived secret copies owned by the TUI are `Zeroizing` and dropped
  on hide, selection change, lock and exit (see Secrets).
- G5. End-to-end tests against a throwaway Vaultwarden.

## Non-goals

- Biometric, polkit, howdy, face unlock, PIN, soft lock, `tui_auth`,
  `auto_unlock`, `status --json`, `watch.rs`.
- rylos's agent clipboard rewrite (`dd890cb`, child-process copy). Main's
  agent clipboard (fixed `CLIPBOARD_CLEAR_AFTER`, read-back zeroize 5148c99)
  stays.
- An in-TUI edit form. Editing keeps rylos's `$VISUAL` round trip.
  *Note: creating uses an in-TUI form instead; see
  [the create spec](2026-12-06-tui-create-design.md).*
- Windows.
- Contributing upstream.

## Anti-goals

- A wholesale merge of `rylos/enhanced`: it brings protocol and agent
  changes nobody reviewed.
- Weakening main's guarantees: raw-cipher edit preserving unknown fields
  (ADR 0003), locked memory in the agent (ADR 0004), archived items hidden
  by default and never served by the SSH agent, trashed items never stored
  (ADR 0002). The TUI must not bypass any of them.
- The TUI writing secrets to disk, logs or the terminal scrollback (it runs
  in the alternate screen). Two accepted exceptions: the editor temp file of
  `rbw edit` (main's `src/edit.rs` already does this for the CLI) and
  attachments (below).

## Constraints

- Base: branch `tui`, reset to `origin/main` (1.18.0, 50f9c3e), upstream
  `origin/tui`. `rylos/enhanced` is the read-only reference.
- **Release flow (owner):** each finished stage is merged into `main`; the
  version bump and tag happen on `main`. `tui` is rebased on `main` before
  the next stage starts. One version line, so the Cargo-derived protocol
  version (`src/protocol.rs`) never collides between released builds. Dev
  builds share the released version: run `rbw stop-agent` after rebuilding.
- No CI (ADR 0005). Each stage passes `mise run lint test deny doc` locally,
  plus `tests/vw/e2e.sh`.
- New dependencies: `ratatui`, `nucleo-matcher`, `open` (stage 1, open URL);
  reqwest feature `multipart` (stage 4); whatever SSH key generation needs
  in stage 3 (check rylos first). `libc` and `tempfile` are already there.
  MSRV: measure with a pinned toolchain after adding them; raise from 1.82
  only to the measured value. Licences must pass `cargo deny`
  (`deny.toml`). Breaking upgrades follow ADR 0006.
- macOS daily use; Linux musl builds must keep compiling.
- The `clipboard` cargo feature is optional (`Cargo.toml`). Without it the
  TUI hides copy keys and says why; typing still works.
- All new HTTP calls go through main's `blocking_client()` (client
  certificate support), never a bare `reqwest::Client::new()` as rylos does.

## Approaches

1. **Staged port of rylos's TUI onto main — chosen.** Copy the UI files,
   rebuild the data layer (`tui_*` feed, agent calls) against main's
   `commands.rs`, raw-cipher edit and locked memory. Strip dropped parts.
1. Merge `rylos/enhanced` whole — rejected: 17 conflicts, pulls in
   biometric, clipboard and protocol changes we didn't choose.
1. neumannt's TUI plus our own editing — rejected: browse-only; we would
   write the editing UI ourselves (~3k lines) to reach the goal.

## Decisions

### Owner

- **Typing into the previous window** (Alt+P/U/T/A, `after_typing` =
  quit/stay/hide, hidden `type-after-exit` subcommand): Linux via rylos's
  `typer.rs` (dotool, wtype, ydotool, xdotool; hyprctl/swaymsg/niri for
  focus); macOS via a new path driving System Events through `osascript`,
  which needs Accessibility permission. Secrets reach every typer on stdin,
  never in argv (rylos's rule, `typer.rs:325`); on macOS the AppleScript is
  read from stdin. On macOS "previous window" means the app that was
  frontmost before the terminal: the TUI records it at start and activates
  it before typing. Where no typer works, the Alt keys are hidden from the
  key bar and an error explains why.
- **CLI parity** per stage (see stages).
- **Release per stage**, each with a CHANGELOG section.
- **E2E:** port the `tests/vw` Vaultwarden harness for the CLI and shared
  library paths. Keep `register.py` (creates the account; rbw cannot) and
  `bwtool.py` (independent check of every write). They need the
  `cryptography` package, so they run in a pinned Python container
  (docker or podman); no host Python packages. Drop the tmux/TUI driving,
  `screenshots.sh` and `smuggle.py` unless a kept test needs it. Use `-p`
  port mapping, not `--network host`, so it runs on macOS Docker Desktop.
  The TUI itself is covered by ratatui `TestBackend` unit tests.
- **Attachments on disk (accepted exception):** save writes to
  `attachments_dir` (default `~/Downloads`) with mode 0600; open writes to a
  private 0700 directory under the runtime dir, wiped on TUI exit and, for
  leftovers from a crash, at TUI start. On Linux that dir is tmpfs
  (`XDG_RUNTIME_DIR`); on macOS main falls back to `$TMPDIR`, which is on
  disk; the README says so. CLI `rbw attachment get` follows the save rules.
- **Secrets (G4):** the TUI's own long-lived copies (revealed password,
  notes, hidden fields, card number/code, SSH private key, edit buffers) are
  `zeroize::Zeroizing<String>` and dropped on hide (`^R` off), selection
  change, lock and exit. No mlock in the TUI process. Accepted transient,
  unwiped copies: serde_json buffers of `Response::Decrypt`, the
  `ClipboardStore` request, and ratatui buffer cells while a value is shown.
  To keep copy and TOTP from crossing into the TUI at all, the agent gets
  two actions shaped like `Decrypt` (`{cipherstring, entry_key, org_id}`,
  no db lookup, since the agent does not trust the on-disk db for reprompt,
  `state.rs:66-85`): decrypt-and-copy, and decrypt-and-compute-TOTP (only
  the code string returns: digits, or 5 characters for Steam). TOTP generation moves from
  `src/bin/rbw/commands.rs` into the library (e.g. `src/totp.rs`) first.
  Both actions go through the reprompt check.

### Builder's calls (from review)

- **Trash:** fetched on demand, as rylos does (`trashed_ciphers`,
  `rylos:src/api.rs`: re-fetch `/sync` and keep `deletedDate` items), but
  through `blocking_client()` and with the `Bitwarden-Client-Version`
  header main's sync sends, so Vaultwarden includes SSH keys. Sync keeps
  dropping trashed ciphers: no db change for trash, SSH agent unchanged.
  The trash view shows name and deleted date only, never secrets (trashed
  items are outside the agent's reprompt set); its actions are restore and
  permanent delete. `rbw rm` moves to the trash (main already does);
  `rbw trash` lists trashed items; `rbw restore` restores one;
  `rbw rm --permanent` is a new `DELETE /ciphers/{id}`, trashed or not.
  Closes ledger row "rm to trash" (`docs/backports.md`).
- **Archive view:** read from the db (main stores archived items with
  `archived_date` and `--archived` already shows them; ADR 0002), filtered
  on `is_archived()`. Hiding them elsewhere is the existing filter.
- **Favorite toggle:** main's `get_cipher` → `update_cipher` raw path, which
  already preserves `favorite`; no dedicated endpoint.
- **Favorites:** sync parses `favorite` into `db::Entry`; old dbs re-sync
  via a flag like `archive_aware` (`src/db.rs`).
- **Usage sort:** port `src/usage.rs`; `usage.json` in the data dir holds
  entry ids and counts only, written 0600. CLI `get`/`code` record usage too
  (as rylos does), so the TUI order reflects all use.
- **Reprompt:** the list decrypts only name, username, URIs and folder,
  without reprompt (as the official clients show them). Secrets (password,
  TOTP, notes, all custom field values, card number/code, identity numbers,
  SSH private key, attachment keys) are decrypted only on reveal, copy,
  type, edit or save, and every such path goes through main's
  `reprompt_decision` (`src/bin/rbw-agent/actions.rs`), including its
  sync-failed fallback. Today the agent's reprompt set (`state.rs:89-141`)
  covers only some of these; stage 1 extends it to notes and all field
  values, stage 4 to attachment keys. This tightens the CLI too, on purpose.
- **One prompt per entry, with grace (like the official clients' item
  view):** the agent maps each protected cipherstring to its entry id. One
  successful reprompt authorises that whole entry for a grace window
  (60 s, restarted on each use, cleared on lock and on sync). So:
  `rbw get` on a protected entry asks once, not once per field; live TOTP
  on a protected entry asks once on selection and keeps updating while the
  grace holds, then masks again until the next reveal or copy.
  `DecryptMany` asks at most once per protected entry in the batch (a
  prompt-on-first-hit; a `prompt: false` flag, added in stage 1, makes it
  fail instead of prompting). `rbw search` skips the notes and
  field values of protected entries (it matches them on name, username and
  URIs only) instead of prompting. This lands in stage 1 together with the
  set extension.
  This is a redesign of
  rylos's `tui_details`, not a copy.
- **Organisations:** stages 2 and 3 create items in the personal vault
  only (existing org items edit in place); choosing an
  organisation/collection for new items arrives in stage 4.

## Stages

Each stage ends with: lint/test/deny/doc green, e2e green, CHANGELOG
section, ADR/ledger rows updated, merge to `main`, version bump, tag.

1. **Browse (1.19.0).** `DecryptMany` (reconcile rylos 010d736 / neumannt
   cfe3a59 + 4f4a9b0 into one port); TOTP into the library; agent
   decrypt-and-copy and decrypt-and-TOTP actions; reprompt set extended to
   notes and all field values; `favorite` in sync/db (re-sync flag);
   `src/usage.rs`. `rbw tui`: fuzzy search
   (nucleo, `'exact ^prefix suffix$ !not`), list sorted by usage, details
   pane with masked secrets and `^R` reveal, copy password/username/TOTP/any
   field, live TOTP code, open URL (`open` crate), sync, lock, help, sidebar
   of favorites, types and folders (read-only). Archived and trashed items
   hidden. Ports the `tests/vw` harness.
1. **Manage (1.20.0).** Trash view, restore, permanent delete, favorite
   toggle, archive view and archive/unarchive, password generator popup
   (*done ahead of this stage, with the create form: see
   [the create spec](2026-12-06-tui-create-design.md)*).
   New API calls for archive/unarchive, restore and purge (favorite uses
   the raw edit path). CLI:
   `rbw trash`, `rbw restore`, `rbw rm --permanent`, favorite/archive
   commands or flags as rylos has them.
1. **Edit (1.21.0).** *(Creating logins and secure notes was done earlier,
   with an in-TUI form: see [the create spec](2026-12-06-tui-create-design.md).)*
   Edit every field of every type and create login,
   card, identity, secure note and SSH key items (with SSH key generation)
   through the `$VISUAL` round trip and main's raw-cipher edit. Main's
   `api.add` is login-only and ADR 0003 covers only password, notes and
   history, so this stage starts with ADR 0008 extending 0003 to all fields
   and types, keeping unknown fields intact. CLI: the matching `rbw add`
   type flags and `rbw edit` field flags.
1. **Organise (1.22.0).** Folders and collections in the sidebar and in
   new/edit, org/collection choice for new items; attachments
   list/save/open/add/remove (with the reprompt enforcement of b701992).
   Needs sync/db fields main lacks (attachments, collections, organisation
   names; re-sync flag), rylos's `EncryptAttachment`/`DecryptAttachment`
   agent actions, and attachment keys in the reprompt set.
   CLI: `rbw folder list|add|rename|rm`, `rbw attachment list|get|add|rm`,
   `rbw list --orgs/--collections`.
1. **Comfort (1.23.0).** Mouse (click, double/right click, wheel,
   drag-to-copy in notes), typing into the previous window (Linux + macOS),
   F2 settings screen limited to non-biometric options (lock timeout, sync
   interval, `after_typing`, `attachments_dir`), with rylos's
   `ReloadConfig` agent action so lock timeout and sync interval apply to
   the running agent.
   Click, double/right click and wheel shipped early (see the
   [mouse design](2026-12-06-tui-mouse-design.md)); drag-to-copy remains.
   Text editing keys shipped early (see
   `2026-12-07-tui-text-editing-design.md`).

## Bookkeeping

- ADR `docs/adr/0007-tui-port.md`: decision to port rylos's TUI, what is
  dropped and why, mapping rylos commit → our commit, so nothing is ported
  twice. ADR 0008 in stage 3 (all-field raw edit).
- `docs/backports.md`: flip the rylos TUI row from skipped to in progress;
  mark the neumannt TUI row superseded; close the folders/trash/attachments,
  `DecryptMany` and rm-to-trash rows when their stage lands.
- CHANGELOG `[Unreleased]` updated per stage, then cut at release.

## Left to the builder

- Exact module layout (keep rylos's file split unless it fights main).
- How the `tui_*` data feed is shaped, within the Secrets and Reprompt
  rules above.
- ratatui version (0.29 as rylos, or newer if it compiles under ADR 0006).
- Key bindings: keep rylos's unless they clash with something main has.
- Unit tests for pure logic (search parsing, item JSON building, sidebar
  filtering, usage ordering) and ratatui `TestBackend` checks of key flows.
