# Create login and secure note items in `rbw tui`

Date: 2026-12-06. Status: draft.

## Intent

`rbw tui` (1.19.0, [ADR 0007](../../adr/0007-tui-port.md)) can browse, copy
and reveal, but not add anything. Creating an item means leaving the TUI for
`rbw add`, which handles logins only, without TOTP or custom fields. The
owner wants to create the two common item types, login and secure note,
without leaving the TUI. SSH keys come in a follow-up soon, so the design
must leave room for more types.

## Goals

- Ctrl+N in the TUI opens a type chooser: Login, Secure note.
- An in-TUI form per type. On save the TUI encrypts through the agent,
  posts to the server, syncs, reloads and selects the new item.
- Login: name (required); username, password, TOTP, note (optional,
  single); URIs (list, each with a match type); custom fields (list).
- Secure note: name (required), note, folder, custom fields.
- Custom fields: Text, Hidden, Boolean; each has a name and a value.
- Folder: Left/Right cycles through the existing folders plus "No folder".
- Ctrl+G in the password field fills it with a `rbw::pwgen` password: `AllChars`,
  length 16 (builder's call: `rbw generate` has no default length).

## Non-goals

- Card, identity, SSH key (SSH key is the next feature).
- Editing existing items in the TUI: editing stays `rbw edit`.
- Creating folders; choosing an organisation or collection (personal vault
  only, as the port spec says for stages 2 and 3).
- Linked custom fields.
- CLI changes: `rbw add` stays as it is. CLI flags for notes, TOTP and
  fields are a recorded follow-up.
- Stage 2 (trash, archive, favorite, the full generator popup).
- Favorite and master-password-reprompt toggles on new items.

## Anti-goals

- A secret on screen or in memory longer than needed: password, TOTP and
  hidden field values are masked until Ctrl+R, every form buffer is
  `Zeroizing<String>`, and the form is dropped on save, cancel, lock and
  quit. Known limit: plaintext copies outside the form (the `Encrypt`
  request string, `pwgen`'s `String`, old allocations of a growing
  buffer) are not zeroized; the same holds for `rbw add` today.
- Plaintext reaching the server or disk: every value is encrypted by the
  agent (`Action::Encrypt`), as `rbw add` does. No temp file.
- Losing typed input by accident: Esc on a non-empty form asks to confirm.
  A failed save keeps the form open with the error in the status line.
- Opening pinentry over the alternate screen: agent calls go through the
  existing `act`/`ask`/`suspended` helpers.

## Constraints

- Project rules: `mise run lint test deny doc` green, e2e green
  (`tests/vw`, Vaultwarden), CHANGELOG `[Unreleased]` updated, ADR 0007
  updated, `docs/backports.md` row for the rylos TUI updated.
- MSRV 1.89.0; no new dependencies (ratatui already has what a form needs).
- The agent protocol is unchanged: `Encrypt` exists.
- `api::Client::add` today rejects every type but Login
  (`Error::UnsupportedEntryType`) and `CiphersPostReq` has no `fields` and
  no `secureNote`.

## Approaches

1. **Extend the typed add path (chosen).** `api::Client::add` takes the
   existing `EntryData` plus a new `fields: &[db::Field]` argument, and
   learns `EntryData::SecureNote` (type 2, `secureNote: {type: 0}`).
   `CiphersPostReq` gets `fields` and `secure_note`. `add` returns the new
   cipher's id from the response. A bin-level `create` builds the
   encrypted `EntryData` from the form's plaintext. SSH later adds one
   match arm (`EntryData::SshKey` exists). Smallest change, reuses typed
   structs, and the CLI `add` keeps working with `fields: &[]`.
1. **Raw cipher JSON.** Build the cipher JSON in the bin and POST it with a
   new `api::create_cipher(&Value)`, mirroring the raw edit of ADR 0003.
   Any type is then free, but it bypasses the typed request and duplicates
   field naming that `api.rs` already owns. Rejected: more surface for no
   gain at two types.
1. **`$VISUAL` template.** What ADR 0007 planned. Rejected by the owner in
   favour of an in-TUI form.

## Decided design

### Library (`src/api.rs`, `src/actions.rs`)

- `CiphersPostReq` gains `fields: Option<Vec<CipherField>>` (key `fields`)
  and `secure_note: Option<SecureNotePost>` (key `secureNote`).
  `SecureNotePost` is a new serialise-only struct `{"type": 0}`, so the
  empty `CipherSecureNote` that sync deserialises stays untouched.
  `CipherField` reuses its existing serde renames, so each field goes out
  as `{"Type": 0|1|2, "Name": .., "Value": .., "LinkedId": null}`, the same
  PascalCase style `CipherLogin` already sends successfully. The e2e test
  below proves the server accepts both.
- `Client::add(.., data, fields, notes, folder_id) -> Result<Option<String>>`:
  `Login` and `SecureNote` accepted (type 1 and 2), others still
  `UnsupportedEntryType`. Returns the response's id (`id` or `Id`);
  `None` if the server sent none. The item is created either way.
- `actions::add` passes `fields` through and returns the id. The existing
  CLI caller (`commands::add_login`) passes `&[]` and ignores the id.

### Bin (`src/bin/rbw/`)

- `commands::create(draft) -> anyhow::Result<Option<String>>` beside
  `add_login`, sharing nothing that prompts: it does not call `unlock()`
  and does not call `folder_id()` (which can create folders). The draft
  carries a `folder_id` already chosen. It encrypts each value with
  `crate::actions::encrypt(_, None)`, posts through
  `rbw::actions::add`, stores refreshed tokens and returns. It does not
  sync.
- What is sent: a name trimmed of surrounding whitespace (must be
  non-empty). Other single values are sent as typed, absent when empty.
  URI rows with an empty URI are dropped. Custom field rows with an empty
  name and an empty value are dropped; a row with only one of the two is
  sent as it is (the official clients allow both). Boolean values are
  `"true"`/`"false"`. TOTP is sent as typed, not validated (the official
  clients accept free text; `rbw code` reports a bad one).

### TUI (`src/bin/rbw/tui/`)

- New `Backend` method `create(draft) -> Result<Option<String>>`, and
  the existing `sync()` is reused after it. `FakeBackend` implements
  `create`, records the drafts it got and can be told to fail sync.
- Folder list: built in `App` from its db and `entries`: distinct
  `(folder_id, decrypted name)` pairs of the listed entries (archived and
  trashed ones are not listed, so their folders do not show), sorted by
  name, then "No folder". Empty folders do not show; listing them is
  stage 4.
- New `form.rs`: the form state (type, rows, focused row, reveal flag,
  dirty flag) and its key handling. `draw.rs` draws it as a centred popup
  over the panes, clipped to the terminal; the help screen lists the
  form keys.
- Keys in the main view: Ctrl+N opens the type chooser (Up/Down, Enter;
  Esc closes). Keys in the form:
  - Tab / Shift+Tab: next / previous row.
  - Typing edits the focused row; Backspace deletes. Pasted text arrives
    as typed keys; in single-line rows a newline is ignored.
  - Enter: newline in the note row; on a list's "add" row adds an entry.
  - Ctrl+D on a URI or custom field entry removes it.
  - Left/Right on the folder row, on a URI's match type and on a custom
    field's type cycle the choices (match types: default, then
    `UriMatchType` order; field types: Text, Hidden, Boolean). On a
    Boolean value, Left/Right or Space toggles.
  - Ctrl+G on the password row replaces its content with a generated
    password, without asking (pressing it again regenerates).
  - Ctrl+R toggles reveal of masked rows.
  - Ctrl+S saves (see below). An empty or whitespace-only name: status
    "name is required", focus moves to the name row.
  - Esc: closes the form when it is not dirty; when dirty, the status
    shows "discard? Esc again" and a second Esc discards, any other key
    cancels the question.
  - Ctrl+C quits the TUI at once, dropping the form (as everywhere else in
    the TUI; Ctrl+C never asks).
  - Ctrl+L locks, like the main view, dropping the form first.
  - Every edit sets dirty: typing, Backspace, Ctrl+G, adding or removing a
    row, and changing a folder, match type, field type or Boolean value.
- Save is two steps so that nothing is posted twice:
  1. First the agent must be unlocked: if `is_locked`, unlock through
     `act` (suspended, may prompt). Then `create` is called exactly once,
     never retried. If the POST fails the form stays open with the error
     and nothing was created. If the POST succeeds but storing refreshed
     tokens fails, `create` still returns the id together with that
     error, and the TUI treats it as step 2 with the status
     "created; saving tokens failed: ...". `commands::create` must keep
     the POST result and the token-store result apart for this.
  1. Once `create` returns, the item exists: the form and its buffers are
     dropped at once. Then `sync` and `reload`; a failure there is only a
     status "created; sync failed: ..." and never posts again.
     On success the query is cleared and the view set to All, then the new
     id is selected (if the server returned one); status "created".
- Lock while the form is open: `tick` also polls `is_locked` while a form
  is open. When the agent has locked, the form and its buffers are dropped
  and the status says "vault locked: new item discarded".

### Docs

- ADR 0007: amend the "Dropped: ... the in-TUI edit form" sentence (the
  form is used for creating, editing stays `$VISUAL`) and add a section
  "Create (ahead of stage 2)": what was taken from stage 3, the reorder,
  the follow-ups (SSH key, card, identity, CLI flags, Linked fields, empty
  folders, TOTP validation).
- `docs/superpowers/specs/2026-12-05-tui-port-design.md`: a note at the
  top of stage 3 and at the dropped in-TUI form (line 47) pointing to this
  spec.
- `docs/backports.md`: the rylos TUI row notes create (login and note)
  done.
- README: "vault browser" in the TUI section becomes a vault manager line
  that mentions creating; the key table gets Ctrl+N and a short form-keys
  line.
- CHANGELOG `[Unreleased]`: Added.

## Tests (required)

- Unit: `CiphersPostReq` JSON for a login with fields and for a secure
  note (exact keys above); the draft-to-request mapping (dropped empty
  rows, trimmed name, Boolean text).
- `TestBackend`/`FakeBackend` flows: open, fill, save calls `create` with
  the expected draft; post ok + sync fails gives one `create` call and the
  "created; sync failed" status; name required; Esc confirm when dirty
  and not when clean; Ctrl+G fills and sets dirty; masked rendering; lock
  during the form drops it.
- E2E (`tests/vw`, Vaultwarden): create a login (username, password, TOTP,
  a URI with a match type, one field of each type, a folder) and a secure
  note (note, a field) through the bin's `create` path (a test-only entry
  point or a hidden debug command is the builder's call), sync, and read
  every value back with `rbw get`.

## Left to the builder

- Exact form layout, widget choice, and module split inside `tui/`.
- How list rows (URI, custom field) are laid out and scrolled.
- How the e2e drives `create` without the TUI.
