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
  quit.
- Plaintext reaching the server or disk: every value is encrypted by the
  agent (`Action::Encrypt`), as `rbw add` does. No temp file.
- Losing typed input by accident: Esc on a non-empty form asks to confirm.
  A failed save keeps the form open with the error in the status line.
- Opening pinentry over the alternate screen: agent calls go through the
  existing `act`/`ask`/`suspended` helpers.

## Constraints

- Project rules: `mise run lint test deny doc` green, e2e green
  (`tests/vw`, Vaultwarden), CHANGELOG `[Unreleased]` updated, ADR 0007
  updated, `docs/backports.md` if a fork item is affected.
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

- `CiphersPostReq` gains `fields: Option<Vec<CipherField>>` and
  `secure_note: Option<CipherSecureNote>` (serialised `secureNote`, with a
  `type: 0` member as the official clients send).
- `Client::add(.., data, fields, notes, folder_id) -> Result<String>`:
  `Login` and `SecureNote` accepted, others still
  `UnsupportedEntryType`. Returns the response's `id`.
- `actions::add` passes `fields` through and returns the id. The existing
  CLI caller (`commands::add_login`) passes `&[]` and ignores the id.

### Bin (`src/bin/rbw/`)

- A `create` function (in `commands.rs` beside `add_login`, or `actions`):
  takes the form's plaintext draft, encrypts each non-empty value with
  `crate::actions::encrypt(_, None)`, posts through `rbw::actions::add`,
  stores refreshed tokens, then runs `crate::actions::sync()` (the agent's
  sync, never `commands::sync`, which could log in over the TUI). Returns
  the new id.
- Empty optional values are sent as absent, not as encrypted "".
  Boolean field values are `"true"`/`"false"`.

### TUI (`src/bin/rbw/tui/`)

- New `Backend` methods: `folders() -> Vec<(id, name)>` and
  `create(draft) -> id`. `FakeBackend` implements both for tests.
- Folder list: the decrypted folder names of the db's entries, deduplicated
  by `folder_id`, sorted by name, then "No folder". (Folders with no
  entries do not show; creating or listing empty folders is stage 4.)
- New `form.rs`: the form state (type, fields, focused row, reveal flag,
  dirty flag) and its key handling. `draw.rs` draws it as a centred popup
  over the panes; the help screen lists the form keys.
- Keys in the main view: Ctrl+N opens the type chooser (Up/Down, Enter;
  Esc closes). Keys in the form:
  - Tab / Shift+Tab: next / previous row.
  - Typing edits the focused row; Backspace deletes.
  - Enter: newline in the note row; on a list's "add" row adds an entry.
  - Ctrl+D on a URI or custom field entry removes it.
  - Left/Right on the folder row, on a URI's match type and on a custom
    field's type cycle the choices (match types: default, then
    `UriMatchType` order; field types: Text, Hidden, Boolean). On a
    Boolean value, Left/Right or Space toggles.
  - Ctrl+G on the password row fills a generated password.
  - Ctrl+R toggles reveal of masked rows.
  - Ctrl+S saves: name must be non-empty (status line error otherwise).
  - Esc cancels; if anything was typed, a second Esc within the prompt
    "discard? Esc again" discards.
  - Ctrl+C still quits the TUI (dropping the form).
- Save runs through `act` (unlocks and retries if the agent locked),
  then `reload` and selects the new id; status "created".
- `tick` drops the form's revealed state when the agent locks, as it does
  for the details pane; typed values stay (they are the user's input, not
  vault data) but are re-masked.

### Docs

- ADR 0007: a section "Create (ahead of stage 2)": what was taken from
  stage 3, that the in-TUI form is used for creation (editing stays
  `$VISUAL`), the reorder, the follow-ups (SSH key, card, identity, CLI
  flags, Linked fields, empty folders).
- README: the TUI section lists Ctrl+N if it lists keys.
- CHANGELOG `[Unreleased]`: Added.

## Left to the builder

- Exact form layout, widget choice, and module split inside `tui/`.
- How list rows (URI, custom field) are laid out and scrolled.
- Whether the draft type lives in the bin or the library (bin preferred:
  the library has no form).
- Tests: unit tests for the request JSON (`CiphersPostReq` for login with
  fields, and secure note), the draft-to-`EntryData` encryption mapping,
  and `TestBackend` flows (open, fill, save calls `create` with the
  expected draft; Esc confirm; name required; Ctrl+G fills; masked
  rendering). An e2e case in `tests/vw` creating both types if the
  harness can drive it without the TUI (call the bin's `create` path or
  the library add with fields).
