# Edit login and secure note items in `rbw tui`

Date: 2026-12-07. Status: implemented (branch feat/tui-edit).

## Intent

`rbw tui` can create a login or a secure note (Ctrl+N,
[spec](2026-12-06-tui-create-design.md)), but changing an existing item
means leaving the TUI for `rbw edit`, which only edits the password and the
note in `$EDITOR`. The owner wants to change any value the create form
holds, without leaving the TUI, in the same form.

## Goals

- F2 on the selected entry opens the create form, filled with the item's
  current values: name, username, password, TOTP, URIs with match types,
  folder, note, custom fields (Text, Hidden, Boolean).
- Ctrl+S saves only what changed. Nothing the form does not show is lost.
- A changed password goes to the item's password history.
- Ctrl+G opens the generator on the password row and, new, on a Hidden
  custom field's value row, in both the edit and the create form.

## Non-goals

- Cards, identities, SSH keys: F2 refuses them with a status message.
- Favorite and master-password-reprompt toggles; changing the item type;
  moving between personal vault and organization; collections.
- Deleting, archiving or restoring items.
- Editing Linked custom fields (kept untouched, not shown).
- Merging a concurrent change made elsewhere.
- Any other change to `rbw edit` (CLI) than the shared history helper,
  which makes it set `login.passwordRevisionDate` too.

## Anti-goals

- Losing data the form does not model (passkeys, attachments, Linked
  fields, `archivedDate`, `favorite`, unknown keys, a URI's or field's
  extra keys): the save edits the server's raw cipher JSON, as ADR 0003
  does for `rbw edit`.
- Silently overwriting a change made elsewhere while the form was open:
  the save sends `lastKnownRevisionDate` from the fetch made when the form
  opened, so the server rejects a stale save.
- Rewriting values the user did not touch: an unchanged value keeps its
  ciphertext byte for byte; saving an unchanged form sends nothing.
- A secret held longer than the create form holds one: the original and
  the edited values are `Zeroizing<String>`, dropped with the form on
  save, cancel, lock and quit. Known limit, as for reveal: the plaintext
  strings `decrypt_many` returns and the `Encrypt` request strings are not
  zeroized.
- Opening pinentry over the alternate screen: every prompt (unlock,
  reprompt) runs `suspended`, as copy and reveal do.

## Constraints

- Project rules: `mise run lint test deny doc` green, e2e green
  (`tests/vw`, Vaultwarden), CHANGELOG `[Unreleased]`, ADR 0007 updated,
  README updated.
- MSRV 1.89.0; no new dependencies (`sha2` and `base64` are already
  there).
- The agent protocol is unchanged: `DecryptMany` and `Encrypt` with
  `entry_key`/`org_id` exist.
- `api::Client::get_cipher` and `update_cipher` exist and are what
  `rbw edit` uses; `commands::prepare_cipher_update` sets
  `lastKnownRevisionDate` and removes `attachments`.

## Approaches

The save path was settled with the owner: the raw cipher JSON of ADR 0003
(GET on open, change only what was edited, PUT). What remains is how the
form and the JSON meet.

1. **One form, an edit mode, and a pure diff-apply (chosen).** `Form`
   gains a constructor that fills it from a `Draft` and remembers where
   each URI and field row came from. On save, a pure function
   `apply_edit(cipher, old: &Draft, new: &Draft, encrypt)` writes the
   differences into the fetched JSON. The mapping is unit-tested without
   an agent or a server, and every key, mouse and generator behaviour of
   the create form comes for free.
1. **A separate edit form.** Duplicates about a thousand lines of
   `form.rs` and its drawing. Rejected.
1. **Rebuild the `login`, `fields` and `notes` parts wholesale from the
   draft.** Simpler mapping, but re-encrypts every value, drops each URI's
   and field's extra keys and the Linked fields, and pushes no history
   correctly. Rejected: it is the data loss ADR 0003 fixed.

## Decided design

### Opening (F2)

1. F2 acts on the selected list entry from any pane, with no popup open
   and the help closed.
   No entry: nothing. A card, identity or SSH key: status "editing
   <kind>s is not supported: use the web vault".
1. Locked vault: unlock `suspended`, as the create save does; a cancelled
   unlock shows the error and opens nothing.
1. Fetch: a new `Backend::edit_open(id, prompt) -> anyhow::Result<Opened>`
   (bin: `commands::edit_open`) GETs `/ciphers/{id}`, stores refreshed
   tokens whether the GET worked or not, and decrypts every value the form
   shows in one `decrypt_many`, with the cipher's own `key` and
   `organizationId` (as `rbw edit` does). It never unlocks and never
   syncs. `Opened { cipher: serde_json::Value, draft: Draft }`.
   - Prompt: first call with `prompt: false`; when it fails with "master
     password required" (a reprompt item), call again with `prompt: true`
     `suspended`, the pattern the TUI uses for copy and reveal
     (`needs_prompt`, `decrypt_with`). The usual 60-second reprompt window
     applies. The retry fetches again; the form keeps the second fetch's
     JSON. A per-item "master password required" is the prompt case, never
     the "fails to decrypt" refusal below.
   - Stale local copy of a protected item: the agent only prompts for
     ciphertexts it saw at its last sync, so a reprompt item changed
     elsewhere since then would decrypt without pinentry. When the fetched
     `reprompt` is non-zero or the local entry is reprompt, the pure open
     check compares the fetched protected ciphertexts (`login.password`,
     `login.totp`, `notes`, every field `value`) with the local entry in
     the on-disk db that `commands::edit_open` loads (what the agent's
     last sync wrote, not the TUI's in-memory copy). It refuses on any
     difference, a missing local entry, or a fetched `reprompt` non-zero
     while the local entry is not reprompt (reprompt switched on
     elsewhere): "item changed
     on the server: Ctrl+S to sync, then F2". Nothing is decrypted before
     this check.
   - Refusals, as a status, nothing opens: a non-object response
     ("unexpected response from the server"); `type` other than 1 or 2;
     `edit` false ("read-only: you cannot edit this item"; an absent
     `edit` counts as editable, since personal items may omit it); a
     type-1 cipher whose `login` is not an object;
     `viewPassword` false ("hidden password: you cannot edit this item",
     our call: the form would show a password the server hides); any value
     that fails to decrypt (the error; a partly filled form could save
     over a value it never showed).
   - Network or HTTP errors: status with the error, nothing opens.
1. The form opens with the title "Edit login" or "Edit secure note"
   (create keeps "New ..."), filled from `draft`, focus on the name row,
   not dirty. Masked until Ctrl+R (owner's decision, matching the details
   pane, which hides the note and every field value): password, TOTP,
   note, and every Text or Hidden field value. A masked note shows one
   masked line per line. The create form keeps its own rule (password,
   TOTP, Hidden). Values are filled verbatim: a single-line row whose
   stored value holds a newline, a tab or an unprintable character keeps
   it in the buffer unless edited; only drawing cleans it. The folder list is
   `folder_choices` as for create; the item's folder is selected. If its
   id is not in the list (an offline list that lacks it), it is added
   under the list entry's folder name when the local entry has the same
   folder id, else as "(unknown folder)", keeping the id.
1. The form keeps, until it closes: the entry id, the fetched JSON, and
   the original draft.

### Values and mapping

The draft holds what the form shows:

- Field rows: Text (0), Hidden (1), Boolean (2). Fields the form does
  not show (Linked (3), a null or unknown type) are not in the draft.
- `DraftUri` and `DraftField` gain `origin: Option<usize>`: the index of
  the URI or field in the fetched JSON the row was filled from; `None`
  for a row added in the form (and for every create row). Removing a row
  removes its origin; a new row never takes one.
- A Boolean field whose stored value is not "true" shows false, as create
  shows it; its buffer keeps the stored text until toggled (create's
  rule), so an untoggled Boolean compares equal and is not rewritten.

`apply_edit(cipher: &mut Value, old: &Draft, new: &Draft, encrypt: &dyn Fn(&str) -> anyhow::Result<String>) -> anyhow::Result<bool>` returns
whether anything changed. Plaintext is compared; `encrypt` runs only for
changed values (bin: `encrypt_with_key` with the cipher's key and org).
Emptiness follows create: an empty value is JSON `null`, never an empty
ciphertext.

- `name`: trimmed; must be non-empty ("name is required"); rewritten if
  it differs from the trimmed original.
- `notes`, and for a login `login.username`, `login.password`,
  `login.totp`: rewritten if they differ.
- Password changed and the old one not null: the old ciphertext goes
  first in `passwordHistory` with `lastUsedDate` now (RFC 3339), exactly
  as `rbw edit` does. Password changed at all: `login.passwordRevisionDate`
  is set to now (owner's decision). `rbw edit`'s inline code moves into a
  shared helper both call, so `rbw edit` sets the date too.
- `folderId`: the chosen folder id or `null`, if it differs.
- Containers: a missing or null `login.uris`, `fields` or
  `passwordHistory` is created as an array when a row is written to it.
- Untouched rows survive whatever their content: a row with an origin
  whose values equal its original row is copied verbatim, even when it is
  empty (an unnamed Boolean, a field with null name and value, a URI that
  decrypts empty). Create's drop rules apply only to rows without an
  origin and to origin rows the user cleared (emptied a value or name
  that was not empty); any other changed origin row, such as a toggled
  unnamed Boolean, is rewritten in place.
- `login.uris`: rebuilt in form order. A row with an origin starts from
  the original JSON object (every key kept); if its text changed, `uri`
  is re-encrypted and `uriChecksum` recomputed (below); `match` is
  rewritten only if the row's match type differs from the original
  draft's (so a value outside the form's seven choices survives). A new row is
  `{"uri", "match", "uriChecksum"}`. Rows removed in the form are gone.
  Not rewritten at all if the list is unchanged (same origins, order,
  text and match types).
- `fields`: rebuilt the same way from the form's field rows (create's
  rules drop empty rows), each from its original object when it has an
  origin, with `type`, `name` and `value` rewritten only where they
  changed; a type change to Boolean writes "true"/"false" as create does;
  then every original field the form does not show (Linked, null or
  unknown type), in its original order. Not rewritten
  if unchanged.
- `login.uri` (the legacy single-URI key): when `login.uris` is
  rewritten, set to the first rebuilt URI's `uri` ciphertext, or null
  when none is left (our call: a stale legacy value must not point
  elsewhere; unverified what servers do with it); otherwise untouched.
- An origin out of range or used twice (only `debug-edit` input can carry
  one) is an error, not a panic.
- URI checksum: what the official clients send.
  `uriChecksum` = encrypt(base64(SHA-256(uri as UTF-8 bytes))), standard
  Base64 with padding, encrypted with the same key as the URI
  (bitwarden/sdk-internal `bitwarden-vault/src/cipher/login.rs`,
  `LoginUriView::generate_checksum`; its test vector: `https://test.com`
  gives `OWk2vQvwYD1nhLZdA+ltrpBWbDa2JmHyjUEWxRZSS8w=`). Clients decrypt
  it without dropping the URI on a mismatch today, but a stale checksum
  would fail their `is_checksum_valid`, so a changed URI always gets a
  fresh one.
- Nothing changed: `apply_edit` returns false and `update` sends no PUT.

### Saving (Ctrl+S)

1. Form not dirty: no unlock, no `update`; the form closes with "no
   changes". A dirty form whose edits cancel out still calls `update`,
   which returns `changed: false` without a PUT; the form closes with "no
   changes".
1. Name empty: as create ("name is required", focus to name).
1. Locked: unlock `suspended`; on failure the form is dropped ("vault
   locked: edit discarded: <error>"), as create does.
1. `Backend::update(id, &cipher, &old, &new) -> anyhow::Result<Updated>`
   (bin: `commands::update`): clones the JSON, `apply_edit`,
   `prepare_cipher_update`, `update_cipher`, stores tokens whatever the
   PUT did; a token store failure after a 200 is `Ok` with a warning (as
   create). `Updated { changed: bool, warning: Option<String> }`.
   Called once per Ctrl+S, never through `act` or `ask`;
   `flush_input` after it, as create.
1. `Ok` with `changed`: the form is dropped, then `sync` and `reload`;
   the edited item stays selected (by id), the query and view stay as
   they are (if the edit filtered it out, `reload`'s existing fallback applies). Status "saved", or "saved; sync failed: ..."
   (never a second PUT), plus the warning.
1. `Err`: the form stays open with its values.
   - Stale: the server's 400 whose message says the client copy is out of
     date (Vaultwarden and Bitwarden send "The client copy of this cipher
     is out of date. Resync the client and try again."), detected by a
     pure, unit-tested function. Status: "the item changed on the server:
     Esc twice, then F2 to edit the current version". This also covers a
     retry after a PUT that went through but reported an error.
   - Anything else: the error; Ctrl+S retries. A retry re-encrypts and
     re-dates history. It is safe because every save, retry included,
     is built from the JSON fetched on open, never from an already
     modified copy, so a retry carries the same content and pushes one
     history entry; after a PUT that went through, the stale check
     usually rejects it too (servers tolerate about a second of
     revision-date difference).

### Form behaviour

Same as create, with "new item" read as "edit" in messages:

- Esc on a dirty form asks "discard? Esc again"; Ctrl+C on a dirty form
  asks "quit and discard? Ctrl+C again".
- Ctrl+L, the agent locking, a failed lock poll: the form is dropped
  ("vault locked: edit discarded").
- Every edit sets dirty, as listed in the create spec.

### Generator on Hidden fields (both forms)

- Ctrl+G opens the generator on the password row (as today) and on the
  value row of a Hidden field. On other rows it does nothing.
- Enter puts the preview into the row Ctrl+G was pressed on, replacing
  it, sets dirty, and saves the generator settings as today. Esc leaves
  the row alone. A field has no history: the old value is gone once the
  edit is saved.

### Keys and help

- Main view: F2 "edit the selected item (login, secure note)". Help
  popup and README key table list it.
- Form footer: unchanged keys; the title says "Edit ...".

### E2E entry point

A debug-only subcommand beside `debug-create`, compiled only under
`cfg(debug_assertions)` and hidden: `rbw debug-edit <id>` reads the new
draft as JSON on stdin (the `DebugDraft` shape, plus `origin` per URI and
field), calls `commands::edit_open(id, false)` and `commands::update`,
then syncs. Secrets never go through argv.

### Docs

- README: F2 in the key table; a short "edit" paragraph beside the new
  item form text (what F2 refuses, conflicts, history); the generator line
  says Hidden fields too; Ctrl+C "asks first only for an unsaved new item"
  becomes "for an unsaved form".
- ADR 0007: a section "Edit (ahead of stage 2)", the status line, and the "editing
  stays `$VISUAL`" sentence; follow-ups (favorite/reprompt toggles, other
  types, Linked fields).
- ADR 0003: Consequences gains that the TUI edits through the same path,
  and the Decision's "only the password, notes and password history"
  gains `passwordRevisionDate`.
- The create spec's non-goal "Editing existing items in the TUI: editing
  stays `rbw edit`" gets a note pointing here.
- TUI strings: the help text "asks first only for an unsaved new item"
  (`draw.rs`, asserted in its tests), the form footer and title in
  `draw.rs`, and the lock message "vault locked: new item discarded" in
  `App::tick`, each read for edit as well.
- CHANGELOG `[Unreleased]`: Added (TUI edit, generator on Hidden
  fields); Changed (`rbw edit` sets `passwordRevisionDate`).

## Tests (required)

- Unit, `apply_edit`, with a fake `encrypt` that tags its input:
  unchanged draft returns false and leaves the JSON equal; each single
  value change rewrites only that key; empty value becomes null; password
  change pushes history (and none when the old one was null); folder
  change and to "No folder"; URI edit keeps extra keys and recomputes the
  checksum (the SDK vector above), URI reorder, add and remove, match-type change only; field
  edit keeps extra keys, type change, add, remove, Linked fields kept at
  the end; untoggled Boolean with stored "yes" unchanged; name trimmed
  and required; secure note ignores login rows; an unnamed Boolean and
  an empty URI kept when another row changes; a match type outside the
  seven kept; Text to Boolean normalises; `login.uri` follows the first
  URI; a bad or repeated origin errors; `passwordRevisionDate` set on a
  password change and untouched otherwise; a null `fields` or
  `login.uris` gets an array when a row is added; an untouched field
  value holding a newline is kept verbatim; a field of null or unknown
  type is kept after a rewrite; a retry built twice from the same JSON
  yields one history entry.
- Unit: the part of `edit_open`/`update` that builds the `DecryptItem`s
  and the encrypt key arguments from JSON carrying `key` and
  `organizationId` passes both through.
- Unit: the checksum function against the SDK vector; the stale-error
  classifier (Vaultwarden's 400 message, other 400s, 5xx, connect);
  `edit_open`'s refusals (type 3, `edit` false, a failed decrypt) through
  a pure part that takes the JSON and the decrypted values, including
  `viewPassword` false and an absent `edit`, and the stale-protected
  check (reprompt item, fetched password differs from the local one;
  fetched `reprompt` 1 while the local entry has none, values equal), and
  a type-1 cipher with a null `login`.
- `FakeBackend` flows: F2 opens a filled form, not dirty; F2 on a card
  refuses; F2 with nothing selected; locked vault unlocks first;
  reprompt: no-prompt try then a `suspended` retry; open errors leave no
  form; save calls `update` once with the original and edited drafts;
  a clean save closes with "no changes" and no `update` or unlock; a
  dirty save whose `update` returns `changed: false` closes with "no
  changes"; F2 on a reprompt item changed on the server refuses; F2 with
  help open does nothing; the item's folder is preselected, and an id
  missing from the list shows as "(unknown folder)"; the title reads
  "Edit login" / "Edit secure note"; the note and a Text field value are
  masked on open and shown after Ctrl+R; stale error
  keeps the form with its message; other error keeps the form; success
  syncs, reloads and keeps the selection; sync failure after save is only
  a status; Esc and Ctrl+C confirm when dirty; lock drops the form;
  Ctrl+G on a Hidden field fills that field (and in the create form);
  Ctrl+G on a Text field does nothing.
- E2E (`tests/vw/e2e.sh` `check_edit`): `bwtool.py` seeds the item as a
  favorite with one Text field, a URI and a password. A first `debug-edit`
  adds a Hidden and a Boolean field and moves it into the Work folder; the
  second edit is the checked one. Sync and check with `rbw get --full`/`--field` and `rbw history`, and that `favorite` survived. A third
  edit repeats the second and must report no changes. A reprompt item is
  refused. The stale path is covered by the unit classifier and a manual
  check; so is the reprompt prompt on open.

## Facts checked (bitwarden/clients, sdk-internal)

- `uriChecksum`: computed as above by the SDK; the web client only passes
  it through. A null checksum keeps the URI.
- PUT keys: a URI is `uri`, `match` (integer or null), `uriChecksum`; a
  field `type`, `name`, `value`, `linkedId`; a history entry `password`,
  `lastUsedDate`. The fetched JSON already has these camelCase keys.
- `edit` and `viewPassword` are top-level booleans in the cipher
  response; clients read a missing `edit` as false and a missing
  `viewPassword` as true. When the server sends false (read-only or
  hide-passwords collections) is unverified against the server.

## Left to the builder

- Module split: where `apply_edit` and the checksum live (`draft.rs` is
  the natural home), and the exact `Opened`/`Updated` shapes.
- How the form stores the id and JSON (a field on `Popup::Form` or on
  `Form`).
- Status message wording beyond the ones quoted here.
