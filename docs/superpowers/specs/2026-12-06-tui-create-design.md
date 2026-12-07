# Create login and secure note items in `rbw tui`

Date: 2026-12-06. Status: implemented (branch feat/tui-create).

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
- Login: name (required); username, password, TOTP, note, folder
  (optional, single); URIs (list, each with a match type); custom fields
  (list).
- Secure note: name (required), note, folder, custom fields.
- Custom fields: Text, Hidden, Boolean; each has a name and a value.
- Folder: Left/Right cycles through the existing folders plus "No folder".
- Ctrl+G on the password row opens a password generator popup (pulled
  forward from stage 2) with the web vault's options; its settings
  persist in `config.json`.

## Non-goals

- Card, identity, SSH key (SSH key is the next feature).
- Editing existing items in the TUI: editing stays `rbw edit` (superseded: see
  2026-12-07-tui-edit-design.md).
- Creating folders; choosing an organisation or collection (personal vault
  only, as the port spec says for stages 2 and 3).
- Linked custom fields.
- CLI changes: `rbw add` stays as it is. CLI flags for notes, TOTP and
  fields are a recorded follow-up.
- The rest of stage 2 (trash, archive, favorite).
- The CLI's `rbw generate` using the saved generator settings, and
  `rbw config set` for them (follow-ups).
- Minimum-count options (minimum digits, minimum symbols) and passphrase
  separator, capitalisation or number options.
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
- Losing typed input by accident: Esc on a dirty form asks to confirm.
  A failed save keeps the form open with the error in the status line.
  Ctrl+C on a dirty form asks too. Accepted losses, documented in the
  README: Ctrl+L and the agent's lock timeout discard an unsaved form
  without asking (a long note can outlive the lock timeout, since the
  form itself makes no agent calls; the stale-db reload and the live TOTP
  refresh of the main view keep running and may restart the agent's
  timer, which only delays the loss), and so does a failed lock poll, since
  `is_locked` counts any agent socket error as locked.
- Opening pinentry over the alternate screen: `create` runs unsuspended
  and never prompts (`Encrypt` does not open pinentry and `create` does not
  call `unlock()`); only the unlock before it runs `suspended`.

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
  PascalCase style `CipherLogin` already sends. The e2e test shows
  Vaultwarden accepts both; the official server is unverified (an ADR
  follow-up).
- `Client::add(.., data, fields, notes, folder_id) -> Result<Option<String>>`:
  `Login` and `SecureNote` accepted (type 1 and 2), others still
  `UnsupportedEntryType`. Returns the response's id (`id` or `Id`);
  `None` if the server sent none. After a 200, any failure to read or
  parse the body is `Ok(None)`, never `Err`: the item is created either
  way.
- `actions::add` passes `fields` through and returns the id. The existing
  CLI caller (`commands::add_login`) passes `&[]` and ignores the id.

### Bin (`src/bin/rbw/`)

- `Draft`: the plaintext item, built from the form, owning
  `Zeroizing<String>` buffers. `create` borrows it (`&Draft`), so on
  `Err` the form keeps its input; the form and its draft are dropped only
  on `Ok`, cancel, lock or quit. (`FakeBackend` records a clone: test
  only.)
- `commands::create(&Draft) -> anyhow::Result<Created>`, with
  `Created { id: Option<String>, warning: Option<String> }`.
  `Err` means nothing was created; `Ok` means the server accepted the
  item. It sits beside `add_login` but shares nothing that prompts: it does
  not call `unlock()` and does not call `folder_id()` (which can create
  folders). The draft carries a `folder_id` already chosen. It encrypts
  each value with `crate::actions::encrypt(_, None)`, posts through
  `rbw::actions::add` and stores refreshed tokens. It does not sync.
  Tokens are stored whether the POST succeeded or failed; a store failure
  never turns `Ok` into `Err` (unlike `add_login`'s `store_tokens(..)?; res?`), and when both fail the POST error wins.
  - Failure before the POST (encryption), a connect error
    (`reqwest::Error::is_connect()`), or an HTTP 4xx status: plain `Err`,
    nothing was created.
  - Any other HTTP status (5xx: a proxy's 502/504 can follow a create;
    a non-200 2xx or 3xx means the item likely exists) or any other
    transport error (timeout, body error after the request was sent):
    `Err` marked ambiguous (a distinct error type or variant the TUI can
    test for); the item may exist.
  - The classification is a pure function of the error, unit-tested.
    A token refresh that fails with a 5xx or timeout cannot be told
    apart from the POST's own error, so it is classified "may exist" too
    (safe, only pessimistic; noted in the ADR).
  - POST accepted but storing tokens fails: `Ok` with `warning`
    "saving tokens failed: ...".
- What is sent: a name trimmed of surrounding whitespace (must be
  non-empty). Other single values are sent as typed, absent when empty.
  URI rows with an empty URI are dropped. Custom field rows with an empty
  name are dropped when their value is empty or the type is Boolean; a
  row with only a name, or with only a value, is sent with the empty part
  as `None` (JSON `null`), as the official clients allow and as rbw's
  readers already handle. Boolean values are `"true"`/`"false"`.
  TOTP is sent as typed, not validated (the official clients accept free
  text; `rbw code` reports a bad one).
- E2E entry point: a subcommand compiled only under
  `cfg(debug_assertions)`, hidden from help in debug builds and absent
  from release builds (so the CLI is unchanged). It reads JSON from stdin
  into a debug-only plain struct, converts it to a `Draft`, calls
  `commands::create`, then syncs. (`zeroize` has no `serde` feature here;
  no feature is added.)

### TUI (`src/bin/rbw/tui/`)

- New `Backend` method `create(&Draft) -> anyhow::Result<Created>`; the
  existing `sync()` runs after it. `FakeBackend` implements `create`,
  records the drafts it gets, and can be told to fail `create`, return a
  warning, or fail `sync`.
- Folder list: a new `Backend::folders() -> anyhow::Result<Vec<(id, name)>>` calls the existing `rbw::actions::list_folders` (every folder,
  empty ones too) and decrypts the names with one `decrypt_many`
  (`prompt: false`: folder names are not protected). It loads the db and
  stores refreshed tokens whether the list call succeeded or failed (a
  rotated refresh token must not be lost); a store failure only triggers
  the fallback list. It calls neither `unlock()` nor `folder_id()`. Run
  when Ctrl+N opens the chooser; the call blocks the TUI (up to the
  client's timeouts on a dead network: accepted, noted in the ADR). If it fails, the list falls back to the distinct
  `folder_id`s of the listed entries (from `self.db`, joined by entry id,
  since `ListEntry` has only the name) and the status says "folders:
  offline list". Sorted by name, then "No folder"; the form opens on "No folder"; one row per id, so two
  folders with the same name both show (accepted). The list is
  snapshotted when the form opens, and the form holds the chosen
  `folder_id`, so a background reload does not change it.
- Rows, in order:
  - Login: Name, Username, Password, TOTP, URIs (each: URI, match type;
    then "add URI"), Folder, Note, Custom fields (each: type, name, value;
    then "add field").
  - Secure note: Name, Folder, Note, Custom fields.
    - Changing a field's type keeps its typed value untouched. A Boolean
      shows `true` if the value is "true", else `false`; the buffer is
      rewritten to "true"/"false" only when the Boolean is toggled, and a
      Boolean row's value is sent as its shown state.
- New `form.rs`: the form state (type, rows, focused row, reveal flag,
  dirty flag, pending discard) and its key handling. `draw.rs` draws it as
  a centred popup over the panes, clipped to the terminal, with a footer
  of its keys. The focused row is always visible: the form scrolls when
  the note or the lists outgrow the popup. F1 is not active while the chooser or the form is open
  (the footer replaces it); the main help lists Ctrl+N.
- Keys in the main view: Ctrl+N opens the type chooser (Up/Down, Enter;
  Esc closes). The chooser holds no input: Ctrl+C quits at once and
  Ctrl+L locks as in the main view; it does not count as an open form for
  the lock poll. Keys in the form:
  - Tab / Shift+Tab: next / previous row.
  - Text rows are append-only: typing adds at the end, Backspace removes
    the last character (no cursor movement). Pasted text arrives as typed
    keys: a newline is a newline in the note and ignored elsewhere; a
    pasted Tab moves focus (known limit: no bracketed paste).
  - Enter: newline in the note row; on an "add" row adds an entry.
  - Ctrl+D on a URI or custom field entry removes it.
  - Left/Right on the folder row, on a URI's match type and on a custom
    field's type cycle the choices (match types: default, then
    `UriMatchType` order; field types: Text, Hidden, Boolean). On a
    Boolean value, Left/Right or Space toggles.
  - Ctrl+G on the password row opens the generator popup (below).
  - Ctrl+R toggles reveal of masked rows.
  - Ctrl+S saves (see below). An empty or whitespace-only name: status
    "name is required", focus moves to the name row.
  - Esc: closes the form when it is not dirty; when dirty, the status
    shows "discard? Esc again" and a second Esc discards; any other key
    cancels the question and acts as usual.
  - Ctrl+C: quits at once when the form is not dirty; when dirty, the
    status shows "quit and discard? Ctrl+C again" and a second Ctrl+C
    quits; any other key cancels the question and acts as usual. The
    same applies with the generator popup open over a dirty form. Help
    and README say Ctrl+C asks only for an unsaved new item.
  - Ctrl+L drops the form, then locks like the main view. If locking
    fails the TUI stays open as today, the form already gone.
  - Every edit sets dirty: typing, Backspace, accepting a generated
    password, adding or removing a
    row, and changing a folder, match type, field type or Boolean value.
- Generator popup (Ctrl+G on the password row), drawn over the form:
  - Mode: Password or Passphrase.
  - Password: length 5 to 128; toggles A-Z, a-z, 0-9, symbols, and
    "avoid ambiguous" (drops `0O1lI|` and similar: the builder fixes the
    set and documents it). At least one class stays on: turning off the
    last one is refused with a status message. Every enabled class
    appears at least once in the result (pick one from each, fill the
    rest from the union, shuffle). Length below the number of enabled
    classes is not possible since 5 > 4.
  - Passphrase: 3 to 20 words from the EFF long list, space-separated
    (the existing diceware).
    - Only the rows of the current mode are shown (Password: length and
      the five toggles; Passphrase: word count).
  - Keys: Up/Down move between options; Left/Right change the focused
    option (mode, length or word count by 1, toggles), clamped at the
    bounds; PageUp/PageDown change the password length by 10, clamped; Space toggles; Ctrl+G regenerates; Ctrl+R reveals the preview
    (masked by default, like the password row); Enter puts the preview in
    the password row (replacing it) and closes; Esc closes without
    changing anything.
    - The popup generates a preview when it opens; every option change
      regenerates it. The preview is a
      `Zeroizing<String>`, dropped on close.
  - Library: a new `rbw::pwgen::generate(&Options) -> Zeroizing<String>`
    beside `pwgen`, with `Options { mode, length, upper, lower, digits, symbols, avoid_ambiguous, words }`, serde for the config; `pwgen` and
    the CLI stay as they are. Uses the existing `rand` (`OsRng`-backed
    `rand::rng()`). `Options::normalized()` clamps length to 5-128 and
    words to 3-20 and turns all four classes back on if none is; it runs
    when the options are loaded from config and again inside `generate`,
    so a hand-edited config never yields a short or empty password or a
    panic.
  - Persistence: `Config` gains `password_generator: Option<pwgen::Options>` (`#[serde(default, skip_serializing_if = "Option::is_none")]`, so
    `rbw config show` is unchanged until the popup saves), with a lenient
    deserialiser: a value that does not parse becomes `None` (defaults),
    so a bad key never breaks `Config::load` for the CLI or the agent.
    `Options` is `#[serde(default)]`, so missing fields take defaults and
    an older config survives a new field. Defaults when absent:
    Password, 16, all four classes on, avoid ambiguous off, 5 words.
    Enter reloads the config from disk, sets the key and saves (atomic,
    through the existing `Config::save`), so a concurrent `rbw config set`
    is not undone; if that load fails nothing is written (never
    `unwrap_or_else(Config::new)`, which would wipe email and URLs).
    Esc saves nothing. A failed load or save is a status message; the
    password is still filled. The popup opens with the saved settings.
    Saving goes through a `Backend` method so tests can see it. Older `rbw` builds ignore the key when
    loading, but their `rbw config set` drops it (accepted, noted in the
    ADR). The agent does not read it, so no agent restart.
  - Lock or Ctrl+L with the popup open drops it with the form.
- Save, so that nothing is posted twice:
  1. If `is_locked`, unlock with `suspended(b, &|| b.unlock())`; on
     failure the form is dropped like any lock ("vault locked: new item
     discarded: <error>"), since the vault is still locked and the lock
     poll would drop it anyway. `create` never goes
     through `act` or `ask` (both re-run their closure), and is called
     exactly once per Ctrl+S.
  1. `create` returns `Err`: the form stays open, buffers kept, error in
     the status line. If the error is ambiguous, the TUI runs `sync` and
     `reload` itself and keeps the form open. Before `create`, the TUI
     snapshots the ids of entries whose list name equals the draft's
     trimmed name passed through `feed::one_line` (the list's own
     sanitising, so bidi controls compare equal); afterwards "exists"
     means an entry with that name whose id is not in the
     snapshot (duplicate names are legal). Three outcomes:
     - sync and reload ok, new id found: "save failed, but X was created:
       Esc twice to discard this form";
     - sync and reload ok, none found: "save failed; X was not created:
       Ctrl+S to retry";
     - sync or reload failed: "save failed and sync failed: cannot tell
       whether X was created; retrying may duplicate it".
  1. `create` returns `Ok`: the item exists. The form and its buffers are
     dropped at once. Then `sync` and `reload`; a failure there is only a
     status "created; sync failed: ..." and never posts again. The status
     also carries `warning` when there is one. On success the query is
     cleared and the view set to All, then the new id is selected (if the
     server returned one); status "created".
- Lock while the form is open: `tick` also polls `is_locked` while a form
  is open. When the agent has locked, the form and its buffers are dropped
  and the status says "vault locked: new item discarded".

### Docs

- ADR 0007: amend the status line, the Stage 1 sentence "The TUI never
  holds a secret it does not show" (except the create form while it is
  open), the "Dropped: ... the in-TUI edit
  form" sentence (the form is used for creating; editing stays
  `$VISUAL`) and the "Still to port" paragraph. Add a section "Create
  (ahead of stage 2)": what was taken from stage 3, the reorder, that
  this breaks the port spec's CLI-parity goal on purpose (the owner chose
  TUI only), the generator popup pulled forward from stage 2 with its
  config key, Ctrl+C asking on a dirty form, and the follow-ups (SSH
  key, card, identity, CLI flags, Linked fields, empty folders, TOTP
  validation, bracketed paste, the official server accepting the new
  request keys).
- `docs/superpowers/specs/2026-12-05-tui-port-design.md`: a note at the
  CLI-parity goal, at the dropped in-TUI form, at stage 2's generator
  popup and at stage 3's create text, each pointing to this spec.
- `docs/backports.md`: the rylos TUI row notes create (login and note)
  done.
- README: "vault browser" in the TUI section becomes a vault manager line
  that mentions creating; the key table gets Ctrl+N and a short form-keys
  line; one sentence that Ctrl+C, Ctrl+L and auto-lock discard an unsaved
  form (and that Ctrl+C asks first); the generator popup keys and the
  `password_generator` config key.
- CHANGELOG `[Unreleased]`: Added.

## Tests (required)

- Unit, library: `pwgen::generate` length, classes (each enabled class
  present, disabled ones absent, avoid-ambiguous excludes its set) and
  passphrase word count; `Options` serde round trip and the defaults
  when the config has no key; `Options::normalized` for length 2 and
  5000, words 0, all classes off; a partial `password_generator` and an
  unparsable one both load (defaults); `config show` output unchanged when the
  key is absent; `CiphersPostReq` JSON for a login with fields and for a
  secure note (exact keys above); `Client::add` id parsing (`id`, `Id`,
  absent, unparsable body after 200); Card, Identity and SshKey still
  `UnsupportedEntryType`.
- Unit, bin: `create`'s error classification (connect, 4xx, 5xx,
  timeout, token-store failure staying `Ok` with a warning); the
  draft-to-request mapping (dropped empty rows, Boolean
  rows, trimmed name, Boolean text).
- `TestBackend`/`FakeBackend` flows:
  - open, fill, save calls `create` once with the expected draft,
    including the chosen `folder_id` for a login;
  - `create` fails: the form stays with its values;
  - `create` ok with a warning, and ok with sync failing: one `create`
    call, form closed, status as above;
  - success clears the query, sets view All and selects the new id;
  - name required; Esc confirm when dirty and not when clean;
  - generator: Enter fills the password row and sets dirty, Esc leaves
    it untouched; option changes regenerate; the last class cannot be
    turned off; Enter saves the settings (through a `Backend` method, so
    `FakeBackend` records it) and Esc does not;
  - Ctrl+C on a dirty form asks, a second Ctrl+C quits, another key
    cancels; Ctrl+C on a clean form quits at once; the same with the
    generator popup open over a dirty form; Ctrl+C and Ctrl+L in the type
    chooser;
  - the popup opens with the saved settings; a failed settings load or
    save still fills the password and shows a status; the save path
    re-reads the config;
    - ambiguous create: each of the three outcomes, including sync
      failing and a same-name item that already existed;
  - the generator popup has a preview on open; the folder row opens on
    "No folder";
  - Ctrl+R toggles; masked rendering;
  - Ctrl+D removes a row; field type change keeps the value;
  - Ctrl+L and lock during the form (and with the popup open) drop it;
  - Ctrl+S while locked: unlock ok then one `create`; unlock fails and the
    form is dropped (driven through `handle_key` then `tick`);
  - ambiguous `create` error: sync and reload run, form kept;
  - type chooser: Enter opens the chosen form, Esc closes;
  - a secure note carries its `folder_id`; URI match-type cycling reaches
    the draft; a pasted newline is ignored outside the note;
  - folder list from `folders()`, the fallback on its error, and the
    snapshot surviving a reload;
  - a small terminal keeps the focused row visible.
- E2E (`tests/vw`, Vaultwarden), through the debug-only subcommand
  (its JSON names the folder's id; the test creates the folder with
  `rbw add --folder` first and reads its id from the db file with `jq`
  through the harness's `db_file()`) with
  the draft on stdin (secrets never in argv, as the harness requires):
  create a login (username, password, TOTP, a URI with a match type, one
  field of each type, a folder) and a secure note (note, a field, a folder), sync,
  and read every value back with `rbw get`.

## Left to the builder

- Exact form layout, widget choice, and module split inside `tui/`.
- How list rows (URI, custom field) are laid out and scrolled.
- The debug subcommand's name and JSON shape.
