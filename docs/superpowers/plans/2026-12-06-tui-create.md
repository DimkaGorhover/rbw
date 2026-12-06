# Create login and secure note items in `rbw tui` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ctrl+N in `rbw tui` creates a login or secure note through an in-TUI form, with a password generator popup whose settings persist in `config.json`.

**Architecture:** Library first: a configurable generator in `pwgen.rs`, a lenient config key, and `api::Client::add` extended for custom fields, secure notes and returning the new id. Then a bin-level `Draft` → encrypted request mapping with `commands::create`, and a debug-only subcommand for e2e. Then pure TUI state (`form.rs`, `generator.rs`) driven by `App`, drawn by `draw.rs`.

**Tech Stack:** Rust, ratatui 0.30 (`ratatui::crossterm` events), rand 0.10, zeroize, serde/serde_json, Vaultwarden e2e (`tests/vw/e2e.sh`).

**Spec:** `docs/superpowers/specs/2026-12-06-tui-create-design.md` — read it first; it holds every status text, key and edge case. This plan names files, types and tests; where a step says "as the spec says", the spec's wording is exact.

## Global Constraints

- Read `docs/superpowers/specs/2026-12-06-tui-create-design.md` before starting any task; it holds every status text, key and edge case, and its wording is exact. Where a task says "as the spec says", that file is meant.

- Never touch the user's real rbw profile or agent: no `rbw stop-agent`, `rbw tui` or other live commands outside `tests/vw/e2e.sh`'s isolated `rbw()` wrapper.

- Work in the worktree `/Users/dhorkhover/dev/oss/github.com/DimkaGorhover/rbw/.worktrees/feat-tui-create`, branch `feat/tui-create`. One commit per task, Conventional Commits (`feat(pwgen): …`, `feat(api): …`, `feat(tui): …`, `test(e2e): …`, `docs: …`), ending with the line `Claude-Session: https://claude.ai/code/session_017tRg7FNaMvDeoQtvJGp5jD`.

- Every task ends green on `mise run lint ::: test` (the `:::` matters). The last two tasks also run `mise run deny ::: doc` and `mise run e2e`. Code a later task calls may carry `#[allow(dead_code)] // used by Task N`; that task removes it.

- No new dependencies and no new crate features (`zeroize` stays without `serde`). MSRV 1.89.0.

- Agent protocol unchanged. CLI unchanged in release builds.

- Every form buffer and generated password is `zeroize::Zeroizing<String>`. No secret in argv, logs or the main screen.

- Text the user typed or pasted goes through `crate::commands::strip_unprintable` before drawing (single-line rows also map `\n`/`\t` to space, like `feed::one_line`).

- `commands::create` never calls `unlock()`, `folder_id()` or `sync`. In the TUI, `create` is never run through `App::act` or `ask`.

- Pre-commit runs mdformat on Markdown: if a commit fails because a hook reformatted, `git add` and commit again.

## Review Focus

1. **Pasted escape sequences in a form row** (ESC, bidi controls) — drawn neutralised, sent to the server as typed. Test: Task 8 `test_form_draws_control_chars_neutralised`.
1. **A save that times out after the server stored the item** — no duplicate on the next Ctrl+S without the user being told. Tests: Task 4 `test_may_exist_classification`, Task 7 `test_ambiguous_create_outcomes`.
1. **A hand-edited `password_generator`** (wrong types, out of range, all classes off) — every `rbw` command still loads its config; the popup still produces a full-length password. Tests: Task 1 `test_normalized_bounds`, Task 2 `test_bad_generator_key_loads`.
1. **The vault locks while a dirty form is open** — form and buffers dropped, status says so, nothing posted. Test: Task 7 `test_lock_during_form_drops_it`.
1. **A tiny terminal with a long note and many fields** — no panic, focused row visible. Test: Task 8 `test_form_small_terminal_shows_focus`.

______________________________________________________________________

### Task 1: Configurable password generator in the library

**Files:**

- Modify: `src/pwgen.rs`

**Interfaces:**

- Produces (all in `rbw::pwgen`):

  - `#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Default)] #[serde(rename_all = "snake_case")] pub enum Mode { #[default] Password, Passphrase }`
  - `#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)] #[serde(default)] pub struct Options { pub mode: Mode, pub length: usize, pub upper: bool, pub lower: bool, pub digits: bool, pub symbols: bool, pub avoid_ambiguous: bool, pub words: usize }`, `Default` = Password, 16, all four classes true, avoid_ambiguous false, 5 words.
  - `pub const LENGTH: std::ops::RangeInclusive<usize> = 5..=128;` `pub const WORDS: std::ops::RangeInclusive<usize> = 3..=20;` `pub const AMBIGUOUS: &[u8] = b"IOl01|";`
  - `impl Options { pub fn normalized(self) -> Self }` — clamps `length` to `LENGTH`, `words` to `WORDS`; all four classes false → all four true.
  - `pub fn generate(opts: &Options) -> zeroize::Zeroizing<String>` — normalises first. Password: one char from each enabled class (minus `AMBIGUOUS` when set), the rest from their union, then shuffle. Passphrase: the existing `diceware` with `words` words. `pwgen` and `Type` unchanged.

- [ ] **Step 1: Write failing tests** in `src/pwgen.rs`'s test module:

  - `test_generate_length_and_classes`: for `length` 5, 16, 128 with all classes, `len() == length` and it contains an upper, a lower, a digit and a symbol; with only `digits`, every char is in `NUMBERS`; with `upper`+`symbols` only, no lowercase and no digit.
  - `test_generate_avoid_ambiguous`: 200 runs at length 128, all classes, `avoid_ambiguous: true` → no byte of `AMBIGUOUS` appears.
  - `test_generate_passphrase`: `mode: Passphrase, words: 7` → `split(' ').count() == 7`.
  - `test_normalized_bounds`: length 2 → 5; length 5000 → 128; words 0 → 3; words 99 → 20; all classes false → all true; a valid `Options::default()` is unchanged.
  - `test_options_serde`: `Options::default()` round-trips through `serde_json`; `serde_json::from_str::<Options>(r#"{"length":20}"#)` gives the default with length 20.

- [ ] **Step 2: Run** `cargo test --lib pwgen` — expect compile errors (no `Options`).

- [ ] **Step 3: Implement** the items above. Use `rand::rng()` and rand 0.10's `seq` traits (`IndexedRandom::choose`, `SliceRandom::shuffle`).

- [ ] **Step 4: Run** `cargo test --lib pwgen` — PASS; then `mise run lint ::: test` — green.

- [ ] **Step 5: Commit** `feat(pwgen): configurable generator with character classes`.

### Task 2: `password_generator` config key

**Files:**

- Modify: `src/config.rs`

**Interfaces:**

- Consumes: `rbw::pwgen::Options` (Task 1).

- Produces: `Config.password_generator: Option<crate::pwgen::Options>` with `#[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient_generator")]`; `Default` sets `None`. `fn lenient_generator<'de, D>(d: D) -> Result<Option<Options>, D::Error>` deserialises a `serde_json::Value` and returns `serde_json::from_value::<Options>(v).ok().map(Options::normalized)` (`null` → `None`).

- [ ] **Step 1: Write failing tests** (new `#[cfg(test)] mod tests` in `src/config.rs`):

  - `test_generator_key_absent`: `serde_json::from_str::<Config>(r#"{"email":"a@b"}"#)` → `password_generator == None`; `serde_json::to_value(&cfg)` has no `password_generator` key.
  - `test_generator_key_partial`: `{"email":"a@b","password_generator":{"length":30}}` → `Some(Options { length: 30, ..Default::default() })`.
  - `test_bad_generator_key_loads`: `"password_generator": "junk"`, `{"mode":"nope"}` and `{"length":"x"}` each parse to a `Config` with `None` and email kept; `{"length":2}` gives length 5.

- [ ] **Step 2: Run** `cargo test --lib config` — FAIL.

- [ ] **Step 3: Implement** the field and `lenient_generator`.

- [ ] **Step 4: Run** `mise run lint ::: test` — green.

- [ ] **Step 5: Commit** `feat(config): password_generator key, ignored when unparsable`.

### Task 3: API add with custom fields, secure notes and the new id

**Files:**

- Modify: `src/api.rs` (`CiphersPostReq` ~761, `Client::add` ~1196), `src/actions.rs:172-195`, `src/bin/rbw/commands.rs:1563-1575` (`add_login`)

**Interfaces:**

- Produces:

  - `struct SecureNotePost { #[serde(rename = "type")] ty: u8 }` (Serialize only), always `ty: 0`.
  - `CiphersPostReq` gains `fields: Option<Vec<CipherField>>` (serialised `fields`, `skip_serializing_if = "Option::is_none"`) and `secure_note: Option<SecureNotePost>` (serialised `secureNote`, same skip).
  - `fn add_request(name: &str, data: &crate::db::EntryData, fields: &[crate::db::Field], notes: Option<&str>, folder_id: Option<&str>, encrypted_for: Option<String>) -> Result<CiphersPostReq>` — Login → `ty: 1, login: Some(..)`; SecureNote → `ty: 2, secure_note: Some(SecureNotePost { ty: 0 })`; anything else `Err(Error::UnsupportedEntryType)`. Empty `fields` → `None`. Each `db::Field` maps to `CipherField { ty, name, value, linked_id: None }`.
  - `fn added_id(body: &str) -> Option<String>` — `id` or `Id` string member of a JSON object; anything else `None`.
  - `pub fn add(&self, access_token: &str, name: &str, data: &crate::db::EntryData, fields: &[crate::db::Field], notes: Option<&str>, folder_id: Option<&str>) -> Result<Option<String>>` — on 200 reads the body with `res.text()`; a read failure is `Ok(None)`; else `Ok(added_id(&body))`. Other statuses unchanged.
  - `rbw::actions::add(access_token, refresh_token, name, data, fields: &[crate::db::Field], notes, folder_id) -> (Option<RefreshedTokens>, Result<Option<String>>)`.
  - `add_login` passes `&[]` and ignores the id (`res?;`).

- [ ] **Step 1: Write failing tests** in `src/api.rs`'s test module:

  - `test_add_request_login_with_fields`: `serde_json::to_value(add_request(..))` for a Login with one Text and one Boolean `db::Field` has `"type": 1`, `"login"` present, `"fields": [{"Type":0,"Name":..,"Value":..,"LinkedId":null}, {"Type":2,..}]`, and no `secureNote` key.
  - `test_add_request_secure_note`: SecureNote, no fields → `"type": 2`, `"secureNote": {"type": 0}`, no `fields` key, `"login": null`.
  - `test_add_request_unsupported`: Card, Identity and SshKey → `Err(Error::UnsupportedEntryType)` (match on the variant).
  - `test_added_id`: `{"id":"x"}` → `Some("x")`; `{"Id":"y"}` → `Some("y")`; `{}`, `""`, `"not json"`, `[1]` → `None`.

- [ ] **Step 2: Run** `cargo test --lib api` — FAIL.

- [ ] **Step 3: Implement**; `Client::add` builds its request through `add_request`.

- [ ] **Step 4: Run** `mise run lint ::: test` — green.

- [ ] **Step 5: Commit** `feat(api): add secure notes and custom fields, return the new id`.

### Task 4: `Draft`, `commands::create` and the debug subcommand

**Files:**

- Create: `src/bin/rbw/draft.rs` (types, mapping, classification, debug JSON)
- Modify: `src/bin/rbw/main.rs` (`mod draft;`, debug subcommand), `src/bin/rbw/commands.rs` (`pub fn create`, `pub fn folders`)

**Interfaces:**

- Consumes: `rbw::actions::add` (Task 3), `rbw::actions::list_folders`.

- Produces (in `crate::draft`):

  - `#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum DraftKind { Login, SecureNote }`
    - `#[derive(Clone)] pub struct DraftUri { pub uri: Zeroizing<String>, pub match_type: Option<rbw::api::UriMatchType> }`
    - `#[derive(Clone)] pub struct DraftField { pub ty: rbw::api::FieldType, pub name: Zeroizing<String>, pub value: Zeroizing<String> }` (only Text, Hidden, Boolean are built)
    - `#[derive(Clone)] pub struct Draft { pub kind: DraftKind, pub name: Zeroizing<String>, pub username: Zeroizing<String>, pub password: Zeroizing<String>, pub totp: Zeroizing<String>, pub notes: Zeroizing<String>, pub uris: Vec<DraftUri>, pub fields: Vec<DraftField>, pub folder_id: Option<String> }` (hand-written `Debug` showing only `kind`, the URI and field counts and `folder_id`; the row types have no `Debug`)
  - `#[derive(Debug, PartialEq, Eq)] pub struct Created { pub id: Option<String>, pub warning: Option<String> }`
  - `#[derive(Debug)] pub struct MayExist(pub String)`; `Display` = `"{0}: the item may have been created"`; `impl std::error::Error`.
  - `pub struct Encrypted { pub name: String, pub data: rbw::db::EntryData, pub fields: Vec<rbw::db::Field>, pub notes: Option<String> }`
  - `pub fn encrypt_draft(draft: &Draft, encrypt: &dyn Fn(&str) -> anyhow::Result<String>) -> anyhow::Result<Encrypted>` — the spec's "What is sent" rules exactly (trimmed name, error "name is required" if empty; empty single values `None`; URI rows with empty URI dropped; field drop rule; empty name/value part `None`; Boolean value `"true"` if the value is `"true"`, else `"false"`; `login.totp` from `totp`; SecureNote ignores username/password/totp/uris).
    - `pub fn outcome(post: rbw::error::Result<Option<String>>, store: anyhow::Result<()>) -> anyhow::Result<Created>` — the pure combination `create` returns: POST ok → `Ok(Created { id, warning: store.err().map(|e| format!("saving tokens failed: {e:#}")) })`; POST `Err(e)` with `may_exist(&e)` → `Err(anyhow::Error::new(MayExist(e.to_string())))`; other POST errors → plain `Err` (the POST error wins over a store error).
  - `pub fn may_exist(e: &rbw::error::Error) -> bool` — `Reqwest { source }` → `!source.is_connect()`; `RequestFailed { status }` / `RequestFailedWithMessage { status, .. }` → `!(400..500).contains(status)`; everything else `false`.

- Produces (in `crate::commands`):

  - `pub fn create(draft: &crate::draft::Draft) -> anyhow::Result<crate::draft::Created>` — `load_db`, `encrypt_draft` with `|s| crate::actions::encrypt(s, None)`, `rbw::actions::add`, then `store_tokens` regardless of the POST result, then `outcome(post, store)`. Known deviation (note it in the ADR, Task 10): a token refresh that fails with a 5xx or timeout after a 401 is classified `MayExist` although nothing was posted; safe, only the status is pessimistic.
  - `pub fn folders() -> anyhow::Result<Vec<(String, String)>>` — `(id, encrypted name)` from `rbw::actions::list_folders`, storing refreshed tokens whether the call succeeded or failed; list error wins over a store error, and list ok + store error is `Err` (the TUI then uses its fallback).
  - Debug subcommand (only `#[cfg(debug_assertions)]`): `Opt::DebugCreate` with `#[command(name = "debug-create", hide = true)]`, no args; reads stdin as `draft::DebugDraft` (a `#[cfg(debug_assertions)] #[derive(serde::Deserialize)]` plain struct: `kind: "login"|"note"`, `name`, `username`, `password`, `totp`, `notes` (all `String`, `#[serde(default)]`), `uris: [{uri, match: Option<u8 repr of UriMatchType>}]`, `fields: [{type: 0|1|2, name, value}]`, `folder_id: Option<String>`), converts to `Draft`, calls `commands::unlock()?`, `commands::create`, prints the id (or nothing) and runs `crate::actions::sync()`. Add its arm to the subcommand-name match the same way.

- [ ] **Step 1: Write failing tests** in `src/bin/rbw/draft.rs`:

  - `test_encrypt_draft_login`: with `encrypt = |s| Ok(format!("enc:{s}"))`, a login with name `"  Bank "`, empty username, password `p`, totp `t`, URIs `["", "https://x"]` (second with `Some(Exact)`), fields `[(Text,"",""), (Text,"n",""), (Hidden,"","v"), (Boolean,"","true"), (Boolean,"b","yes")]`, folder `Some("f")` → name `"enc:Bank"`, `Login { username: None, password: Some("enc:p"), totp: Some("enc:t"), uris: [one, "enc:https://x", Some(Exact)] }`, fields `[("enc:n", None), (None, "enc:v"), ("enc:b", "enc:false")]` with types Text, Hidden, Boolean.
  - `test_encrypt_draft_note`: SecureNote with a username set → `EntryData::SecureNote`, notes `Some("enc:..")`.
  - `test_encrypt_draft_name_required`: name `"   "` → `Err` containing `"name is required"`.
  - `test_may_exist_classification`: `RequestFailed { status: 400 }` and `404` → false; `500`, `502`, `201`, `302` → true; `RequestFailedWithMessage { status: 422, .. }` → false; `Error::UnsupportedEntryType` → false; a connect error (blocking `reqwest` client built with `.no_proxy()`, POST to a closed `127.0.0.1` port, wrapped in `Error::Reqwest`) → false; a timeout (a `std::net::TcpListener` that accepts and never answers, `.no_proxy()`, client timeout 100 ms) → true.
  - `test_outcome`: ok + store error → `Ok` with warning `"saving tokens failed: …"`; ok + store ok → no warning; `RequestFailed{400}` + store error → plain `Err` mentioning 400 (not `MayExist`); `RequestFailed{502}` → `Err` that `is::<MayExist>()`.
  - `test_draft_debug_hides_values`: `format!("{draft:?}")` does not contain the password.

- [ ] **Step 2: Run** `cargo test --bin rbw draft` — FAIL.

- [ ] **Step 3: Implement** `draft.rs`, `commands::create`, `commands::folders`, the debug subcommand.

- [ ] **Step 4: Run** `mise run lint ::: test` — green; `cargo build --release && ./target/release/rbw debug-create </dev/null` fails with clap's unrecognized-subcommand error, while `./target/debug/rbw debug-create </dev/null` gets past argument parsing (fails on the empty JSON instead).

- [ ] **Step 5: Commit** `feat(rbw): create items from a draft, debug-create for e2e`.

### Task 5: Backend methods for create, folders and generator settings

**Files:**

- Modify: `src/config.rs` (`load_from`, `save_to`, `save_password_generator[_at]`), `src/bin/rbw/tui/app.rs` (`Backend` trait, `test_support::FakeBackend`), `src/bin/rbw/tui/mod.rs` (`Real`), `src/bin/rbw/tui/feed.rs` (make `one_line` and `folder_item` `pub(super)`)

**Interfaces:**

- Consumes: Task 4's `Draft`, `Created`, `commands::create`, `commands::folders`; Task 1–2's `Options`, `Config`.

- Produces on `Backend`:

  - `fn create(&self, draft: &crate::draft::Draft) -> anyhow::Result<crate::draft::Created>;`
  - `fn folders(&self) -> anyhow::Result<Vec<(String, String)>>;` — `(id, decrypted name)`; `Real` decrypts `commands::folders()` names with one `crate::actions::decrypt_many(.., false)` using `feed::folder_item`; any per-item error fails the call.
  - `fn generator(&self) -> anyhow::Result<rbw::pwgen::Options>;` — `Real`: `Config::load()?.password_generator.unwrap_or_default()`.
    - `fn save_generator(&self, opts: &rbw::pwgen::Options) -> anyhow::Result<()>;` — `Real` calls a new `rbw::config::save_password_generator(opts: &Options) -> Result<()>` in `src/config.rs`, which is `save_password_generator_at(&crate::dirs::config_file(), opts)`. Split the existing `Config::load`/`save` bodies into `fn load_from(file: &Path) -> Result<Config>` and `fn save_to(&self, file: &Path) -> Result<()>` (`load`/`save` call them with `config_file()`; behaviour unchanged). `pub fn save_password_generator_at(file: &Path, opts: &Options) -> Result<()>`: `let mut c = Config::load_from(file)?; c.password_generator = Some(*opts); c.save_to(file)` (never `Config::new` on a failed load). Test in `src/config.rs`'s test module, `test_save_generator_rereads_config`, with a `tempfile::tempdir()` path only (no env vars, never the real config dir): write `{"email":"a@b","base_url":"https://x"}`, call it, re-read: email and base_url kept, key set; on a missing file it returns `Err` and the file still does not exist.

- Produces on `FakeBackend` (new fields, all `Default`): `drafts: RefCell<Vec<Draft>>`; `create_fails: bool` (plain `Err("server said no")`); `create_may_exist: bool` (`Err(MayExist(..))`); `create_warning: Option<String>`; `created_id: Option<String>`; and `test_support::db()` sets each entry's `folder_id` to `Some(format!("{folder}-id"))` when its `ListEntry.folder` is `Some(folder)` (so the fallback has ids); `after_create: Vec<ListEntry>` (appended to what `reload` returns once `drafts` is non-empty); `sync_fails: bool`; `folders: Vec<(String, String)>`; `folders_fail: bool`; `generator: Options` (what `generator()` returns unless `generator_fails: bool`); `saved_generator: RefCell<Option<Options>>` (`save_generator` pushes `"save_generator"` to `calls` and sets it); `save_generator_fails: bool`. `create` records `"create"` in `calls` and pushes a clone; it honours `locked` like `call`.

- [ ] **Step 1: Write failing test** `test_fake_backend_create_records` in app.rs tests: `create` twice → two drafts, two `"create"` calls; with `create_may_exist` the error `is::<MayExist>()`.

- [ ] **Step 2: Run** `cargo test --bin rbw tui::app` and `cargo test --lib config` — FAIL.

- [ ] **Step 3: Implement** the config functions, trait methods, `Real` and `FakeBackend`.

- [ ] **Step 4: Run** `mise run lint ::: test` — green.

- [ ] **Step 5: Commit** `feat(tui): backend calls for create, folders and generator settings`.

### Task 6: Form and generator state (pure, no backend)

**Files:**

- Create: `src/bin/rbw/tui/form.rs`, `src/bin/rbw/tui/generator.rs`
- Modify: `src/bin/rbw/tui/draw.rs` (`MASK` → `pub(super)`)
- Modify: `src/bin/rbw/tui/mod.rs` (`mod form; mod generator;`)

**Interfaces:**

- Consumes: `Draft`, `DraftKind`, `DraftUri`, `DraftField` (Task 4); `rbw::pwgen::{Options, Mode, generate, LENGTH, WORDS}` (Task 1).

- Produces (`tui::form`):

  - `pub enum FormAction { None, Status(String), Close, Save, OpenGenerator }`
    - `pub struct FormLine { pub label: String, pub value: Zeroizing<String>, pub focused: bool }` — `value` already masked (`draw::MASK`, made `pub(super)`, for a non-empty masked row unless revealed) and sanitised, built with an exact reserve so no unwiped reallocation is left; multi-line only for the note. Masked rows: Password, TOTP, and the value of a Hidden custom field (a field changed from Hidden to another type is unmasked). Ctrl+R reveals all of them.
  - `pub struct Form` with `pub fn new(kind: DraftKind, folders: Vec<(Option<String>, String)>) -> Self` (folders already sorted with `(None, "No folder")` last; starts on "No folder" and on the Name row), `pub fn handle_key(&mut self, key: KeyEvent) -> FormAction`, `pub fn draft(&self) -> Draft`, `pub fn set_password(&mut self, pw: Zeroizing<String>)` (sets dirty), `pub fn focus_name(&mut self)`, `pub fn is_dirty(&self) -> bool`, `pub fn kind(&self) -> DraftKind`, `pub fn lines(&self) -> Vec<FormLine>`, `pub fn focused_line(&self) -> usize` (index into `lines()`).
  - Keys handled inside: Tab/BackTab, typing/Backspace (append-only; `\n` only in the note; ignore Ctrl/Alt chars except those below), Enter (note newline; "add URI"/"add field" rows add an entry and focus it), Ctrl+D (remove the focused URI/field entry), Left/Right (folder, match type `None` then `Domain..Never`, field type Text→Hidden→Boolean, Boolean value), Space (Boolean value), Ctrl+R (reveal), Ctrl+G on Password → `OpenGenerator`, Ctrl+S → `Save`, Esc (spec's discard confirm; any other key cancels the pending discard and acts). Ctrl+C, Ctrl+L and lock are the App's (Task 7). Dirty rules exactly as the spec lists them.

- Produces (`tui::generator`):

  - `pub enum GenAction { None, Status(String), Accept, Close }`
  - `pub struct Generator { pub opts: Options, pub preview: Zeroizing<String>, pub reveal: bool, focus: usize }`; `pub fn new(opts: Options) -> Self` (normalises, generates a preview); `pub fn handle_key(&mut self, key: KeyEvent) -> GenAction`; `pub fn rows(&self) -> Vec<(String, String, bool)>` (label, value, focused; option rows only, never the password; the preview is drawn from `preview` by reference, masked unless `reveal`; only the current mode's rows: Mode, then Password: Length, A-Z, a-z, 0-9, Symbols, Avoid ambiguous; Passphrase: Words).
  - Keys as the spec says (Up/Down, Left/Right clamped, PageUp/PageDown ±10 on length, Space, Ctrl+G, Ctrl+R, Enter → `Accept`, Esc → `Close`); turning off the last class → `Status("at least one character set is required")`, nothing changes. Every option change regenerates.

- [ ] **Step 1: Write failing tests** (in each file):

  - form: `test_login_draft_from_keys` (type name, Tab to username, …, a URI with match type cycled to `Exact`, Right on folder to `f1` → `draft()` matches, `folder_id == Some("f1")`); `test_note_draft_has_folder`; `test_starts_on_no_folder`; `test_newline_only_in_note`; `test_ctrl_d_removes_row`; `test_field_type_change_keeps_value` (type "abc" in a Text field value, Right ×3 → back to Text, value still "abc"; on Boolean the shown state is false and toggling writes "true"); `test_dirty_rules` (fresh form not dirty; each listed edit makes it dirty); `test_esc_confirm` (clean → `Close`; dirty → `Status("discard? Esc again")` then `Close`; dirty, Esc, then `a` → typed, not closed); `test_masked_lines` (password, TOTP and a Hidden field value show `MASK`; Ctrl+R shows all three; a Text field and the note show text; switching the Hidden field to Text unmasks it).
  - generator: `test_preview_on_open`; `test_option_change_regenerates` (preview changes after Right on Length; length now 17; Ctrl+G changes it again); `test_length_clamped` (PageDown from 16 ten times → 5; PageUp → 128 cap); `test_last_class_refused`; `test_mode_rows` (Passphrase shows only Mode and Words); `test_accept_and_close` (Enter → `Accept`, Esc → `Close`).

- [ ] **Step 2: Run** `cargo test --bin rbw -- tui::form tui::generator` — FAIL.

- [ ] **Step 3: Implement.** Keep one `Vec` of rows derived from the kind and the list lengths; store the focus as a row index recomputed after add/remove.

- [ ] **Step 4: Run** `mise run lint ::: test` — green.

- [ ] **Step 5: Commit** `feat(tui): create form and password generator state`.

### Task 7: Wire the form into `App`

**Files:**

- Modify: `src/bin/rbw/tui/app.rs`

**Interfaces:**

- Consumes: Tasks 5–6.

- Produces on `App`: `pub popup: Option<Popup>` with `pub enum Popup { Chooser { selected: usize, folders: Vec<(Option<String>, String)> }, Form { form: Box<Form>, generator: Option<Generator> } }`; private `quit_pending: bool`; `fn save(&mut self, b: &dyn Backend) -> anyhow::Result<()>`; `fn folder_choices(&self, b: &dyn Backend) -> Vec<(Option<String>, String)>` (from `b.folders()`, else the fallback the spec describes plus status "folders: offline list"; sorted by name, `(None, "No folder")` last).

- Behaviour exactly as the spec's TUI section: Ctrl+N → `Chooser { selected: 0, folders: self.folder_choices(b) }`; Enter builds the `Form` from those folders; chooser Up/Down/Enter/Esc, Ctrl+C quits, Ctrl+L locks; in a form Ctrl+C asks when dirty (also with the generator open), Ctrl+L drops then locks; F1 inactive while a popup is open; `OpenGenerator` → `Generator::new(b.generator()` or default + status on error`)`; `Accept` → `form.set_password`, `b.save_generator` (status on error, password still set), close popup; save flow steps 1–3 with the ambiguous three outcomes (snapshot by `feed::one_line(name.trim())`); success clears query, `View::All`, refilter, selects the id; `tick` polls `is_locked` also while `Popup::Form` is open and drops it with "vault locked: new item discarded".

- [ ] **Step 1: Write failing tests** in app.rs tests (use `app_with`, `FakeBackend`, `TestBackend` where drawing matters):

  - `test_ctrl_n_chooser` (Enter on row 1 opens a SecureNote form; Esc closes; Ctrl+C quits; Ctrl+L calls `lock`).
    - `test_save_calls_create_once` (fill name, pick folder `f1` with Right on the Folder row, Ctrl+S → one draft with `folder_id == Some("f1-id")`, calls contain `create`, `sync`, `reload`; popup closed; status `"created"`; query cleared, view All, selected entry id == `created_id`).
    - `test_name_required` (name `"  "`, focus moved to another row, Ctrl+S → status `"name is required"`, no `create`, `focused_line()` is the Name row).
  - `test_create_fails_keeps_form` (values still in `form.draft()`).
  - `test_created_with_warning_and_sync_fail` (one `create`, form closed, status contains the warning / `"created; sync failed"`).
  - `test_ambiguous_create_outcomes` (three cases: `after_create` holds a new same-name entry → "save failed, but X was created…"; nothing new → "…was not created: Ctrl+S to retry"; `sync_fails` → "…cannot tell whether X was created…"; plus a pre-existing same-name entry with nothing new → "not created"); form kept in all.
  - `test_ctrl_s_while_locked` (unlock ok → one `create`; `unlock_fails` → form dropped after `handle_key` then `tick`, status starts `"vault locked: new item discarded"`).
  - `test_ctrl_c_confirm` (clean form quits; dirty asks then quits; dirty, Ctrl+C, `x` → not quit and `x` typed; same with the generator open).
  - `test_lock_during_form_drops_it` (set `locked`, advance past `LOCK_CHECK`, `tick` → popup `None`, status as spec; with the generator open too) and `test_ctrl_l_drops_form` (also with the generator open).
  - `test_generator_flow` (popup opens with `FakeBackend` saved settings via `generator()`; Enter fills password, form dirty, `saved_generator` set; Esc leaves password empty and saves nothing; `generator_fails`/`save_generator_fails` still fill and set a status).
  - `test_folder_choices` (`folders` used, sorted, "No folder" last; `folders_fail` → fallback from entries and status "folders: offline list"; a reload while the form is open keeps the chosen `folder_id`).

- [ ] **Step 2: Run** `cargo test --bin rbw tui::app` — FAIL.

- [ ] **Step 3: Implement.** Initialise `popup: None` and `quit_pending: false` in `App::new` and in `test_support::app_with`. For tests that need time, make `lock_checked` settable in tests the same way existing lock tests do.

- [ ] **Step 4: Run** `mise run lint ::: test` — green.

- [ ] **Step 5: Commit** `feat(tui): create items with Ctrl+N`.

### Task 8: Draw the chooser, form and generator

**Files:**

- Modify: `src/bin/rbw/tui/draw.rs`

**Interfaces:**

- Consumes: `App.popup`, `Form::lines`, `Form::focused_line`, `Generator::rows`, `Generator.preview`/`reveal`.

- Produces: `fn draw_chooser`, `fn draw_form`, `fn draw_generator` called from `draw` after the panes; a centred popup clipped to the frame (use `Clear`), the form scrolled so `focused_line` is visible, a footer of its keys; the main help (`draw_help`) gains `("^N", "new item")` and says Ctrl+C asks only for an unsaved new item; the key bar mentions `^N new`.

- [ ] **Step 1: Write failing tests** with `TestBackend`:

  - `test_form_draws_masked_password` (password row shows dots, not the typed value).
  - `test_form_draws_control_chars_neutralised` (name typed with `\x1b[31m` and `\u{202e}`: buffer contents contain no raw ESC and no U+202E; the draft keeps them as typed).
  - `test_form_small_terminal_shows_focus` (30×10 terminal, 6 fields added, focus on the last field's value → its label is in the buffer; no panic at 10×4).
  - `test_generator_draws_rows_and_masked_preview`.
  - `test_help_lists_ctrl_n`.

- [ ] **Step 2: Run** `cargo test --bin rbw tui::draw` — FAIL.

- [ ] **Step 3: Implement.**

- [ ] **Step 4: Run** `mise run lint ::: test` — green.

- [ ] **Step 5: Commit** `feat(tui): draw the create form and generator`.

### Task 9: E2E against Vaultwarden

**Files:**

- Modify: `tests/vw/e2e.sh`

**Interfaces:**

- Consumes: `rbw debug-create` (Task 4) with JSON on stdin.

- [ ] **Step 1: Add `check_create`** after `check_favorites`, and call it in `main` after `check_favorites`: make a folder `Work` with `rbw add folder-seed --folder Work </dev/null` (the editor reads stdin when it is not a terminal), then `id="$(rbw get --raw folder-seed | jq -r .id)"` and `fid="$(jq -r --arg id "$id" '.entries[] | select(.id == $id) | .folder_id' "$(db_file)")"`, then pipe two drafts to `rbw debug-create` (secrets only in the JSON on stdin):

  - login `made-login`: username `u1`, password `p1`, totp `TOTP_SEED`, URI `https://made.example` with match `3` (Exact), fields `t`=`tv` (0), `h`=`hv` (1), `b`=`true` (2), folder `Work`.
  - note `made-note`: notes `line1`, field `t`=`tv`, folder `Work`.
    Then `rbw sync` and check: `rbw get made-login` = `p1`; `--field username` = `u1`; `--field t`/`h`/`b` = `tv`/`hv`/`true`; `rbw code made-login` equals the code for `TOTP_SEED` (reuse `check_code`'s approach); `rbw get --raw made-login | jq -c '[.data.uris[0].match_type, [.fields[].type]]'` equals `[3,["text","hidden","boolean"]]` (`UriMatchType` serialises as its number) (check the serialised spellings in `commands.rs`'s `DecryptedField`/`DecryptedUri` first and use those exact strings); `rbw list --fields name,folder` lists both under `Work`; `rbw get made-note --field notes` = `line1`.

- [ ] **Step 2: Run** `mise run lint ::: test ::: deny ::: doc` and `mise run e2e` — green; every e2e check passes (needs docker).

- [ ] **Step 3: Commit** `test(e2e): create a login and a secure note`.

### Task 10: Docs

**Files:**

- Modify: `docs/adr/0007-tui-port.md`, `docs/superpowers/specs/2026-12-05-tui-port-design.md`, `docs/backports.md` (rylos tui row, line 49), `README.md` (TUI section ~115-134)

- [ ] **Step 1: Edit** each file exactly as the spec's "Docs" section lists (ADR status line, "never holds a secret" sentence, "Dropped: … in-TUI edit form", "Still to port", new section "Create (ahead of stage 2)" with every follow-up the spec names; port-spec notes at the CLI-parity goal, the dropped form, stage 2's generator popup and stage 3's create text; backports row; README manager wording, `^N`, form and generator keys, the Ctrl+C/Ctrl+L/auto-lock sentence, the `password_generator` key). The ADR also records the accepted notes from outside the spec's Docs section: `folders()` blocks the TUI on a dead network, older builds' `rbw config set` drops `password_generator`, and Task 4's pessimistic `MayExist` after a failed token refresh. CHANGELOG is done after the final review, not here.

- [ ] **Step 2: Run** `mise run lint ::: test ::: deny ::: doc` and `mise run e2e` — green.

- [ ] **Step 3: Commit** `docs: record creating items in rbw tui`.
