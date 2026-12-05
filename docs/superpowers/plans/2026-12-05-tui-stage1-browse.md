# `rbw tui` stage 1 (Browse, 1.19.0) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship `rbw tui` as a read-only vault browser (search, details, reveal, copy, live TOTP, open URL, sync, lock, sidebar) plus the agent changes it needs, released as 1.19.0.

**Architecture:** Agent first: per-entry master-password reprompt with a 60 s grace, a wider reprompt set, `DecryptMany`, and agent actions that copy a decrypted value or return a TOTP code so those secrets never reach the client. Then a client data feed and a ratatui UI in small modules under `src/bin/rbw/tui/`, using `rylos/enhanced:src/bin/rbw/{tui.rs,views.rs}` as the reference for layout and keys, stripped of everything outside stage 1.

**Tech Stack:** Rust, tokio agent, ratatui 0.30 (key events from `ratatui::crossterm`, no separate crossterm dependency), nucleo-matcher, `open` (already a dependency), zeroize, totp-rs (already a dependency), Vaultwarden in docker for e2e.

**Spec:** `docs/superpowers/specs/2026-12-05-tui-port-design.md` (read it first; this plan covers its stage 1 only. Stages 2–5 get their own plans after this one is merged into `main`.)

**Reference:** `git show rylos/enhanced:<path>` — never checkout rylos branches. In zsh write refs literally, not `$VAR:src` (zsh reads `:s` as a modifier).

## Global Constraints

- Branch `tui`, based on `main` 50f9c3e (1.18.0). One commit per task, Conventional Commits (`feat(agent): ...`, `feat(tui): ...`).
- Every task ends green on `mise run lint ::: test` (note the `:::`; `mise run lint test` passes `test` to `lint` as an argument and runs no tests) (clippy `-Dwarnings`, fmt check, `cargo test --all-features`). Code that a later task will call may carry `#[allow(dead_code)] // used by Task N`; that later task removes the attribute. The final task also runs `mise run deny ::: doc` and `mise run e2e`.
- After rebuilding, run `rbw stop-agent` before manual testing: dev builds share the 1.18.0 protocol version with an installed agent.
- New crates allowed: `ratatui` 0.30, `nucleo-matcher`. Nothing else. ratatui 0.29 fails `cargo deny` (RUSTSEC-2024-0436 `paste`, three duplicate crates); 0.30 fails only on a duplicate `foldhash`: add one `[[bans.skip]]` for it in `deny.toml` with a comment naming ratatui, and record it in ADR 0006's skip list. No other `deny.toml` change. MSRV stays `1.82.0` unless they fail to build on it; then raise `rust-version` to the lowest version that builds (measure with `rustup run <ver> cargo check`) and say so in the commit.
- Licences must pass `cargo deny check`.
- macOS and Linux. The `clipboard` cargo feature is optional; copy paths compile without it and report "built without clipboard support".
- Secrets the TUI holds (revealed password, TOTP seed, notes, any custom field value, card number/code, identity ssn/passport/license number, SSH private key; the TOTP seed is never revealed or copied by the TUI, only its code via the agent) are `zeroize::Zeroizing<String>`, dropped on hide, selection change, lock and exit.
- Reprompt grace: exactly 60 s from the last authorised use; cleared on lock (`State::clear`) and on every sync that refills the reprompt set. Background refreshes (live TOTP) never restart it and never prompt.
- The list decrypts only name, username, URIs and folder name. Everything else is decrypted on demand.
- Vault text goes through `strip_unprintable` (`src/bin/rbw/commands.rs:908`; it maps control chars to U+FFFD and keeps `\n`/`\t`) before drawing; single-line cells also replace `\n`/`\t` with a space.
- Pinentry never runs while the TUI holds the alternate screen and raw mode: every agent call that may prompt runs suspended (see Task 8).
- No secret in argv, logs, or the main terminal screen.

## Review Focus

1. **The agent locks while the TUI is open** — the next action suspends the TUI, unlocks through pinentry on the normal screen, resumes and retries once. Test: Task 8 `test_locked_error_suspends_and_resumes`.
1. **A panic or error inside the TUI** — the terminal is restored (raw mode off, main screen back, cursor shown). Test: Task 10 `test_restore_runs_on_error` plus the panic hook.
1. **Hostile vault text** (ESC sequences, newlines in names) — drawn neutralised on one line. Test: Task 7 `test_feed_neutralises_control_chars`.
1. **A protected entry's live TOTP after the grace ends** — the code masks; nothing prompts on its own. Tests: Task 2 `test_live_check_does_not_restart_grace`, Task 4 `test_totp_without_prompt_fails_after_grace`, Task 8 `test_protected_totp_masks_after_grace`.
1. **Tiny terminals and empty data** (0 entries, no matches, 30×8) — no panic, placeholder text. Test: Task 9 `test_draw_tiny_and_empty`.

______________________________________________________________________

### Task 1: TOTP in the library

**Files:**

- Create: `src/totp.rs`; Modify: `src/lib.rs` (`pub mod totp;`)
- Modify: `src/bin/rbw/commands.rs:2658-2797` — move `TotpParams`, `decode_totp_secret`, `parse_totp_secret`, `generate_totp_algorithm_type`, `generate_totp`, `build_totp` into `src/totp.rs`; call sites use `rbw::totp`. Move any TOTP tests with them.

**Interfaces:**

- Produces: `rbw::totp::generate(secret: &str) -> anyhow::Result<String>` (today's `generate_totp` output); `rbw::totp::generate_at(secret: &str, unix_secs: u64) -> anyhow::Result<(String, u64)>` — code and seconds it stays valid.

- [ ] **Step 1:** Failing tests in `src/totp.rs`: `test_rfc6238_sha1` (secret `GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ`, `generate_at(.., 59)` → `("287082", 1)`), `test_otpauth_digits_and_period` (`otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=60` → 8 chars, remaining ≤ 60), `test_steam_is_five_chars` (`steam://GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ` → 5 chars; unconditional, no cfg).

- [ ] **Step 2:** `cargo test --lib totp` → fails (module missing).

- [ ] **Step 3:** Move the code; `generate` returns the code part of `generate_at(secret, now)`.

- [ ] **Step 4:** `mise run lint ::: test` green.

- [ ] **Step 5:** Commit `refactor: move totp generation into the library`.

### Task 2: Per-entry reprompt with grace; wider set; search skips protected text

**Files:**

- Create: `src/bin/rbw-agent/reprompt.rs` (a `Reprompt` struct, so tests need no `State`)
- Modify: `src/bin/rbw-agent/state.rs:12` (field `master_password_reprompt` becomes `pub reprompt: crate::reprompt::Reprompt`), `:89-141` (`set_master_password_reprompt` calls `reprompt.fill`), `State::clear` (calls `reprompt.clear_grace()`); `src/bin/rbw-agent/main.rs` (`mod reprompt;`, the `State` literal at ~L34)
- Modify: `src/bin/rbw-agent/actions.rs` `decrypt_cipher` (~L630-735): replace both `.contains(&hash)` lookups
- Modify: `src/bin/rbw/commands.rs` `decrypt_search_cipher` (L2148): when `with_text` and `entry.master_password_reprompt()`, skip notes and field values (search matches such entries on name, user, URIs, folder only)

**Interfaces:**

- Produces in `src/bin/rbw-agent/reprompt.rs`:

  - `pub const GRACE: std::time::Duration = Duration::from_secs(60);`
  - `#[derive(Default)] pub struct Reprompt { entries: HashMap<[u8; 32], String>, grace: HashMap<String, Instant> }`
  - `pub fn fill(&mut self, entries: &[rbw::db::Entry])` — clears both maps; for each protected entry maps sha256 of: login password and totp, card number and code, identity ssn, passport_number and license_number, ssh private_key, `notes`, and **every** field value (any `FieldType`) → entry id
  - `pub fn needs_prompt(&mut self, hash: &[u8; 32], now: Instant) -> bool` — false if unprotected; if the entry's grace is live returns false and restarts it; else true
  - `pub fn live(&self, hash: &[u8; 32], now: Instant) -> bool` — true if unprotected or grace live; never restarts the grace
  - `pub fn granted(&mut self, hash: &[u8; 32], now: Instant)` — starts the grace for the entry of `hash`
  - `pub fn clear_grace(&mut self)`

- `decrypt_cipher` keeps its signature; after a successful prompt on the set path it calls `granted` (re-lock state; skip if `needs_unlock()` meanwhile). The fail-closed fallback path is unchanged.

- [ ] **Step 1:** Failing tests in `reprompt.rs`: `test_notes_and_all_fields_are_protected` (Text field and notes hashes map to the entry), `test_license_number_protected`, `test_unprotected_not_mapped`, `test_one_prompt_covers_entry`, `test_grace_expires_after_60s` (granted at t; `needs_prompt` at t+61 s → true), `test_grace_restarts_on_use` (granted t; t+50 s false; t+100 s false; t+161 s true), `test_live_check_does_not_restart_grace` (granted t; `live` at t+50 s true; `needs_prompt` at t+61 s true), `test_fill_and_clear_drop_grace`. In `commands.rs`: `test_search_skips_protected_text` — factor out `fn search_text_cipherstrings(entry: &rbw::db::Entry) -> Vec<&str>` and assert a protected entry's notes are not in it, an unprotected one's are.

- [ ] **Step 2:** `cargo test --bin rbw-agent reprompt` and `cargo test --bin rbw search_skips` → fail.

- [ ] **Step 3:** Implement.

- [ ] **Step 4:** `mise run lint ::: test` green. Manual: protected entry, `rbw get` prompts once; `rbw search <word>` does not prompt.

- [ ] **Step 5:** Commit `feat(agent): one master password reprompt per entry with a 60 s grace; protect notes and all fields`.

### Task 3: `DecryptMany`, used by `list` and `search`

**Files:**

- Modify: `src/protocol.rs`, `src/bin/rbw-agent/agent.rs` (dispatch near L222; arm returns `true` like `Decrypt`), `src/bin/rbw-agent/actions.rs` (`pub async fn decrypt_many`), `src/bin/rbw/actions.rs` (`pub fn decrypt_many`)
- Modify: `src/bin/rbw/commands.rs` `list` (L1254), `search` (L1389), `decrypt_list_cipher` (L2070), `decrypt_search_cipher` (L2148), and the third caller `find_entry_undecrypted` (L1896, calls `decrypt_search_cipher(entry, false)`)

**Interfaces:**

- Produces (shape of `rylos/enhanced:src/protocol.rs:218,276`):

  - `#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)] pub struct DecryptItem { pub cipherstring: String, pub entry_key: Option<String>, pub org_id: Option<String> }`
  - `Action::DecryptMany { items: Vec<DecryptItem> }`, `Response::DecryptMany { plaintexts: Vec<Result<String, String>> }`
  - client `crate::actions::decrypt_many(items: Vec<rbw::protocol::DecryptItem>) -> anyhow::Result<Vec<Result<String, String>>>`
  - in `commands.rs`: `fn list_items(entry: &rbw::db::Entry, fields: &[ListField]) -> Vec<DecryptItem>` and `fn search_items(entry: &rbw::db::Entry, with_text: bool) -> Vec<DecryptItem>` (uses Task 2's skip), each with an assembler from the returned plaintexts back to `DecryptedListCipher` / `DecryptedSearchCipher`.

- Agent semantics: items decrypted in order through `decrypt_cipher`; per-item errors go in the vec. `decrypt_cipher` returns a typed `PromptCancelled` error (a unit struct implementing `std::error::Error`, wrapped in `anyhow` and found with `downcast_ref`) when pinentry is cancelled; the first such error makes every later item that would need a prompt (`!reprompt.live(..)`, or the fallback path) return `Err("master password required")` without prompting. A locked agent fails the whole request.

- `skip_undecryptable` semantics unchanged: an `Err` hides only that entry.

- [ ] **Step 1:** Failing tests: `test_decrypt_many_roundtrip` (protocol serde, one `Ok` one `Err`), `test_list_items_honour_fields` (`ListField::Folder` adds the folder item, default does not), `test_search_items_without_text`.

- [ ] **Step 2:** Run, fail.

- [ ] **Step 3:** Implement.

- [ ] **Step 4:** `mise run lint ::: test` green; manual `rbw ls`, `rbw ls --fields name,user,folder`, `rbw search x`, `rbw get x` give the same output as before.

- [ ] **Step 5:** Commit `perf: decrypt many cipherstrings in one agent round trip; list and search use it`.

### Task 4: Agent copy and TOTP actions

**Files:**

- Modify: `src/protocol.rs`, `src/bin/rbw-agent/agent.rs` (arms return `true`), `src/bin/rbw-agent/actions.rs`, `src/bin/rbw/actions.rs`, `src/bin/rbw/commands.rs` `code` (L1428)

**Interfaces:**

- Produces:

  - `Action::CopyDecrypted { item: DecryptItem }` → `Response::Ack`: `decrypt_cipher` into `Zeroizing`, then the existing clipboard path (45 s `CLIPBOARD_CLEAR_AFTER`, read-back clear). Without `clipboard`: the same error `ClipboardStore` gives.
  - `Action::Totp { item: DecryptItem, prompt: bool }` → `Response::Totp { code: String, remaining: u64 }`. With `prompt: true`, normal `decrypt_cipher`. With `prompt: false`: if `totp_gate` fails, return the error `"master password required"`; otherwise decrypt through a new no-reprompt helper `fn decrypt_with_keys(state: &State, cipherstring: &str, entry_key: Option<&str>, org_id: Option<&str>) -> anyhow::Result<Zeroizing<String>>` split out of the tail of `decrypt_cipher` (`src/bin/rbw-agent/actions.rs` ~L735, the key lookup and `decrypt_symmetric`), which `decrypt_cipher` also calls. This path never prompts and never touches the grace. The `agent.rs` dispatch arm for `Totp` returns `*prompt` (not `true`), so background refreshes do not reset the auto-lock timer.
  - `Action::CopyTotp { item: DecryptItem }` → `Response::Ack` (prompting allowed).
  - client: `actions::copy_decrypted(item: DecryptItem) -> anyhow::Result<()>`, `actions::totp(item: DecryptItem, prompt: bool) -> anyhow::Result<(String, u64)>`, `actions::copy_totp(item: DecryptItem) -> anyhow::Result<()>`.

- `rbw code --clipboard` switches to `copy_totp`. `rbw get --clipboard` is unchanged in this stage.

- [ ] **Step 1:** Failing tests: protocol round-trips for the three actions and `Response::Totp`; `test_totp_without_prompt_fails_after_grace` — factor the no-prompt gate into `fn totp_gate(reprompt: &Reprompt, initialized: bool, fallback_ok: bool, hash: &[u8; 32], now: Instant) -> Result<(), &'static str>` and test: unprotected → Ok; protected with grace live → Ok; protected after 61 s → Err; not initialised and `reprompt_fallback_ok` false → Err; not initialised and `reprompt_fallback_ok` true → Ok. Plus `test_totp_no_prompt_keeps_grace_expiry` (grace granted at t; gate + `decrypt_with_keys` path at t+50 s; `reprompt.live` at t+61 s → false).

- [ ] **Step 2:** Run, fail.

- [ ] **Step 3:** Implement.

- [ ] **Step 4:** `mise run lint ::: test` green; `cargo check --no-default-features` compiles; manual `rbw code -c <entry>`.

- [ ] **Step 5:** Commit `feat(agent): copy a decrypted value or a totp code without returning the secret`.

### Task 5: Favorites in the db; usage ranking

**Files:**

- Modify: `src/api.rs` `SyncResCipher` (~L431: `#[serde(rename = "Favorite", alias = "favorite", default)] favorite: bool`) and `to_entry` (~L559)
- Modify: `src/db.rs` `Entry` (`#[serde(default, skip_serializing_if = "std::ops::Not::not")] pub favorite: bool`), `Db` (`pub favorites_synced: bool`, same attrs as `archive_aware`); `src/bin/rbw-agent/actions.rs:593` (`db.favorites_synced = true;`)
- Create: `src/usage.rs` (port `rylos/enhanced:src/usage.rs`, 103 lines); Modify: `src/lib.rs`, `src/dirs.rs` (`pub fn usage_file() -> std::path::PathBuf` = `cache_dir().join("usage.json")`, next to the db)
- Modify: `src/bin/rbw/commands.rs` `get` (L1287) and `code` (L1428): `rbw::usage::Usage::record(&entry.id)` after success

**Interfaces:**

- Produces: `Entry::favorite: bool`; `Db::favorites_synced: bool`; `rbw::usage::Usage::{load() -> Self, score(&self, id: &str) -> f64, record(id: &str)}`, 14-day half-life as rylos. Internals take a path so tests use a temp dir.

- `usage.json` holds entry ids, scores and timestamps only; written atomically (temp file + rename) with mode 0600; a missing or corrupt file loads empty; `record` errors are logged, never returned.

- [ ] **Step 1:** Failing tests: `test_favorite_parsed`, `test_favorite_absent_is_false`, `test_old_db_is_not_favorites_synced`, `test_usage_recent_beats_old`, `test_usage_corrupt_file_is_empty`, `test_usage_file_mode_0600` (`#[cfg(unix)]`).

- [ ] **Step 2:** Run, fail.

- [ ] **Step 3:** Implement.

- [ ] **Step 4:** `mise run lint ::: test` green.

- [ ] **Step 5:** Commit `feat: sync favorites; rank entries by recent use`.

### Task 6: TUI module skeleton, search query and sidebar

**Files:**

- Modify: `src/bin/rbw/main.rs` (`mod tui;` next to L6-8), `Cargo.toml` (`nucleo-matcher`; MSRV per Global Constraints)
- Create: `src/bin/rbw/tui/mod.rs` (`#![allow(dead_code)] // removed in Task 10` plus `mod feed; mod query; mod sidebar;`), `src/bin/rbw/tui/query.rs` (search code from `rylos/enhanced:src/bin/rbw/tui.rs`), `src/bin/rbw/tui/sidebar.rs` (from `rylos/enhanced:src/bin/rbw/views.rs`, stage-1 views only), `src/bin/rbw/tui/feed.rs` (types only in this task: `ListEntry`, `Kind`, below)

**Interfaces:**

- Produces in `feed.rs`: `pub struct ListEntry { pub id: String, pub name: String, pub user: Option<String>, pub folder: Option<String>, pub uris: Vec<String>, pub kind: Kind, pub favorite: bool, pub reprompt: bool, pub has_totp: bool }`, `#[derive(Clone, Copy, PartialEq, Eq, Debug)] pub enum Kind { Login, Card, Identity, Note, SshKey }`.

- `query.rs`: `pub fn filter(query: &str, entries: &[ListEntry]) -> Vec<usize>` — indices; nucleo pattern syntax (`'exact`, `^prefix`, `suffix$`, `!not`) over name, user, folder and URI hosts; empty query keeps input order.

- `sidebar.rs`: `#[derive(Clone, PartialEq, Eq, Debug)] pub enum View { All, Favorites, Kind(Kind), Folder(Option<String>) }` (`None` = no folder); `pub fn views(entries: &[ListEntry]) -> Vec<(View, String, usize)>` (label, count; folders by name; empty kinds and an empty Favorites omitted); `pub fn in_view(view: &View, e: &ListEntry) -> bool`.

- [ ] **Step 1:** Failing tests: `test_exact_prefix_suffix_not`, `test_empty_query_keeps_order`, `test_matches_uri_host`, `test_views_counts`, `test_no_folder_view`.

- [ ] **Step 2:** Run, fail.

- [ ] **Step 3:** Implement.

- [ ] **Step 4:** `mise run lint ::: test ::: deny` green.

- [ ] **Step 5:** Commit `feat(tui): search query and sidebar views`.

### Task 7: TUI data feed

**Files:**

- Modify: `src/bin/rbw/tui/feed.rs`; `src/bin/rbw/commands.rs` (`load_db` L2625 and `strip_unprintable` → `pub(crate)` if not already)

**Interfaces:**

- Consumes: Task 3 `decrypt_many`, Task 5 `Usage`, `strip_unprintable`.

- Produces:

  - `pub type DecryptFn<'a> = &'a dyn Fn(Vec<DecryptItem>) -> anyhow::Result<Vec<Result<String, String>>>;` (tests inject a fake; production passes `&crate::actions::decrypt_many`)
  - `pub fn entries(db: &rbw::db::Db, usage: &rbw::usage::Usage, decrypt: DecryptFn) -> anyhow::Result<Vec<ListEntry>>` — one call; skips archived; undecryptable names show `<undecryptable>`; one-line cells neutralised (Global Constraints); sorted by usage score desc, then name.
  - `pub struct Field { pub label: String, pub value: FieldValue }`, `pub enum FieldValue { Plain(String), Secret(DecryptItem) }`
  - `pub fn details(db: &rbw::db::Db, id: &str, decrypt: DecryptFn) -> anyhow::Result<Vec<Field>>` — non-secrets decrypted in one call; secrets (Global Constraints list) stay `Secret(item)`; the login TOTP seed is not in the returned fields at all (only `totp_item` carries it).
  - `pub fn reveal(items: &[DecryptItem], decrypt: DecryptFn) -> anyhow::Result<Vec<Zeroizing<String>>>` — one call; an `Err` item becomes the error.
  - `pub fn totp_item(db: &rbw::db::Db, id: &str) -> Option<DecryptItem>`.

- [ ] **Step 1:** Failing tests (hand-built `Db`, fake `DecryptFn` that echoes cipherstrings and records requests): `test_entries_skip_archived`, `test_entries_usage_order`, `test_details_secrets_not_decrypted` (no notes, password or TOTP seed cipherstring requested; no field carries the TOTP seed), `test_feed_neutralises_control_chars` (name `"a\x1b[2J\nb"` → `"a\u{fffd}[2J b"`).

- [ ] **Step 2:** `cargo test --bin rbw tui::feed` fails.

- [ ] **Step 3:** Implement.

- [ ] **Step 4:** Tests pass; lint green.

- [ ] **Step 5:** Commit `feat(tui): data feed that decrypts secrets only on demand`.

### Task 8: TUI app state and keys

**Files:**

- Create: `src/bin/rbw/tui/app.rs`; Modify: `src/bin/rbw/tui/mod.rs` (`mod app;`), `Cargo.toml` (`ratatui = "0.30"`, default features; `deny.toml` foldhash skip per Global Constraints; `KeyEvent` comes from `ratatui::crossterm::event`)

**Interfaces:**

- Consumes: Tasks 6–7.

- Produces:

  - `pub trait Backend { fn decrypt_many(&self, items: Vec<DecryptItem>) -> anyhow::Result<Vec<Result<String, String>>>; fn copy(&self, item: DecryptItem) -> anyhow::Result<()>; fn copy_text(&self, text: &str) -> anyhow::Result<()>; fn totp(&self, item: DecryptItem, prompt: bool) -> anyhow::Result<(String, u64)>; fn copy_totp(&self, item: DecryptItem) -> anyhow::Result<()>; fn is_locked(&self) -> bool; fn suspend(&self) -> anyhow::Result<()>; fn resume(&self) -> anyhow::Result<()>; fn unlock(&self) -> anyhow::Result<()>; fn sync(&self) -> anyhow::Result<()>; fn lock(&self) -> anyhow::Result<()>; fn open_url(&self, url: &str) -> anyhow::Result<()>; fn reload(&self) -> anyhow::Result<rbw::db::Db>; }` — production impl in Task 10, fakes in tests. `copy_text` is for non-secret values (username, URI) and uses `actions::clipboard_store`.
  - `pub enum Focus { Search, List, Details, Sidebar }`
  - `pub enum Outcome { Continue, Quit }`
  - `pub struct App { pub entries: Vec<ListEntry>, pub visible: Vec<usize>, pub selected: usize, pub query: String, pub view: View, pub focus: Focus, pub details: Vec<Field>, pub field_cursor: usize, pub revealed: Option<Vec<Zeroizing<String>>>, pub totp: Option<(String, u64, std::time::Instant)>, pub status: Option<String>, pub help: bool, pub clipboard: bool }`
  - private fields `db: rbw::db::Db` (used by `feed::details` and `feed::totp_item`), `usage: rbw::usage::Usage` (owned), `stale: bool`
  - `totp` holds the code, its `remaining` seconds and the `Instant` it was fetched; seconds left = `remaining - elapsed`, refetch when that reaches 0
  - `impl App { pub fn new(db: rbw::db::Db, usage: rbw::usage::Usage, b: &dyn Backend) -> anyhow::Result<Self>; pub fn mark_stale(&mut self); pub fn reload(&mut self, b: &dyn Backend) -> anyhow::Result<()>; pub fn handle_key(&mut self, key: KeyEvent, b: &dyn Backend) -> anyhow::Result<Outcome>; pub fn tick(&mut self, b: &dyn Backend) }` — `reload` calls `b.reload()` for the db and `rbw::usage::Usage::load()` only in production (tests construct `App` with an empty `Usage` and the fake's `reload` returns a fixture db), keeps the selected id and query; `handle_key` first reloads if `stale` (errors go to `status`, never suspend/unlock); `^S` syncs then reloads; `handle_key` returns `Err` only for failures that should end the TUI (a failed retry after unlock); other errors go to `status`.
  - `#[cfg(test)] pub(crate) mod test_support { pub struct FakeBackend {..} impl Backend for FakeBackend; pub fn app_with(entries: Vec<ListEntry>) -> App }` so Task 9 and Task 10 tests can build an `App`.
  - Feed calls inside `App` pass `&|items| b.decrypt_many(items)` as the `DecryptFn`.

- Keys (`KeyEvent` from `ratatui::crossterm::event`): printable chars always go to the search box; ↑/↓, PgUp/PgDn, Home/End move in the focused pane; Tab/Shift-Tab cycle focus; Enter copies the primary secret in List, the field under `field_cursor` in Details; `^P` password, `^U` username, `^T` TOTP; `^R` toggles reveal; `^O` opens the first `http`/`https` URI; `^S` sync and reload; `^L` lock and quit; `F1` help; Esc clears the search, or quits when it is empty; `^C` quits.

- Prompting rule (key handling only): before any call that may prompt (reveal, copy, `copy_totp`, `totp(prompt: true)`) on an entry with `reprompt`, call `suspend()`, then the action, then `resume()`. Any `Err` from the backend during a key action: if `is_locked()`, `suspend()`, `unlock()`, `resume()`, retry once.

- `tick` never suspends, unlocks or prompts.

- Live TOTP in `tick`: for the selected login with `has_totp`, when `totp` is `None` or `remaining` reached 0, call `totp(item, prompt: false)`; on `Err` set `totp = None` (drawn masked) and set `totp_paused = true`, which stops further `tick` fetches until the next `^R`/`^T` or selection change (add `pub totp_paused: bool` to `App`). For a `reprompt` entry, ticks fetch nothing until the user pressed `^R` or `^T` on it.

- Selection change, `^R` off, `^L` and quit set `revealed = None`, `totp = None`.

- If `!clipboard` (built without the feature), copy keys set `status = "built without clipboard support"`.

- [ ] **Step 1:** Failing tests with a fake `Backend` that records calls: `test_typing_filters_list`, `test_selection_change_drops_revealed`, `test_lock_key_quits_and_drops_secrets`, `test_protected_totp_masks_after_grace` (fake `totp(prompt: false)` errs → `totp == None`; `tick` never calls with `prompt: true`), `test_locked_error_suspends_and_resumes` (fake fails once and reports locked; call order suspend → unlock → resume → retry), `test_reprompt_entry_copy_runs_suspended`, `test_enter_in_details_copies_field_under_cursor`.

- [ ] **Step 2:** Run, fail.

- [ ] **Step 3:** Implement.

- [ ] **Step 4:** Tests pass; lint green.

- [ ] **Step 5:** `mise run deny` green, then commit `feat(tui): app state and key handling`.

### Task 9: Drawing

**Files:**

- Create: `src/bin/rbw/tui/draw.rs` (`ratatui` was added in Task 8); Modify: `tui/mod.rs` (`mod draw;`)

**Interfaces:**

- Consumes: `App` (Task 8).

- Produces: `pub fn draw(f: &mut ratatui::Frame, app: &App)` — sidebar, list, details (secrets as `••••••` unless revealed; TOTP code with seconds left, or masked), key bar (copy keys hidden when `!app.clipboard`), status line, help popup. Port layout and helpers from `rylos/enhanced:src/bin/rbw/tui.rs` (`pane`, `draw_help`, `truncate`, `host`, `wrap_chars`, `unicode_width`), dropping everything outside stage 1 (rylos is on 0.29; adapt to 0.30 APIs).

- [ ] **Step 1:** Failing tests with `ratatui::backend::TestBackend`: `test_draw_masks_secrets` (buffer never contains the fake password until `revealed` is set), `test_draw_tiny_and_empty` (30×8 with 0 entries and with no matches: no panic, placeholder text present), `test_draw_key_bar_without_clipboard`.

- [ ] **Step 2:** Run, fail.

- [ ] **Step 3:** Implement.

- [ ] **Step 4:** `mise run lint ::: test` green.

- [ ] **Step 5:** Commit `feat(tui): drawing`.

### Task 10: `rbw tui` command and run loop

**Files:**

- Modify: `src/bin/rbw/main.rs` (subcommand `Tui`, `subcommand_name` arm `"tui"`, dispatch to `tui::run()`); `src/bin/rbw/tui/mod.rs` (drop `#![allow(dead_code)]`; `pub fn run() -> anyhow::Result<()>`; `struct Real` implementing `Backend`); remove every `#[allow(dead_code)] // used by Task N` left by earlier tasks; update `src/bin/rbw/completion` if it is checked in

**Interfaces:**

- Consumes: Tasks 3–9; `crate::commands::{unlock, sync}` (these start the agent and log in; not `crate::actions::*`), `crate::commands::load_db`, `crate::actions::{decrypt_many, copy_decrypted, copy_totp, totp, clipboard_store, lock, unlocked}`, `open::that`.

- `Real::is_locked` = `crate::actions::unlocked().is_err()`. `suspend`/`resume` leave/enter the alternate screen and raw mode.

- `run`: before entering the alternate screen: `commands::unlock()`, `load_db()`, if `!db.favorites_synced` then `commands::sync()` and reload, `App::new` (feed decryption may prompt on the fail-closed path, so it runs on the normal screen). Then enter; install a panic hook that restores the terminal before the default hook; loop: draw, poll events 250 ms, `handle_key`, `tick`, when the db file mtime changes (rylos `db_mtime`) call `app.mark_stale()` only; never decrypt from the loop itself, because every agent request resets the auto-lock timer and background syncs rewrite the db. On every exit path (Ok, Err, panic) restore the terminal.

- [ ] **Step 1:** Failing test `test_restore_runs_on_error`: factor the loop as `fn run_with<B: ratatui::backend::Backend>(term: &mut ratatui::Terminal<B>, app: &mut App, backend: &dyn Backend, events: impl Iterator<Item = Option<Event>>, restore: impl FnOnce()) -> anyhow::Result<()>` (`None` = a 250 ms tick with no event) with a guard that calls `restore` on `Drop`; with a `FakeBackend` whose retry after unlock also fails, a `^P` event makes `handle_key` return `Err`; assert `run_with` returns `Err` and `restore` ran exactly once. Also `test_restore_runs_on_quit` (Esc on empty search).

- [ ] **Step 2:** Run, fail.

- [ ] **Step 3:** Implement.

- [ ] **Step 4:** `mise run lint ::: test` green; manual on macOS against a real vault: search, sidebar, reveal, copy, live TOTP, a protected entry (one prompt, masks again after 60 s idle), `^S`, `^L`, window resize.

- [ ] **Step 5:** Commit `feat(tui): rbw tui, a vault browser`.

### Task 11: Vaultwarden e2e harness

**Files:**

- Create: `tests/vw/e2e.sh`, `tests/vw/register.py`, `tests/vw/bwtool.py`, `tests/vw/pinentry-test`, `tests/vw/Dockerfile.py` (pinned `python:3.12-slim` + pinned `cryptography`), from `rylos/enhanced:tests/vw/`
- Modify: `mise.toml` (task `e2e` running `tests/vw/e2e.sh`)

**Interfaces:**

- Consumes: built `target/debug/rbw` and `rbw-agent`, isolated with temp `HOME`/`XDG_*` and `RBW_PROFILE`.

- Vaultwarden image pinned by tag; `-p 127.0.0.1:<free port>:80`, never `--network host`; `${DOCKER:-docker}` so podman works; container and volume removed on exit (`trap`).

- Python helpers run only inside the helper container (`... run --rm -i ... python -I /w/register.py`), never on the host.

- Checks only for stage 1: login/unlock/sync, `list` and `list --fields`, `search` (protected notes not matched, no prompt), `get` (one prompt per protected entry, counted by `pinentry-test`), `code` and `code -c` (skip the clipboard check if no clipboard), favorites synced into the db, archived hidden. Drop tmux/TUI driving, `screenshots.sh`, `smuggle.py`, `dev-vault.sh`, and checks for stage 2–5 features.

- [ ] **Step 1:** Port and trim; follow `devkit:shell-style-guide`.

- [ ] **Step 2:** `mise run e2e` → all checks pass on macOS (Docker Desktop).

- [ ] **Step 3:** Break one thing on purpose (search including protected notes) → a check fails; revert.

- [ ] **Step 4:** Commit `test: vaultwarden end-to-end harness for the cli`.

### Task 12: Docs, ledger, release 1.19.0

**Files:**

- Create: `docs/adr/0007-tui-port.md` — the decision, dropped parts, the per-entry reprompt grace and its CLI effects (`get` prompts once; `search` skips protected text; notes and all fields now protected), and the rylos → ours commit map for this stage (rylos 010d736 / neumannt cfe3a59, 4f4a9b0 → Task 3; rylos `usage.rs` → Task 5; ae376ca, affb318, b9aefd6 parts → Tasks 6–10)

- Modify: `docs/backports.md` (rylos TUI row → in progress, stage 1 done; neumannt TUI row → superseded; `DecryptMany` row → ported with hashes), `CHANGELOG.md` (`[Unreleased]` via `devkit:changelog-generator`, then cut `1.19.0`), `README.md` (`rbw tui` section: keys, reprompt grace, macOS notes), `Cargo.toml`/`Cargo.lock` version `1.19.0`

- [ ] **Step 1:** Write ADR, ledger, README, CHANGELOG.

- [ ] **Step 2:** `mise run lint ::: test ::: deny ::: doc` and `mise run e2e` green.

- [ ] **Step 3:** Commit `docs: ADR 0007 and ledger for the tui port`, then `chore(release): 1.19.0`.

- [ ] **Step 4:** Stop and hand back to the owner for the merge into `main` and the tag; do not push.
