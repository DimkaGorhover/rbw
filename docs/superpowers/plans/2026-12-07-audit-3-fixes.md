# Repo Audit 3 Fixes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix the 20 findings of the 2026-12-07 repo audit, one commit per task.

**Architecture:** Each task is a local fix at the place the audit names. There are no new layers. Two tasks add a shared helper because the audit asked for one: `Db::*_configured` in the library (Task 15) and an `Attempts` counter in the agent (Task 16). Every signature change is owned by one task, and that task updates every caller.

**Tech Stack:** Rust 2021 (MSRV 1.89, toolchain via mise), tokio, tokio-tungstenite, reqwest, serde_json, rmpv, libc.

**Spec:** `docs/superpowers/specs/2026-12-07-repo-audit-3.md`. Finding numbers below refer to it.

## Global Constraints

- Work in the worktree `.worktrees/fix-audit-findings`, on branch `fix/audit-findings`. One commit per task. Never push, tag, merge or release.
- Conventional Commits (`fix(scope): …`, `refactor(scope): …`, `test(scope): …`), with a lowercase subject. Sign off with `git commit -s`, as the repo's commits do.
- Each task adds one bullet to `## [Unreleased]` in `CHANGELOG.md`, under `## 🔒 Security`, `## 🐛 Fixed` or `## 🔄 Changed`, in the emoji-bullet, plain-English style of 1.26.0. Create the heading if it is missing. Test-only and refactor-only tasks (13, 16) add no bullet.
- Green before every commit: `mise run test` and `mise run lint` (clippy `-Dwarnings` on both feature sets, plus `cargo fmt --check`). Task 21 runs `mise run ci`.
- MSRV 1.89: `AsyncFnMut` is allowed. No new crates (`libc`, `zeroize`, `tokio` are already direct dependencies).
- Out of scope: the spec's "Left out" items and anything in `docs/backports.md`.
- Use absolute paths for recursive tools (`grep -r`, `find`).

## Review Focus

1. A normal `rbw edit` on an item with no reprompt, with no local entry for it (never synced), still opens. `check_open` must not refuse it. Test in Task 1.
1. `rbw edit` piped from stdin (`echo new | rbw edit x`) still updates, and piped input equal to the current value is a no-op without error. Test in Task 5.
1. After Task 12, unlocking a real vault still works. Every caller of `decrypt_locked_symmetric` receives exactly 64 bytes for user, org and item keys, and the PKCS8 private key still parses. Only `test_keys_length`, `test_decrypt_symmetric`, `test_decrypt_asymmetric` and `test_pkcs7_unpad` change (Task 12); every other test passes unchanged.
1. A sync whose network call fails still saves the rotated tokens (the existing path at `actions.rs:1197`). Task 2 must not reorder it. Covered by code review in Task 2.
1. `rbw get --raw` output escaped for a terminal still parses with `serde_json::from_str` and gives back the original string, U+202E included. Piped output is unchanged. Test in Task 17.

______________________________________________________________________

### Task 0: Commit the spec and plan

- [ ] **Step 1:** `git add docs/superpowers/specs/2026-12-07-repo-audit-3.md docs/superpowers/plans/2026-12-07-audit-3-fixes.md && git commit -s -m "docs: third repo audit and fix plan"`

______________________________________________________________________

### Task 1: `rbw edit` runs `check_open` (finding 1)

**Files:** Modify `src/bin/rbw/draft.rs:461-505` (+ tests at `:1513`, `:1626-1645`), `src/bin/rbw/commands.rs:1679` (TUI caller), `src/bin/rbw/commands.rs:1790-1800` (CLI edit), `docs/adr/0003-raw-cipher-edit.md` (Consequences).

**Interfaces:** Changes `pub fn check_open(cipher: &serde_json::Value, local: Option<&rbw::db::Entry>, sync_hint: &str) -> anyhow::Result<()>`. The stale error becomes `format!("item changed on the server: {sync_hint}")`. The TUI passes `"Ctrl+S to sync, then F2"`; the CLI passes `"run `rbw sync`, then edit again"`.

- [ ] **Step 1: Failing test:** add to `test_check_open_stale_protected` (`draft.rs:1626`, where the `fetched`/`local` helpers live): `check_open(&fetched(1, "P"), None, "run `rbw sync`, then edit again")` errors with exactly `"item changed on the server: run `rbw sync`, then edit again"`. Also `check_open(&json!({"type": 1, "login": {}, "reprompt": 0}), None, "x")` is `Ok`.
- [ ] **Step 2:** `cargo test --bin rbw check_open` → fails to compile (wrong arity).
- [ ] **Step 3:** Add the parameter. Update the TUI caller and existing tests (`open_err`, the `stale` constant). In `commands::edit`, replace the `blob_encrypted` check with `crate::draft::check_open(&cipher, Some(&entry), "run `rbw sync`, then edit again")?` (`find_entry_undecrypted` already returned the db's entry), keeping the `is_object` check before it. `check_open` accepts only types 1–5 that pass `kind_refusal`, and `kind_refusal` (`draft.rs:417`) refuses types 3, 4 and 5. Leave the `Some(_)` and `None` arms of the later type match as they are.
- [ ] **Step 4:** `mise run test` → pass. `mise run lint` → clean.
- [ ] **Step 5:** CHANGELOG `🔒 Security` bullet. Name all three new refusals (a reprompt item changed since the last sync, a hidden-password item, a read-only item) and the new card/identity/SSH-key wording. In ADR 0003, add one Consequences sentence: `rbw edit` runs the same open checks as the TUI's F2. Commit `fix(edit): check reprompt and read-only before rbw edit opens an item`.

______________________________________________________________________

### Task 2: Sync and the CLI reload the db before saving tokens (finding 2, half of 13)

**Files:** Modify `src/bin/rbw-agent/actions.rs:1176-1237` (`sync`), `src/bin/rbw/commands.rs:2819-2828` (`store_tokens`).

**Interfaces:** Produces `fn mark_rejected(db: &mut rbw::db::Db, sent: &str) -> bool` (private, agent `actions.rs`). It sets `refresh_token_rejected = true` only if `db.refresh_token.as_deref() == Some(sent)`, and returns whether it did.

- [ ] **Step 1: Failing test** `mark_rejected_only_for_the_sent_token`: a db with `refresh_token = Some("new")`. `mark_rejected(&mut db, "old")` returns false and leaves the flag false. `mark_rejected(&mut db, "new")` returns true and sets it.
- [ ] **Step 2:** `cargo test --bin rbw-agent mark_rejected` → fails (not defined).
- [ ] **Step 3:** Implement it, and use it in the `RefreshTokenInvalid` arm (save only when it returns true). In the success path, replace the early `db` with `let mut db = load_db()?;` right before `tokens.store(&mut db)` and `apply_sync`. The early load only supplies the tokens to send. Leave the error-path save at `:1197` as it is.
- [ ] **Step 4:** In `store_tokens`, load the on-disk db, store the tokens into it and save that. Then also `tokens.store(db)` so the caller's copy has the new tokens (`RefreshedTokens` is `Clone`).
- [ ] **Step 5:** `mise run test`, `mise run lint` → green.
- [ ] **Step 6:** CHANGELOG `🐛 Fixed` bullet ("random forced logins"). Commit `fix(sync): reload the db before saving so a rotated refresh token is not lost`.

______________________________________________________________________

### Task 3: Lenient cipher list in sync (finding 3)

**Files:** Modify `src/api.rs:497-501` (+ tests).

**Interfaces:** Produces `fn lenient_ciphers<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<SyncResCipher>, D::Error>`, the same shape as `lenient_prf_options` (`api.rs:521`). It deserializes to `Vec<serde_json::Value>`, keeps the items that parse, and `log::warn!`s each skip with the item's `id`/`Id` when present.

- [ ] **Step 1: Failing test** `test_sync_skips_unparsable_cipher`: deserialize a `SyncRes` JSON with two minimal login ciphers, one with `"login": {"uris": [{"uri": null, "match": 6}]}`. It is `Ok`, with `ciphers.len() == 1`. Start from the `SyncRes` fixture at `src/api.rs:2235`.
- [ ] **Step 2:** Run → FAIL (the whole parse errors).
- [ ] **Step 3:** Add `#[serde(deserialize_with = "lenient_ciphers")]` to `ciphers`.
- [ ] **Step 4:** Green. CHANGELOG `🐛 Fixed`. Commit `fix(sync): skip an item the server sent in an unknown shape instead of failing the sync`.

______________________________________________________________________

### Task 4: `rbw edit` matches names exactly (finding 4)

**Files:** Modify `src/bin/rbw/commands.rs:1774-1782`.

- [ ] **Step 1:** Pass `exact_only = true` (the last argument), as `remove` does at `:1909-1916`.
- [ ] **Step 2:** No new test: `test_find_entry_exact_only` (`commands.rs:3053`) already pins `exact_only=true`.
- [ ] **Step 3:** Add one sentence to ADR 0003's Consequences: `rbw edit` matches names exactly. Green. CHANGELOG `🐛 Fixed`. Commit `fix(edit): only edit the item whose name matches exactly`.

______________________________________________________________________

### Task 5: A no-op `rbw edit` changes nothing (finding 5)

**Files:** Modify `src/bin/rbw/commands.rs:1832-1871` (+ tests near `:3022`).

**Interfaces:** Produces `fn unchanged(sent: &str, help: &str, got: &str) -> bool` and `fn check_editable_password(password: &str) -> anyhow::Result<()>` (both private). `unchanged` is true when `got == sent`, or `got == format!("{sent}{help}")`, or `got` equals one of those with a single trailing newline added. Editors often add one.

- [ ] **Step 1: Failing tests** `test_unchanged_editor_output`:
  - `unchanged("pw\n", HELP_PW, &format!("pw\n{HELP_PW}"))` is true.
  - `unchanged("pw\n", HELP_PW, "pw\n")` is true (piped input).
  - `unchanged("pw\n", HELP_PW, &format!("pw2\n{HELP_PW}"))` is false.
  - `unchanged("pw\n\n\nnotes\n\n", HELP_PW, &format!("pw\n\n\nnotes\n\n{HELP_PW}"))` is true.
  - `unchanged("pw\n\nnotes\n", HELP_PW, &format!("pw\n\nnotes2\n{HELP_PW}"))` is false (a notes-only edit still reaches `parse_editor`).
  - Round trip: extract `fn edit_contents(password: Option<&str>, notes: Option<&str>) -> String` (the type-1 arm's current builder). For `edit_contents(Some("pw"), Some("\n\nnotes\n"))`, `unchanged(&c, HELP_PW, &format!("{c}{HELP_PW}"))` is true.
  - `test_check_editable_password`: `check_editable_password("a\nb")` is an error, `check_editable_password("ab")` is `Ok`.
- [ ] **Step 2:** Run → FAIL (not defined).
- [ ] **Step 3:** Implement it. In both arms (type 1 and 2), when `unchanged` holds, print `"no changes"` to stderr and `return Ok(())` before any update. In the type-1 arm, before opening the editor, call `check_editable_password`, whose error is `"this password has a line break: edit it in `rbw tui` or the web vault"`.
- [ ] **Step 4:** Add one sentence to ADR 0003's Consequences: closing the editor without changes sends nothing. Green. CHANGELOG `🐛 Fixed`. Commit `fix(edit): leave the item alone when the editor is closed without changes`.

______________________________________________________________________

### Task 6: Pinentry error line that is not UTF-8 (finding 6)

**Files:** Modify `src/pinentry.rs:245-248` (+ tests).

- [ ] **Step 1: Failing test** `read_password_non_utf8_err_is_cancel` (a plain `#[test]` with `Runtime::block_on`, like the existing file-level `read_password` tests at `pinentry.rs:330-386`): call `read_password(0, &mut buf, &input[..])` with `input = b"ERR 83886179 Abbruch \xe4\n"` and expect `Err(Error::PinentryCancelled)`.
- [ ] **Step 2:** Run → panics.
- [ ] **Step 3:** `String::from_utf8_lossy(&data[..nl])`.
- [ ] **Step 4:** Green. CHANGELOG `🐛 Fixed`. Commit `fix(pinentry): do not panic on a non-UTF-8 error line`.

______________________________________________________________________

### Task 7: Keep the editor temp file from surviving a kill (finding 7)

**Files:** Modify `src/edit.rs:80-95` (+ tests).

**Interfaces:** Produces a private `struct IgnoreSignals([libc::sighandler_t; 3])`. `IgnoreSignals::new()` sets `SIG_IGN` for `SIGINT`, `SIGHUP` and `SIGQUIT` and stores the previous handlers; `Drop` restores them.

- [ ] **Step 1: Failing test** `ignore_signals_restores_handlers`: read each disposition with `libc::sigaction(sig, std::ptr::null(), &mut old)` before the guard, while it is held (`SIG_IGN`), and after drop (equal to before). No signal is sent.
- [ ] **Step 2:** Run → fails to compile.
- [ ] **Step 3:** Implement it. Change `Command::new(cmd).args(&args).status()` (`edit.rs:80`) to `.spawn()`, then create the guard, then `child.wait()`, as git does. The child starts before the guard, so it keeps its default handlers (vim still handles Ctrl-C). Keep both error arms: a `spawn` error is `FailedToFindEditor`, a non-success exit is `FailedToRunEditor`, and a `wait` error is `FailedToFindEditor` too. Add one comment line: a signal would kill rbw before the tempdir's `Drop` deletes the secret.
- [ ] **Step 4:** Green. CHANGELOG `🔒 Security`. Commit `fix(edit): remove the temp file even when the terminal is closed`.
- [ ] **Step 5 (for the user, after the branch is done; not for an agent):** in a real terminal with a throwaway `RBW_PROFILE`, or against the `mise run e2e` Vaultwarden, set `EDITOR` to a script that runs `sleep 30`, run `rbw add audit-test`, and press Ctrl-C. Then check that `ls -d "$TMPDIR"/.tmp*/rbw` lists nothing. Then try `EDITOR=vim`: Ctrl-C inside vim must still work; quit with `:cq`.

______________________________________________________________________

### Task 8: Serialize logins (finding 8)

**Files:** Modify `src/bin/rbw-agent/actions.rs:80-88`.

- [ ] **Step 1:** Keep the unguarded `load_db_or_new()` and the `needs_login` check, so a client that needs no login never waits. A client waiting here would never reach `unlock_guard(false)`, and so would miss the fail-fast `UNLOCK_PENDING` (the CHANGELOG promises it 'fails at once'). Inside the `if`, first take the guard with `unlock_guard(true)`, but wait for it in a `tokio::select!` against `CLIENT_GONE` the way `getpin` does (`actions.rs:735-740`), and return `PinentryCancelled` if the client hangs up while waiting. Then reload with `load_db_or_new()?`. If the condition no longer holds, `respond_ack(sock).await?` and `return Ok(())`. Nothing reached from `login` takes `UNLOCK` (`unlock_state` is not called from it), so this cannot deadlock. Re-check that with `grep -n unlock_state` before committing. Accepted cost: a client that does need a login now waits behind another terminal's open unlock prompt (up to the 120 s pinentry timeout) instead of starting a second login. Say so in the CHANGELOG bullet.
- [ ] **Step 2:** No unit test: the agent has no harness for two concurrent sockets. Green on `mise run test` and `mise run lint`.
- [ ] **Step 3:** CHANGELOG `🐛 Fixed`. Commit `fix(agent): one login prompt at a time`.

______________________________________________________________________

### Task 9: Websocket read timeout (finding 9)

**Files:** Modify `src/bin/rbw-agent/notifications.rs:101-122`.

**Interfaces:** Produces `const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);`.

- [ ] **Step 1:** Replace `read.for_each` with `loop { match tokio::time::timeout(READ_TIMEOUT, read.next()).await { Err(_) => { log::warn!("notifications: no message for 60 s, reconnecting at next sync"); break } Ok(None) => break, Ok(Some(message)) => { /* the old body */ } } }`. Ending the loop ends the task. `is_connected()` (`notifications.rs:55`) already turns false once the read task has finished, so the next sync reconnects.
- [ ] **Step 2:** Green. CHANGELOG `🐛 Fixed`. Commit `fix(notifications): notice a dead live-sync connection`.

______________________________________________________________________

### Task 10: Server URLs: US host, and `ws://` for http (findings 10, 15)

**Files:** Modify `src/config.rs:251-318` (+ tests), `src/bin/rbw-agent/actions.rs:1868-1873`.

- [ ] **Step 1: Failing test** `test_us_base_url` in `config.rs` tests: with `base_url = Some("https://api.bitwarden.com/")`, `base_url() == "https://api.bitwarden.com"`, `identity_url() == "https://identity.bitwarden.com"` and `notifications_url() == "https://notifications.bitwarden.com"`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Add the US branch next to the EU one in all three.
- [ ] **Step 4: Failing test** `websocket_url_maps_scheme` (agent `actions.rs` tests) for a new `fn websocket_url(notifications_url: &str, access_token: &str) -> String`: `websocket_url("https://n.example", "t") == "wss://n.example/hub?access_token=t"`, `websocket_url("http://localhost:8000/notifications", "t") == "ws://localhost:8000/notifications/hub?access_token=t"`, and a token `"https://x"` is kept as it is.
- [ ] **Step 5:** Implement it with `strip_prefix("https://")` → `wss://` and `strip_prefix("http://")` → `ws://`, changing only the prefix. Use it in `subscribe_to_notifications`.
- [ ] **Step 6:** Green. CHANGELOG `🐛 Fixed`, one bullet per finding. Commit `fix(config): accept the US cloud as base_url and live sync over http`.

______________________________________________________________________

### Task 11: Device id file (finding 11)

**Files:** Modify `src/config.rs:331-361`.

**Interfaces:** Produces `async fn device_id_at(file: &std::path::Path, config: &Config) -> Result<String>` (private). `device_id` becomes `device_id_at(&crate::dirs::device_id_file(), config).await`.

- [ ] **Step 1: Failing tests** (`#[tokio::test]`, files in a `tempfile::tempdir()`): `device_id_at` on an empty file returns a non-empty id and leaves that id in the file. On a missing file it creates one with a non-empty id. On a file holding `"abc\n"` it returns `"abc"`.
- [ ] **Step 2:** Run → the empty-file test fails.
- [ ] **Step 3:** If the file reads to an empty `trim()`, treat it like a missing file. Write the new id with `crate::db::write_atomic` (check its signature in `src/db.rs`) instead of `File::create` + `write_all`. Keep `Error::LoadDeviceId` for failures.
- [ ] **Step 4:** Green. CHANGELOG `🐛 Fixed`. Commit `fix(config): recover from an empty device id file`.

______________________________________________________________________

### Task 12: Drop the padding in symmetric decryption (finding 12)

**Files:** Modify `src/cipherstring.rs:150-190` (+ tests at `:286-340`, `:370`), `src/locked.rs:184-193`, `src/error.rs:101,155`.

- [ ] **Step 1: Failing test:** edit the existing `test_keys_length` (`src/locked.rs:281-291`) so that 48, 63 and 80 bytes are `InvalidKeyLength` errors and 64 is `Ok` (today it asserts `make(80).is_ok()`).
- [ ] **Step 2:** Run → 80 passes today → FAIL.
- [ ] **Step 3:** In `decrypt_locked_symmetric`, take the length of the slice `decrypt_padded` returns and `res.truncate(n)`. In `decrypt_locked_asymmetric`, use the private key bytes directly (no `pkcs7_unpad`). Delete `pkcs7_unpad` and `test_pkcs7_unpad`. Change `test_decrypt_symmetric` to `assert_eq!(locked.data(), PLAINTEXT)`. In `test_decrypt_asymmetric` (`:370-379`), drop the PKCS7 padding it adds to the private key, and its comment. In `Keys::new`, require `len == 64`. Delete `Error::Padding` (`src/error.rs:155`); its only use was the deleted unpad. Change the `InvalidKeyLength` text (`:101`) from "expected at least 64" to "expected 64".
- [ ] **Step 4:** `mise run test`: all unlock and org-key tests pass. Grep `.data()` uses of the decrypted private key for any other unpad.
- [ ] **Step 5:** CHANGELOG `🔄 Changed` ("clear error for a malformed key"). Commit `fix(crypto): strip padding when decrypting keys and require 64-byte keys`.

______________________________________________________________________

### Task 13: Tests for `parse_message` (rest of finding 13)

**Files:** Modify `src/bin/rbw-agent/notifications.rs` (add a `#[cfg(test)] mod tests`).

- [ ] **Step 1:** Add a test helper that builds a frame: encode `rmpv::Value::Array([1, {}, null, "ReceiveMessage", [{"Type": ty}]])` with `rmpv::encode::write_value`, prefixed by its length as a varint (7 bits per byte, high bit = more).
- [ ] **Step 2: Tests** (compare with `matches!`, since `Message` derives no `PartialEq`): `Type 11` → `Some(Message::Logout)`; `Type 0` → `Some(Message::Sync)`; message type 6 (ping) → `None`; target `"Other"` → `None`; a `Message::Text` → `None`; a frame of only `[0x80]` (no length end) → `None`, with no panic. Add a 200-byte payload to exercise a 2-byte length prefix.
- [ ] **Step 3:** `cargo test --bin rbw-agent notifications` → pass. Commit `test(notifications): cover parse_message`.

______________________________________________________________________

### Task 14: TOTP with an empty secret (finding 16)

**Files:** Modify `src/totp.rs:12-24` (+ tests).

- [ ] **Step 1: Failing test:** `decode_totp_secret("")` and `decode_totp_secret("  ")` are errors. A `generate`-level call on `"otpauth://totp/x?secret="` is an error too.
- [ ] **Step 2:** Run → FAIL. **Step 3:** In `decode_totp_secret`, return `Err(anyhow!("totp secret is empty"))` when the trimmed secret or the decoded bytes are empty.
- [ ] **Step 4:** Green. CHANGELOG `🐛 Fixed`. Commit `fix(totp): refuse an empty secret instead of printing a wrong code`.

______________________________________________________________________

### Task 15: Db helpers in the library (first half of finding 14)

**Files:** Modify `src/db.rs`, `src/bin/rbw-agent/actions.rs:1799-1845`, `src/bin/rbw/commands.rs:2857-2890`.

**Interfaces:** Produces, in `impl Db` (`src/db.rs`):

- `pub fn load_configured() -> Result<Self>`
- `pub fn save_configured(&self) -> Result<()>`
- `pub async fn save_configured_async(&self) -> Result<()>`
- `pub fn remove_configured() -> Result<()>`

Each one loads `Config`, takes `email` (missing → `Error::ConfigMissingEmail`), and calls the existing `load`/`save`/`save_async`/`remove` with `config.server_name()`.

- [ ] **Step 1:** Add them. Keep the five wrappers (agent `load_db` and `save_db`; CLI `load_db`, `save_db` and `remove_db`) as one-line calls to the new functions, so no call site changes. The agent's `load_db_or_new` keeps its `NotFound` downcast; check it still matches `Error::LoadDb` through the new function. Make the agent-only `config_email()` return `Error::ConfigMissingEmail` too, so a missing email gives one message everywhere.
- [ ] **Step 2:** Note the message change: "failed to find email address in config" becomes "email address not set" (`ConfigMissingEmail`). Grep `tests/` and `bin/` scripts for the old text, and update any match.
- [ ] **Step 3:** Green. CHANGELOG `🔄 Changed` bullet for the new error text. Commit `refactor(db): one set of configured-db helpers for the agent and CLI`.

______________________________________________________________________

### Task 16: One attempt counter for the pinentry loops (second half of finding 14)

**Files:** Modify `src/bin/rbw-agent/actions.rs` (the loops at about `:25`, `:167`, `:475`, `:668`).

**Interfaces:** Produces (private, agent `actions.rs`):

```rust
struct Attempts { i: u8, msg: Option<String> }
impl Attempts {
    fn new() -> Self;                       // i = 1, msg = None
    fn err(&self) -> Option<String>;        // None on attempt 1, else "{msg} (attempt {i}/3)"
    fn wrong(&mut self, message: String) -> Result<(), rbw::error::Error>;
}
```

`wrong` returns `Err(IncorrectPassword { message })` on the third call; otherwise it stores the message, bumps `i` and returns `Ok(())`. A closure-based helper was rejected: the handlers run in `tokio::spawn`, and an `AsyncFnMut` borrowing `sock` is not `Send`.

The loop bodies stay where they are; the loop becomes `let mut attempts = Attempts::new(); loop { … }`. Each `if i == 3 { return Err(IncorrectPassword { message }).context(X) } err_msg = Some(message);` becomes `attempts.wrong(message).context(X)?;`, with the same `X` as today (`:59-64`, `:374-379`, `:523-539`, `:699-704`). So the user-visible error text is unchanged, and errors from nested calls such as `two_factor` still leave at once. The loops remove the `err_msg.unwrap()` and `unreachable!` lines.

- [ ] **Step 1: Failing tests** (plain `#[test]`):
  - `attempts_counts_to_three`: `err()` is `None`. After `wrong("bad")` returns `Ok`, `err()` is `Some("bad (attempt 2/3)")`. After a second `wrong("bad")`, it is `Some("bad (attempt 3/3)")`. The third `wrong("bad")` is `Err(IncorrectPassword { message: "bad" })`.
- [ ] **Step 2:** Run → fails to compile.
- [ ] **Step 3:** Implement it and convert the 4 loops.
- [ ] **Step 4:** Green (including the existing agent tests). Commit `refactor(agent): one attempt counter for pinentry prompts`.

______________________________________________________________________

### Task 17: Escape control characters in `--raw` JSON (finding 17)

**Files:** Modify `src/bin/rbw/commands.rs:857-863`, `:1365-1368` (+ tests).

**Interfaces:** Produces `fn json_for_terminal(json: &str) -> String` (private). It replaces every `c` with `is_unprintable(c)` by `format!("\\u{:04x}", u32::from(c))`. It is valid in all cases: serde_json already escapes U+0000–U+001F inside strings, the remaining matches (U+007F–U+009F, bidi) occur only inside strings, and all are in the BMP. `json_for_terminal` is pure (no tty check). Also produces `fn raw_json(json: &str, tty: bool) -> std::borrow::Cow<'_, str>`, which returns `json_for_terminal(json)` when `tty` and `json` untouched otherwise. Both call sites pass `std::io::stdout().is_terminal()`, as the approved fix says. Piped output stays byte-for-byte the same, as the `for_terminal` comment (`commands.rs:881-885`) promises.

- [ ] **Step 1: Failing test** `test_json_for_terminal`: for `s = "x\u{202e}gpj\u{9b}"`, `serde_json::from_str::<String>(&json_for_terminal(&serde_json::to_string(s)?))? == s`, and the output contains no `'\u{202e}'` or `'\u{9b}'`. `test_raw_json_piped`: `raw_json(j, false)` is `j` byte-for-byte for a `j` containing U+202E.
- [ ] **Step 2:** Run → FAIL. **Step 3:** In both places (`display_json` at `:857`, `print_entry_list` at `:1365`), serialize with `serde_json::to_string_pretty` and print `raw_json(&json, std::io::stdout().is_terminal())`. No `Zeroizing`: the serializer's reallocations leave copies anyway, so it would only be partial.
- [ ] **Step 4:** Green. CHANGELOG `🔒 Security`. Commit `fix(output): escape terminal control characters in --raw output`.

______________________________________________________________________

### Task 18: `rbw generate` memory and length 0 (finding 18)

**Files:** Modify `src/pwgen.rs:20-60` (+ tests), `src/bin/rbw/commands.rs:1743-1760`.

**Interfaces:** Changes `pub fn pwgen(ty: Type, len: usize) -> Result<Zeroizing<String>>` (crate `Result`). It returns a new `Error::InvalidPasswordLength` (`#[error("the password length must be at least 1")]`, in `src/error.rs`) for `len == 0`. Note: `diceware` returns `String`, so wrap it.

- [ ] **Step 1: Test** `pwgen_exact_length`: `pwgen(Type::AllChars, 128)?.len() == 128` and `pwgen(Type::Numbers, 1)?.len() == 1`, and `pwgen(Type::AllChars, 0)` and `pwgen(Type::Diceware, 0)` are errors.
- [ ] **Step 2:** Build into `Vec::with_capacity(len)`, so it never reallocates, then wrap in `Zeroizing`. In `commands::generate`, use `?`. `Zeroizing<String>` has no `Display`: print with `println!("{}", *password)`, and pass `&password` to the closure. Update the five `pwgen(..)` calls in the existing `test_pwgen` (`pwgen.rs:179-200`) with `.unwrap()`. The TUI uses `pwgen::generate`, so it is not affected.
- [ ] **Step 3:** Green. CHANGELOG `🔒 Security`. Commit `fix(generate): no stray password copies in memory, and refuse length 0`.

______________________________________________________________________

### Task 19: Search keeps an item with one bad custom field (finding 19)

**Files:** Modify `src/bin/rbw/commands.rs:2342` (+ a new test).

- [ ] **Step 1: Failing test** `test_assemble_parts_drops_bad_field_value`: call `assemble_parts` (the function holding the loop at `:2337`) with `(Part::Name, Ok("n"))`, `(Part::FieldValue, Err(..))` and `(Part::FieldValue, Ok("v"))`. It is `Ok`, with `name == Some("n")` and `text == ["v"]`.
- [ ] **Step 2:** Run → FAIL. **Step 3:** Handle `Part::FieldValue` like `Part::Notes`: `Ok(v) => out.text.push(v)`, `Err(e) => log::warn!("failed to decrypt a custom field: {e}")`. Move it below the "a failure drops the value with a warning" comment in `enum Part`.
- [ ] **Step 4:** Green. CHANGELOG `🐛 Fixed`. Commit `fix(search): keep an item whose custom field fails to decrypt`.

______________________________________________________________________

### Task 20: HTTP error reporting (finding 20)

**Files:** Modify `src/api.rs:1127-1148` (`prelogin`), and the `_ =>` arms in `add`, `remove`, `folders`, `create_folder` (about `:1517`, `:1584`, `:1612`, `:1641`).

- [ ] **Step 1:** In `prelogin`, `if !res.status().is_success() { return Err(Error::RequestFailed { status: res.status().as_u16() }); }` before parsing.
- [ ] **Step 2:** In the four blocking calls, replace `_ => Err(Error::RequestFailed { status })` with `_ => Err(request_failed(res))`. Check each one has `res` by value there.
- [ ] **Step 3:** No HTTP test harness exists (`api.rs` tests only build requests), so this is covered by review. Green.
- [ ] **Step 4:** CHANGELOG `🐛 Fixed`. Commit `fix(api): show the server's error instead of a parse error or bare status`.

______________________________________________________________________

### Task 21: Final check

- [ ] **Step 1:** `mise run ci` → green.
- [ ] **Step 2:** `git log --oneline main..` shows 21 commits (Tasks 0–20). The `CHANGELOG.md` `[Unreleased]` section has one bullet per finding that changes behaviour.
