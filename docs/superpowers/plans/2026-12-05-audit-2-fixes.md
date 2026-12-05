# Repo Audit 2 Fixes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix the 21 findings of the 2026-12-05 repo audit, one commit per fix.

**Architecture:** Each task is a local fix at the place the audit names; no new layers. Signature changes that ripple (`display_field` → `Result<bool>`, `locked::LEN` made public) are each owned by one task that updates every caller. The SSH listener gets one small wrapper type because the library offers no other hook.

**Tech Stack:** Rust 2021 (MSRV 1.82, toolchain via mise), tokio, ssh-agent-lib 0.6.0, argon2 0.6.0, arboard 3.7, clap, POSIX sh / bash scripts.

**Spec:** `docs/superpowers/specs/2026-12-05-repo-audit-2.md`. Its "Review corrections" section overrides the fix text of the numbered findings.

## Global Constraints

- One commit per task, on the current branch (`main`). Never push, tag or release.
- Conventional Commits (`fix(scope): …`, `refactor(scope): …`, `build(deps): …`), lowercase subject. End each message with the `Claude-Session:` trailer from the session.
- Each commit adds its own bullet to `## [Unreleased]` in `CHANGELOG.md`, under the heading that fits (`## 🔒 Security`, `## 🐛 Fixed`, `## 🔧 Changed`), same emoji-bullet, plain-English style as 1.17.2. Create the heading if missing.
- Green before every commit: `cargo test --all-features` and `mise run lint` (clippy `-Dwarnings` + `cargo fmt --check`). The last task runs `mise run ci`.
- MSRV 1.82: no std APIs newer than that.
- No new crates in the build (`zeroize` is already a direct dependency).
- Run `shellcheck` on any script you touch.
- Out of scope: everything in `docs/backports.md`, and the spec's "Left out" items other than #21.
- Use absolute paths for recursive tools (`grep -r`, `find`).

## Review Focus

1. A pinentry description that contains `_`, such as `"API key client__id"`, still shows `client_id`, because only `%`, CR and LF are escaped. Test in Task 1.
1. `rbw get x` on an entry whose password exists, with no `-c`, prints it and exits 0 as before. Only a missing value or a failed copy exits non-zero. Test in Task 2.
1. `git credential fill` with `username=` already sent prints only `password=`. Without it, it prints `username=` only when the entry has one, and never aborts on a missing username. Check in Task 3.
1. A SecureNote with `--full` prints its notes exactly once, followed by its custom fields. Test in Task 18.
1. An SSH sign request for a good key still succeeds when an earlier entry has a broken public key. A broken private key on the matching entry still errors. Test in Task 6.

______________________________________________________________________

### Task 0: Commit the spec and plan

- [ ] **Step 1: Commit**

```bash
git add docs/superpowers/specs/2026-12-05-repo-audit-2.md docs/superpowers/plans/2026-12-05-audit-2-fixes.md
git commit -m "docs: second repo audit and fix plan"
```

______________________________________________________________________

### Task 1: Escape pinentry text (finding 1)

**Files:** Modify `src/pinentry.rs:56-70` (+ test module)

**Interfaces:** Produces `fn assuan_escape(s: &str) -> String` (private to `pinentry.rs`).

- [ ] **Step 1: Failing test** `test_assuan_escape`:

```rust
assert_eq!(assuan_escape("a%b\r\nc"), "a%25b%0D%0Ac");
assert_eq!(assuan_escape("API key client__id"), "API key client__id");
```

- [ ] **Step 2:** `cargo test --all-features assuan_escape` → FAIL (not defined).
- [ ] **Step 3:** Implement `assuan_escape`, replacing `%` first. Apply it to `prompt`, `desc` and `err` in the `SETPROMPT/SETDESC/SETERROR` writes.
- [ ] **Step 4:** Tests pass, lint green.
- [ ] **Step 5:** CHANGELOG under 🔒 Security. Commit `fix(pinentry): escape prompt, description and error text`.

______________________________________________________________________

### Task 2: `get` and `code` fail when nothing was shown (finding 9)

**Files:** Modify `src/bin/rbw/commands.rs` (`display_field` method ~:430-565, its callers ~:1330-1340, `code` ~:1467, test ~:2874-2891)

**Interfaces:** Produces `fn display_field(&self, field: &str, clipboard: bool) -> anyhow::Result<bool>`: `Ok(false)` = no such field, `Ok(true)` = shown or copied, `Err` = TOTP generation failed or the copy failed. Task 18 adds arms to this method.

- [ ] **Step 1: Failing tests:**
  - Update `test_display_field_password_missing_is_not_found` to `assert!(!cipher.display_field("password", false).unwrap())`.
  - Add `test_display_field_bad_totp_is_error`: a Login with `totp: Some("otpauth://totp/x?secret=JBSWY3DP&algorithm=nope")` → `cipher.display_field("totp", false).is_err()`.
- [ ] **Step 2:** Run them → FAIL (type mismatch / TOTP returns `true`).
- [ ] **Step 3:** Implement:
  - The TOTP arm returns `Err(e)` instead of `eprintln!` + `true`; its `let Some(totp) = totp else { return false }` becomes `return Ok(false)`.
  - The final `value.is_some_and(...)` becomes: `None` → `Ok(false)`; `val_display_or_store` false → `Err(anyhow!("couldn't copy field '{field}'"))`; otherwise `Ok(true)`. Update the doc comment.
  - In `get`: `if !decrypted.display_field(field, clipboard)? { bail!("no field …") }` (message unchanged), and `if !decrypted.display_short(&desc, clipboard) { bail!("nothing to show for '{desc}'") }`.
  - In `code`: `if !val_display_or_store(..) { bail!("couldn't copy the totp code") }`.
  - Two stderr lines are intended: the specific reason (already printed by `display_short`/`val_display_or_store`) and the short summary from `bail!`.
  - Grep all `display_field(`/`display_short(`/`val_display_or_store(` callers; other callers keep ignoring the result.
- [ ] **Step 4:** Tests pass, lint green.
- [ ] **Step 5:** CHANGELOG 🐛 Fixed. Commit `fix(get): exit non-zero when nothing was shown or copied`.

______________________________________________________________________

### Task 3: git-credential-rbw stops parsing `--full` (finding 2)

**Files:** Modify `bin/git-credential-rbw:22-30`

**Interfaces:** Consumes Task 2 (`rbw get` exits non-zero when there is no password).

- [ ] **Step 1: Failing check** (scratchpad, not committed): put a fake `rbw` first on `PATH`. It prints `Username: bob` for `--full` and exits 1 for a plain `get`, to model "no password". Run `printf 'protocol=https\nhost=example.com\n\n' | sh bin/git-credential-rbw get`. Expected now: `password=Username: bob`.
- [ ] **Step 2: Fix.** Replace the lookup and `sed` with:
  - With `user` set: `password=$(rbw get "$url" "$user")`. If that fails, clear `user` and take the no-user path, so the printed username always belongs to the printed password.
  - Without `user`: `password=$(rbw get "$url") || exit`, then `user=$(rbw get -f username "$url" 2>/dev/null) || user=`.
  - Output `printf 'password=%s\n'`, and `printf 'username=%s\n'` only when `user` was looked up here and is non-empty. Never print `host=`.
- [ ] **Step 3:** The fake now yields no output and exits 1. With a fake that returns `pw` / `bob`, the output is `password=pw` and `username=bob`. With `username=alice` sent and found, the output is only `password=pw`; when only the no-user lookup succeeds, it also prints that entry's `username=`. `shellcheck bin/git-credential-rbw` is clean.
- [ ] **Step 4:** CHANGELOG 🔒 Security. Commit `fix(git-credential): read password and username with plain get`.

______________________________________________________________________

### Task 4: `get --full -c` copies only the main value (finding 3)

**Files:** Modify `src/bin/rbw/commands.rs` `display_long` (~:567-735)

- [ ] **Step 1:** In `display_long`, every free-function `display_field(name, value, clipboard)` call passes `false`; only `self.display_short(desc, clipboard)` keeps `clipboard`. No test (output to stdout/clipboard); reviewer checks every call site in the function.
- [ ] **Step 2:** Tests and lint green.
- [ ] **Step 3:** CHANGELOG 🐛 Fixed. Commit `fix(get): --full --clipboard copies only the password`.

______________________________________________________________________

### Task 5: Strip escape codes from errors (finding 8)

**Files:** Modify `src/bin/rbw/commands.rs` (`strip_unprintable` → `pub(crate)`, `:890`), `src/bin/rbw/main.rs:562`

- [ ] **Step 1:** In `main.rs`: `eprintln!("{}", commands::strip_unprintable(&format!("{e:#}")))`. In `val_display_or_store` (`:890`), apply the same to the clipboard error. Use the path `main.rs` already uses for `commands`.
- [ ] **Step 2:** (`test_strip_unprintable` already covers the stripping.) Tests and lint green. CHANGELOG 🔒 Security. Commit `fix(cli): strip control characters from error messages`.

______________________________________________________________________

### Task 6: SSH keys: one bad entry no longer breaks the rest (finding 6)

**Files:** Modify `src/bin/rbw-agent/actions.rs:902-962`, `src/bin/rbw-agent/ssh_agent.rs:43-55`

- [ ] **Step 1:** In `get_ssh_public_keys`, a failed `decrypt_cipher` → `log::warn!("skipping ssh key '{}': {e:#}", entry.id)`, then `continue`.
- [ ] **Step 2:** In `find_ssh_private_key`, a public-key decrypt or `from_openssh` error → warn and `continue`. The private-key decrypt/parse for the **matching** entry keeps `?`.
- [ ] **Step 3:** In `request_identities`, change `.map(...).collect()` to `filter_map`, warning on a parse error, and wrap the result in `Ok(...)`.
- [ ] **Step 4:** Extract `fn identities(keys: Vec<String>) -> Vec<ssh_agent_lib::proto::Identity>` from `request_identities` and test it in `ssh_agent.rs`: `test_identities_skips_bad_key` with one valid ed25519 OpenSSH public key and one `"garbage"` → length 1.
- [ ] **Step 5:** Tests and lint green. CHANGELOG 🐛 Fixed. Commit `fix(ssh-agent): skip ssh keys that fail to decrypt or parse`.

______________________________________________________________________

### Task 7: SSH listener survives accept errors (finding 5)

**Files:** Modify `src/bin/rbw-agent/ssh_agent.rs:20-31`

**Interfaces:** Produces `struct RetryListener(tokio::net::UnixListener)` (`#[derive(Debug)]`, private).

- [ ] **Step 1:** Implement `#[ssh_agent_lib::async_trait] impl ssh_agent_lib::agent::ListeningSocket for RetryListener`, with `type Stream = tokio::net::UnixStream`. `accept` loops: on `Ok((s, _))` it returns `s`. On `Err` it does `log::warn!("failed to accept ssh-agent connection: {e}")` and `tokio::time::sleep(100ms)`, matching `rbw-agent/agent.rs:74-77`.
- [ ] **Step 2:** Implement `impl ssh_agent_lib::agent::Agent<RetryListener> for SshAgent { fn new_session(&mut self, _: &UnixStream) -> impl Session { self.clone() } }`. Check the trait signature in `~/.cargo/registry/src/*/ssh-agent-lib-0.6.0/src/agent.rs:420`.
- [ ] **Step 3:** `run` passes `RetryListener(listener)` to `listen`.
- [ ] **Step 4:** Build, tests and lint green. CHANGELOG 🐛 Fixed. Commit `fix(ssh-agent): keep running when accepting a connection fails`.

______________________________________________________________________

### Task 8: One bad org key no longer blocks unlock (finding 7)

**Files:** Modify `src/actions.rs:120-127`

- [ ] **Step 1:** Parsing, decrypting or `Keys::new` failing for one org → `log::warn!("skipping organization {org_id}: {e}")`, then `continue`. Use a small closure or `match` so all three errors share one branch.
- [ ] **Step 2:** If `src/actions.rs` has a unit-testable path, add `test_unlock_skips_bad_org_key` (one valid org, one `"2.garbage"` org → `Ok`, one key). Otherwise the reviewer checks it by reading.
- [ ] **Step 3:** Green. CHANGELOG 🐛 Fixed. Commit `fix(unlock): skip organization keys that fail to decrypt`.

______________________________________________________________________

### Task 9: SSH-started unlock arms the lock timer (finding 4)

**Files:** Modify `src/bin/rbw-agent/actions.rs:892-897`, `:928-933`

- [ ] **Step 1:** In `get_ssh_public_keys` and `find_ssh_private_key`, add `state.lock().await.set_timeout();` right after `unlock_state(...).await?;`. Keep the existing one before it, so a request also resets the timer when no unlock is needed.
- [ ] **Step 2:** Green. CHANGELOG 🐛 Fixed. Commit `fix(ssh-agent): restart the lock timer after an ssh-triggered unlock`.

______________________________________________________________________

### Task 10: Only one unlock prompt at a time (finding 10)

**Files:** Modify `src/bin/rbw-agent/actions.rs:455-469`

- [ ] **Step 1:** `static UNLOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());`. In `unlock_state`, take `let _guard = UNLOCK.lock().await;` before the `needs_unlock()` check. The check after the lock is the re-check, because a waiting caller sees the unlocked state. Don't hold it in the reprompt path. Comment why: concurrent CLI calls would each open a prompt. (If the first prompt is cancelled, each waiting caller opens its own prompt in turn; accepted.)
- [ ] **Step 2:** Green. CHANGELOG 🐛 Fixed. Commit `fix(agent): open one unlock prompt for concurrent requests`.

______________________________________________________________________

### Task 11: Wipe Argon2 and HMAC memory (finding 12)

**Files:** Modify `Cargo.toml:19,33`, `src/identity.rs:66-84`

- [ ] **Step 1:** `argon2 = { version = "0.6.0", features = ["zeroize"] }`, and `hmac = { version = "0.13.0", features = ["zeroize"] }`. `zeroize` is already a direct dependency.
- [ ] **Step 2:** Replace `hash_password_into` with `hash_password_into_with_memory`. Use `let mut blocks = zeroize::Zeroizing::new(vec![argon2::Block::default(); params.block_count()]);`, keeping `params` in a local before building `Argon2`. The `Zeroizing` wipes the blocks on drop. (`vec!` aborts on OOM instead of returning `Error::Argon2`; memory is capped at 1024 MiB, so accepted.)
- [ ] **Step 3:** The existing `identity.rs` tests (known-answer) pass unchanged; this proves the output is the same. `cargo tree -e features -i argon2` shows `zeroize`. `cargo deny check` is green (`mise run deny`).
- [ ] **Step 4:** CHANGELOG 🔒 Security. Commit `fix(kdf): wipe argon2 and hmac working memory`.

______________________________________________________________________

### Task 12: Oversized ciphertext errors instead of panicking (finding 11)

**Files:** Modify `src/locked.rs:3` (`pub(crate) const LEN`), `src/cipherstring.rs:150-170`

- [ ] **Step 1: Failing test** in `cipherstring.rs`, `test_oversized_ciphertext_is_error`: make `Keys` from a 64-byte `locked::Vec` (`Keys::new`), then `CipherString::encrypt_symmetric(&keys, &[0; 5000])?.decrypt_locked_symmetric(&keys)` is `Err`, no panic. Add a `#[cfg(test)] mod test` if the file has none.
- [ ] **Step 2:** Run → panics ("locked::Vec capacity exceeded").
- [ ] **Step 3:** Run `decrypt_common_symmetric` (MAC check) first. Then `if ciphertext.len() > crate::locked::LEN` → `Err(Error::InvalidCipherString { reason: "ciphertext too large".into() })`. Only after that `extend`. `locked::Vec::extend` keeps its assert.
- [ ] **Step 4:** Green. CHANGELOG 🐛 Fixed. Commit `fix(crypto): reject ciphertext too large for locked memory`.

______________________________________________________________________

### Task 13: Clipboard reports failure and frees the lock (finding 13, part 1)

**Files:** Modify `src/bin/rbw-agent/actions.rs:716-731`

- [ ] **Step 1:** If `state.clipboard` is `None`, return `Err(anyhow!("no clipboard available"))`. Call `drop(state)` before `respond_ack`.
- [ ] **Step 2:** Green. CHANGELOG 🐛 Fixed. Commit `fix(agent): fail clipboard copy when there is no clipboard`.

______________________________________________________________________

### Task 14: Clear a copied secret after 45 s (finding 13, part 2)

**Files:** Modify `src/bin/rbw-agent/actions.rs` `clipboard_store` (inside `#[cfg(feature = "clipboard")]`)

- [ ] **Step 1:** After a successful `set_text`, `tokio::spawn` a task that sleeps `CLIPBOARD_CLEAR_AFTER = Duration::from_secs(45)`. It then locks the state, and if `clipboard.get_text().ok().as_deref() == Some(text)`, calls `clipboard.clear()` (or `set_text("")` if `clear` is unavailable). It ignores errors. The task owns the text as `zeroize::Zeroizing<String>`. Add `// shortcut: copying the same text again within 45 s is cleared by the first timer; add a generation counter if users hit it.`
- [ ] **Step 2:** Green. CHANGELOG 🔒 Security, mentioning the 45 s and "only if unchanged". Commit `feat(agent): clear copied secrets from the clipboard after 45 seconds`.

______________________________________________________________________

### Task 15: Don't log raw requests (finding 14)

**Files:** Modify `src/bin/rbw-agent/sock.rs:43-44`

- [ ] **Step 1:** serde errors echo string values (`invalid type: string "hunter2"`), so return `format!("failed to parse message ({:?} error at line {} column {})", e.classify(), e.line(), e.column())` with no value text. This string is sent back to the client and logged by `send`.
- [ ] **Step 2:** Green. CHANGELOG 🔒 Security. Commit `fix(agent): keep request contents out of parse errors`.

______________________________________________________________________

### Task 16: Editor leaves no plaintext behind (finding 15)

**Files:** Modify `src/edit.rs:20-95`

- [ ] **Step 1:** In the vim/nvim branch (`src/edit.rs:52-56`, which already passes `-n`), add the two args `-c` and `set noundofile nobackup nowritebackup`. Known limit: an `EDITOR` with spaces takes the `/bin/sh` branch and gets no flags.
- [ ] **Step 2:** Replace the `unwrap()`s on tempdir, create, write, open and read with `?`. Add `Error::EditTempFile { err: std::io::Error }` and `Error::EditNotUtf8` to `src/error.rs`. Read with `std::fs::read` + `String::from_utf8` → error "edited file is not valid UTF-8".
- [ ] **Step 3:** Green. CHANGELOG 🔒 Security. Commit `fix(edit): keep vim from writing undo and backup files`.

______________________________________________________________________

### Task 17: Coalesce notification syncs (finding 16)

**Files:** Modify `src/bin/rbw-agent/agent.rs:106-118`

- [ ] **Step 1:** Two `static AtomicBool`s: `SYNC_RUNNING` and `SYNC_AGAIN`. On `Event::Sync`, if `SYNC_RUNNING.swap(true)` was already true, set `SYNC_AGAIN` and spawn nothing. Otherwise spawn a loop: sync, and repeat while `SYNC_AGAIN.swap(false)`. Then `SYNC_RUNNING.store(false)`, and loop again if `SYNC_AGAIN.swap(false) && !SYNC_RUNNING.swap(true)`, which closes the race; `sync_interval = 0` means no timer catches a dropped event. The client `Action::Sync` path is untouched.
- [ ] **Step 2:** Green. CHANGELOG 🐛 Fixed. Commit `fix(agent): run one background sync at a time`.

______________________________________________________________________

### Task 18: `--full` shows custom fields on every type (finding 17)

**Files:** Modify `src/bin/rbw/commands.rs` `display_long`

- [ ] **Step 1:** Each match arm only computes `displayed` from its own type's fields. After the `match`, there is one loop over `self.fields` (`display_field(name, value, false)`). Then the notes print (blank line if `displayed`), **skipped for `SecureNote`**, whose `display_short` already printed them. Remove the four in-arm copies.
- [ ] **Step 2:** If stdout can be captured in tests, add `test_display_long_secure_note_notes_once`; otherwise the reviewer checks by reading.
- [ ] **Step 3:** Green. CHANGELOG 🐛 Fixed. Commit `fix(get): --full shows custom fields for cards, identities and notes`.

______________________________________________________________________

### Task 19: Identity sub-fields work; drop `IdentityName` (finding 18)

**Files:** Modify `src/bin/rbw/commands.rs` (`Field` enum ~:50-150, `display_field` Identity arm ~:487-536, `display_fields_list` Identity arm)

**Interfaces:** Consumes Task 2's `display_field -> anyhow::Result<bool>`.

- [ ] **Step 1: Failing test** `test_display_field_identity_parts`: an Identity with `first_name: Some("Ann")`, `address2: Some("Apt 2")` → `display_field("first_name", false).unwrap()` and `display_field("address2", false).unwrap()` are `true`, and `display_field("middle_name", false).unwrap()` is `false`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Add arms for `Title`, `FirstName`, `MiddleName`, `LastName`, `Address1`, `Address2` and `Address3`. Add the same names to `display_fields_list`'s Identity arm, only when set. Delete `Field::IdentityName` from the enum, `from_str` and `as_str`.
- [ ] **Step 4:** Green. CHANGELOG 🐛 Fixed. Commit `fix(get): find identity name and address parts with --field`.

______________________________________________________________________

### Task 20: Helper scripts handle any entry name (finding 19)

**Files:** Modify `bin/rbw-fzf`, `bin/rbw-rofi`, `bin/pass-import`

- [ ] **Step 1:** `rbw-fzf`: list `id,name,user,folder`. Build a tab-separated `id<TAB>folder/name/user` line, pick with `fzf -d '\t' --with-nth=2..`, take the id with `cut -f1` and run `rbw get "$id"` if non-empty. No `xargs`.
- [ ] **Step 2:** `rbw-rofi`: list `id,folder,name,user`. Show the label, take the id from the chosen line with `cut -f1` (use rofi `-display-columns 2,3,4 -display-column-separator '\t'`, rofi ≥1.7), then `rbw get "$id" | xclip -l 1`.
- [ ] **Step 3:** `pass-import`: `printf '%s\n'` in place of every `echo "$pw"` and `echo "$entry"`, and `pass git ls-files | grep '\.gpg$' | sed 's/\.gpg$//' | while IFS= read -r entry; do …; done`. Read `pw` with `pass show "$entry" </dev/null` so it doesn't eat the loop's stdin.
- [ ] **Step 4:** `shellcheck` on all three is clean. Run a scratchpad check with a fake `rbw` printing a name with a space and a `'`, and confirm the right id reaches `rbw get`.
- [ ] **Step 5:** CHANGELOG 🐛 Fixed. Commit `fix(scripts): pass entry ids, not names, and keep backslashes in imports`.

______________________________________________________________________

### Task 21: Reprompt list comes from the server, not the disk (finding 21)

**Files:** Modify `src/bin/rbw-agent/actions.rs:610-620`, `src/bin/rbw-agent/state.rs` (one field, comment at `:69-76`)

- [ ] **Step 1:** Add `pub reprompt_sync_failed_at: Option<std::time::Instant>` to `State`.
- [ ] **Step 2:** Restructure the `needs_reprompt` block in `decrypt_cipher`. The guard must be dropped before syncing, because `sync` locks state at `:579`; `sync` never calls `decrypt_cipher`, so there is no recursion.
  - If initialized → read the set as today.
  - If not initialized and the last failure was under 60 s ago → `needs_reprompt = true` with no sync.
  - Otherwise → `tokio::time::timeout(Duration::from_secs(5), crate::actions::sync(None, state.clone()))`. On success, re-lock and read the set. On error or timeout, record `reprompt_sync_failed_at = Some(now)`, `log::warn!`, and set `needs_reprompt = true` (fail closed: never trust the disk copy). `initialized` stays false.
  - Remove the disk `load_db()` seeding here.
- [ ] **Step 3:** Update the `state.rs:69-76` comment: the set is only ever filled from a sync; until one succeeds, every decrypt asks for the master password.
- [ ] **Step 4:** Green. CHANGELOG 🔒 Security. It must say that while rbw can't sync (offline, or the login expired), every value it decrypts asks for the master password, until a sync succeeds or `rbw login`. Commit `fix(agent): never take the reprompt list from the disk copy`.

______________________________________________________________________

### Task 22: Share the add/generate flow and the `desc` text (finding 20)

**Files:** Modify `src/bin/rbw/commands.rs` (`add` ~:1510-1565, `generate` ~:1569-1620, `desc` blocks at ~:1317, 1457, 1637, 1784, 1822)

**Interfaces:** Produces `fn entry_desc(needle: &Needle, user: Option<&str>) -> String` and one private `fn add_login(...)` holding the shared encrypt-name/username/uris → `folder_id` → `actions::add` → `sync` steps. Its parameters are whatever the two callers pass today.

- [ ] **Step 1:** Extract both. The five `desc` sites call `entry_desc`. `add` and `generate` call `add_login`. Behaviour is unchanged.
- [ ] **Step 2:** Existing tests and lint green.
- [ ] **Step 3:** CHANGELOG 🔧 Changed ("no behaviour change"). Commit `refactor(cli): share the add flow and entry description`.

______________________________________________________________________

### Task 23: Wrap up

- [ ] **Step 1:** `mise run ci` green.
- [ ] **Step 2:** Add the 21 findings to `docs/backports.md` in the same form the 2026-12-04 audit used, marked done, with their commits.
- [ ] **Step 3:** Commit `docs: record the second audit fixes in the backport ledger`.
