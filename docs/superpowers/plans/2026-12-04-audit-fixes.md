# Repo Audit Fixes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix the 20 approved findings of the 2026-12-04 repo audit, one commit per fix.

**Architecture:** Each task is a local fix at the place the audit names; no new layers. Shared helpers are added only where the audit found copies (`blocking_client`, `custom_field`, `prompt_master_password`, `folder_id`). Signature changes that ripple (`Keys::new`, the token-refresh actions, `find_entry_raw`) are each owned by one task that updates every caller.

**Tech Stack:** Rust 2021 (MSRV 1.82, toolchain via mise), tokio, reqwest (blocking + async), clap, totp-rs, bash/sh scripts.

**Spec:** `docs/superpowers/specs/2026-12-04-repo-audit.md`

## Global Constraints

- One commit per task, on the current branch (`main`). Never push, tag or release.
- Conventional Commits (`fix(scope): …`, `refactor(scope): …`, `build(deps): …`), lowercase subject.
- Each commit adds its own bullet to `## [Unreleased]` in `CHANGELOG.md`, under the heading that fits (`## 🔒 Security`, `## 🐛 Fixed`, `## 🔧 Changed`), same emoji-bullet style as 1.17.1. Create the heading under `[Unreleased]` if missing. Lean-only tasks (19–24) share one `## 🔧 Changed` heading.
- Green before every commit: `cargo test --all-features` and `mise run lint` (clippy `-Dwarnings` + `cargo fmt --check`). Final task runs `mise run ci`.
- MSRV 1.82: no std APIs newer than that.
- `bin/` scripts and `completion/` are upstream-owned; Tasks 1 and 2 edit them deliberately. Run `shellcheck` on any script you touch.
- Out of scope (tracked in `docs/backports.md`): doy#391, doy#392, doy#401, client-version header, RUSTSEC ignores.
- Run shell commands with absolute paths for recursive tools (`grep -r`, `find`).

## Review Focus

1. A completion candidate containing spaces, `*` or `$(...)` → offered verbatim, never expanded or globbed. Test in Task 1.
1. `rbw rm <uuid>` and `rbw rm <exact name>` still work; `rbw rm <substring>` now fails with "no entry found". Test in Task 3.
1. A note line that is identical to a help line is removed (accepted); any other `#` line is kept, and an unchanged edit round-trips byte-for-byte. Test in Task 4.
1. The refresh itself fails (bad refresh token) → no tokens returned, original error kept, `RefreshTokenInvalid` handling in the agent unchanged. Covered by Task 12's caller rewrite; reviewer checks `src/bin/rbw-agent/actions.rs` sync.
1. `steam://SECRET` and `otpauth://totp/x?secret=…` without period/digits keep working after the TOTP changes. Test in Task 16.

______________________________________________________________________

### Task 0: Commit the spec and plan

**Files:** `docs/superpowers/specs/2026-12-04-repo-audit.md`, `docs/superpowers/plans/2026-12-04-audit-fixes.md`

- [ ] **Step 1: Commit**

```bash
git add docs/superpowers/specs/2026-12-04-repo-audit.md docs/superpowers/plans/2026-12-04-audit-fixes.md
git commit -m "docs: repo audit findings and fix plan"
```

______________________________________________________________________

### Task 1: Bash completion must not expand entry names (finding 1)

**Files:** Modify `src/bin/rbw/completion/rbw.bash:71-80`

- [ ] **Step 1: Write the failing check** (scratchpad script, not committed)

```bash
SCRATCH=/private/tmp/claude-501/-Users-dhorkhover-dev-oss-github-com-DimkaGorhover-rbw/1639992b-a368-4a4e-bbf8-60f16b02a5eb/scratchpad
cat > "$SCRATCH/compl.sh" <<'EOF'
rbw() { printf '%s\t\n' '$(echo INJECTED >&2)' 'git hub' 'a*'; }
source /Users/dhorkhover/dev/oss/github.com/DimkaGorhover/rbw/src/bin/rbw/completion/rbw.bash
COMP_WORDS=(rbw get ""); COMP_CWORD=2; _rbw_wrapper
printf '[%s]\n' "${COMPREPLY[@]}"
COMP_WORDS=(rbw get "-"); COMP_CWORD=2; _rbw_wrapper
printf '[%s]\n' "${COMPREPLY[@]}"
EOF
/opt/homebrew/bin/bash "$SCRATCH/compl.sh"   # macOS /bin/bash 3.2 has no mapfile
```

Expected now: `INJECTED` on stderr, `git hub` split into two candidates.

- [ ] **Step 2: Fix**

Add `o q` to the `local` list. Replace `COMPREPLY=( $(compgen -W "${opts[*]}" -- "$cur") )` with a loop that matches `$cur` against the raw name and inserts it shell-quoted, so the name lands on the command line as one literal word:
`for o in "${opts[@]}"; do [[ -n $o && $o == "$cur"* ]] || continue; printf -v q '%q' "$o"; COMPREPLY+=("$q"); done`.
The `-*` branch builds `res` as one space-separated line; make it newline-separated (`res=$(printf '%s\n' -f --field --full --raw --clipboard -i --ignorecase -h --help)$'\n'"$res"`, and `--folder` likewise) so `mapfile` yields one option per element.

- [ ] **Step 3: Verify**

Run the script again (bash 5). Expected: no `INJECTED`; candidates `[\$\(echo\ INJECTED\ \>\&2\)]`, `[git\ hub]`, `[a\*]`; with `-` the options one per element. Also check the `--folder` and `--folder =` branches by hand. `shellcheck -s bash src/bin/rbw/completion/rbw.bash` shows no new warnings.

- [ ] **Step 4: Commit** — `fix(completion): never expand vault entry names in bash completion` (+ 🔒 Security bullet)

______________________________________________________________________

### Task 2: git-credential-rbw looks up the full URL only (finding 2)

**Files:** Modify `bin/git-credential-rbw:19-30`

- [ ] **Step 1: Fix** — the `for arg in` list keeps only `"${protocol:+$protocol://}$host${path:+/$path}"`. Drop the loop: two lookups (with `$user`, then without) and `|| exit`. Remove the now-unused `host2` and the `#shellcheck disable=2154` line if nothing needs it.
- [ ] **Step 2: Verify** — `shellcheck bin/git-credential-rbw` clean; with a stub `rbw` executable first on `PATH` (in the scratchpad) that logs its args to a file and exits 1, `printf 'protocol=https\nhost=example.co\n\n' | sh bin/git-credential-rbw get` calls `rbw get --full https://example.co` only.
- [ ] **Step 3: Commit** — `fix(git-credential): drop host-name fallbacks that matched lookalike hosts` (+ 🔒 Security bullet noting users whose entries have no URI must add one)

______________________________________________________________________

### Task 3: `rbw rm` matches exactly and moves to trash (finding 3)

**Files:** Modify `src/bin/rbw/commands.rs` (`find_entry_raw` ~2136, `find_entry_undecrypted` ~2075, `find_entry` ~2054, `remove` ~1911, test helpers ~4240-4300), `src/api.rs:1355-1372`

**Interfaces:**

- Produces: `fn find_entry_raw(entries, needle, username, folder, ignore_case, exact_only: bool)`; `fn find_entry_undecrypted(db, needle, username, folder, ignore_case, archived, exact_only: bool)`. Only `remove` passes `true`.

- [ ] **Step 1: Failing test** in the `commands.rs` test module:

```rust
#[test]
fn test_find_entry_exact_only() {
    let entries = &[make_entry("github-work", None, None, &[])];
    assert!(find_entry_raw(entries, &parse_needle("github").unwrap(), None, None, false, false).is_ok());
    let err = find_entry_raw(entries, &parse_needle("github").unwrap(), None, None, false, true).unwrap_err();
    assert!(err.to_string().contains("no entry found"));
    assert!(find_entry_raw(entries, &parse_needle("github-work").unwrap(), None, None, false, true).is_ok());
}
```

(Use the existing fixture helper the other `test_find_*` tests use.)

- [ ] **Step 2: Run** `cargo test --all-features test_find_entry_exact_only` → compile error (arity).
- [ ] **Step 3: Implement** — loop over `if exact_only { &[true][..] } else { &[true, false] }`. Add `false` to every other caller and the three test helpers. In `Client::remove` send `PUT {api}/ciphers/{id}/delete` (soft delete) instead of `DELETE`; keep the status handling.
- [ ] **Step 4: Run** `cargo test --all-features` → PASS.
- [ ] **Step 5: Commit** — `fix(remove): match the entry exactly and move it to the trash` (+ 🔒 Security / data-loss bullet)

______________________________________________________________________

### Task 4: `rbw edit` keeps `#` lines in notes (finding 4)

**Files:** Modify `src/bin/rbw/commands.rs` (`HELP_PW`, `HELP_NOTES` ~1248, `parse_editor` ~2746, its 3 callers ~1616, 1845, 1878)

**Interfaces:**

- Produces: `fn parse_editor(contents: &str, help: &str) -> (Option<String>, Option<String>)` — drops only lines equal to a non-empty line of `help`; an empty first line gives `None` for the password.

- [ ] **Step 1: Failing tests**

```rust
#[test]
fn test_parse_editor_keeps_hash_lines() {
    let text = format!("pw\n\n# Backup codes\n1234\n{HELP_PW}");
    assert_eq!(parse_editor(&text, HELP_PW), (Some("pw".into()), Some("# Backup codes\n1234".into())));
}
#[test]
fn test_parse_editor_empty_password_is_none() {
    assert_eq!(parse_editor(&format!("\n\nnote\n{HELP_PW}"), HELP_PW), (None, Some("note".into())));
}
#[test]
fn test_parse_editor_piped_without_help() {
    assert_eq!(parse_editor("pw\n# not help\n", HELP_PW), (Some("pw".into()), Some("# not help".into())));
}
```

- [ ] **Step 2: Run** → compile error.
- [ ] **Step 3: Implement** — keep the existing skip-blank-lines-after-password rule. Change the last help line in both constants to `# These help lines will be removed.` Update the 3 callers to pass `HELP_PW` / `HELP_NOTES`.
- [ ] **Step 4: Run** `cargo test --all-features` → PASS.
- [ ] **Step 5: Commit** — `fix(edit): keep note lines that start with #` (+ 🐛 Fixed bullet)

______________________________________________________________________

### Task 5: Zero sync interval stays off (finding 5)

**Files:** Modify `src/bin/rbw-agent/state.rs:52-54`

`Timeout` also drives the lock timer, so the guard goes in `State::set_sync_timeout`, not in `Timeout::set` (a zero there must not mean "never lock"). Keep the `main.rs:30` guard.

- [ ] **Step 1: Implement** — `if !self.sync_timeout_duration.is_zero() { self.sync_timeout.set(self.sync_timeout_duration); }`.
- [ ] **Step 2: Test** — `cargo test --all-features` (no unit test: building a `State` needs the whole agent setup).
- [ ] **Step 3: Commit** — `fix(agent): sync_interval 0 no longer syncs nonstop after a push notification`

______________________________________________________________________

### Task 6: One configured blocking HTTP client (finding 6)

**Files:** Modify `src/api.rs:828-879` and the 7 `reqwest::blocking::Client::new()` sites

**Interfaces:**

- Produces: `fn default_headers() -> reqwest::header::HeaderMap` (`Bitwarden-Client-Name` and `Device-Type` only), `fn identity(&self) -> Result<Option<reqwest::Identity>>` (reads the PEM with `std::fs::read`, same `Error::LoadClientCert` / `CreateReqwestClient`), `fn blocking_client(&self) -> Result<reqwest::blocking::Client>`, and `fn reqwest_client(&self) -> Result<reqwest::Client>` (no longer `async`: clippy pedantic `unused_async`; drop the `.await` at its 6 call sites). Use `reqwest::header` types, not `axum::http` (Task 20 relies on this).

- `Bitwarden-Client-Version` stays on the async client only: the blocking writes send none today, and a version value is a pending backport (`docs/backports.md`, pschmitt 46186ec6) known to cause server rejections.

- [ ] **Step 1: Implement** — both builders: `.user_agent(..).default_headers(default_headers())`, `.identity(id)` when `Some`; the async one inserts the version header on top. Replace all 7 `Client::new()`.

- [ ] **Step 2: Test** — `cargo test --all-features`; `grep -n "blocking::Client::new" src/api.rs` → no output.

- [ ] **Step 3: Commit** — `fix(api): use the client certificate and default headers for every request`

______________________________________________________________________

### Task 7: Pinentry parse error never echoes the password (finding 7)

**Files:** Modify `src/pinentry.rs:153-158`

- [ ] **Step 1: Failing test** next to `test_read_password`:

```rust
#[test]
fn test_parse_error_hides_later_lines() {
    let mut buf = [0; 64];
    let err = tokio::runtime::Runtime::new().unwrap()
        .block_on(read_password(0, &mut buf, &b"# comment\nD hunter2\nOK\n"[..])).unwrap_err();
    let msg = err.to_string();
    assert!(!msg.contains("hunter2"), "{msg}");
}
```

- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement** — `out` = lossy UTF-8 of `data[..nl]` only.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** — `fix(pinentry): keep the reply out of parse errors` (+ 🔒 Security bullet)

______________________________________________________________________

### Task 8: Upper bound on server KDF iterations (finding 8)

**Files:** Modify `src/identity.rs:28-35`, test `test_kdf_out_of_range_is_rejected` (~161)

- [ ] **Step 1: Failing test lines** — in `test_kdf_out_of_range_is_rejected` assert `Pbkdf2` with `2_000_001` and `Argon2id` with iterations `11` (memory 15, parallelism 1) are rejected. Assert acceptance of the bounds through `check_kdf` directly (`check_kdf("i", Some(2_000_000), 5_000..=2_000_000).is_ok()`), never by running a 2M-iteration hash in the test.
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement** — ranges `5_000..=2_000_000` and `1..=10`; extend the comment: these are Bitwarden's server maxima; Vaultwarden only enforces minimums, so a Vaultwarden account set above them through the API would be refused.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** — `fix(kdf): refuse server kdf iterations above bitwarden's maximum` (+ 🔒 Security bullet that names the Vaultwarden caveat)

______________________________________________________________________

### Task 9: Memory-lock failures never panic (finding 9)

**Files:** Modify `src/locked.rs:16-17`

- [ ] **Step 1: Implement** — `Some(true) => { let _ = data.lock(); }` with a one-line comment (lock limit reached; memory stays usable, just swappable).
- [ ] **Step 2: Test** — `cargo test --all-features` (no reliable unit test: depends on `ulimit -l`).
- [ ] **Step 3: Commit** — `fix(locked): don't panic when the locked-memory limit is reached`

______________________________________________________________________

### Task 10: Reject keys shorter than 64 bytes (finding 10)

**Files:** Modify `src/locked.rs:180-191`, `src/error.rs`, callers `src/actions.rs:104,123`, `src/identity.rs:99`, `src/cipherstring.rs:319` (test), `src/bin/rbw-agent/actions.rs:727`

**Interfaces:** `pub fn Keys::new(keys: Vec) -> Result<Self>`; new `Error::InvalidKeyLength { len: usize }` ("invalid key length {len}, expected at least 64").

- [ ] **Step 1: Failing test** in `locked.rs` tests: a 48-byte `Vec` → `Keys::new(..).is_err()`; a 64-byte one → `Ok`.
- [ ] **Step 2: Run** → compile error.
- [ ] **Step 3: Implement** and add `?` (or `.context(...)` in the agent) at every caller; test fixtures `.unwrap()`.
- [ ] **Step 4: Run** `cargo test --all-features` → PASS.
- [ ] **Step 5: Commit** — `fix(crypto): reject item and org keys shorter than 64 bytes` (+ 🔒 Security bullet)

______________________________________________________________________

### Task 11: Save the config atomically (finding 11)

**Files:** Modify `src/db.rs:321` (`pub(crate) fn write_atomic`), `src/config.rs:110-136`

- [ ] **Step 1: Implement** — `Config::save` serialises to a `String` and calls `crate::db::write_atomic(&file, json.as_bytes())`, mapping the io error to `Error::SaveConfig`. Delete the `create_dir_all` + `File::create` code (write_atomic creates the dir). If `config.json` exists, write to `std::fs::canonicalize(&file)` so a symlinked config (dotfile managers) stays a symlink. The changelog bullet notes the file is now mode 0600.
- [ ] **Step 2: Test** — `cargo test --all-features`; manual `cargo run --bin rbw -- config set lock_timeout 3600` with a temp `XDG_CONFIG_HOME` writes valid JSON.
- [ ] **Step 3: Commit** — `fix(config): write config.json atomically`

______________________________________________________________________

### Task 12: Keep rotated refresh tokens when the retry fails (finding 12)

**Files:** Modify `src/actions.rs:130-320`, callers in `src/bin/rbw/commands.rs` (~1637, 1655, 1666, 1721, 1739, 1750, 1803, 1899, 1939) and `src/bin/rbw-agent/actions.rs:530-565`

**Interfaces:**

- Produces: every token-refreshing action (`sync`, `add`, `get_cipher`, `update_cipher`, `remove`, `list_folders`, `create_folder`) returns `(Option<RefreshedTokens>, Result<T>)`, and so do `with_exchange_refresh_token{,_async}`. A failed refresh gives `(None, Err(e))`.

- CLI callers: `let (tokens, res) = …; store_tokens(&mut db, tokens)?; let x = res?;`

- Agent `sync`: on `(Some(tokens), Err(_))`, reload the db, store the tokens, save, then return the error (same reload pattern as the `RefreshTokenInvalid` branch at `actions.rs:544-550`, so a concurrent sync is not overwritten). On success, unchanged. The `RefreshTokenInvalid` branch is unchanged.

- [ ] **Step 1: Implement** the signature change and every caller.

- [ ] **Step 2: Test** — `cargo test --all-features` (no unit test: the refresh path calls the server).

- [ ] **Step 3: Commit** — `fix(auth): keep a rotated refresh token when the retried request fails`

______________________________________________________________________

### Task 13: `encrypt` releases the state lock before replying (finding 13)

**Files:** Modify `src/bin/rbw-agent/actions.rs:734-758`

- [ ] **Step 1: Implement** — compute `cipherstring.to_string()`, then `drop(state)`, then `respond_encrypt`.
- [ ] **Step 2: Test** — `cargo test --all-features`.
- [ ] **Step 3: Commit** — `fix(agent): don't hold the state lock while sending an encrypt reply`

______________________________________________________________________

### Task 14: A failed `accept` does not stop the agent (finding 14)

**Files:** Modify `src/bin/rbw-agent/agent.rs:68-71`

- [ ] **Step 1: Implement** — on `Err(e)`: `eprintln!("failed to accept incoming connection: {e}")`, `tokio::time::sleep(Duration::from_millis(100)).await` (so EMFILE does not spin), `continue`.
- [ ] **Step 2: Test** — `cargo test --all-features`.
- [ ] **Step 3: Commit** — `fix(agent): keep running when accepting a connection fails`

______________________________________________________________________

### Task 15: Timeouts on network waits (finding 15)

**Files:** Modify `src/api.rs` (`reqwest_client` builder, `obtain_sso_code` ~1128), `src/bin/rbw-agent/notifications.rs:87-96`, `src/error.rs`

**Interfaces:** new `Error::SsoCallbackTimeout` ("timed out waiting for the SSO login in the browser").

- [ ] **Step 1: Implement** — async builder `.connect_timeout(Duration::from_secs(30))` and `.read_timeout(Duration::from_secs(60))` (not a whole-request `.timeout`, which could cut a large `/sync` on a slow link; blocking already defaults to 30 s); `tokio::time::timeout(Duration::from_secs(300), callback_server)` mapping elapsed to `SsoCallbackTimeout`; `tokio::time::timeout(Duration::from_secs(30), connect_async(url))` mapping elapsed to an error; replace the handshake-send `.unwrap()` with `?`.
- [ ] **Step 2: Test** — `cargo test --all-features`.
- [ ] **Step 3: Commit** — `fix(api): time out stalled server, sso and websocket waits`

______________________________________________________________________

### Task 16: TOTP parsing handles odd but valid secrets (finding 16)

**Files:** Modify `src/bin/rbw/commands.rs` (`decode_totp_secret` ~2807, `parse_totp_secret` ~2823, `generate_totp_algorithm_type` ~2890)

- [ ] **Step 1: Failing tests**

```rust
#[test]
fn test_parse_totp_edge_cases() {
    const S: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    assert_eq!(parse_totp_secret(&format!("otpauth://totp/x?secret={S}&period=0")).unwrap().period, 30);
    assert!(parse_totp_secret(&format!("otpauth://totp/x?secret={S}&digits=10")).is_err());
    assert!(parse_totp_secret(&format!("otpauth://totp/x?secret={S}&digits=0")).is_err());
    assert!(parse_totp_secret("steam:ABC").is_err()); // no panic
    assert!(build_totp(&format!("otpauth://totp/x?secret={S}&algorithm=sha256")).is_ok());
    assert!(decode_totp_secret("GezdGNBVGY3TQOJQ").is_ok());
    assert!(build_totp(&format!("steam://{S}")).is_ok());
    assert_eq!(parse_totp_secret(&format!("otpauth://totp/x?secret={S}")).unwrap().digits, 6);
}
```

- [ ] **Step 2: Run** → FAIL / panic.
- [ ] **Step 3: Implement** — `period == 0` → `TOTP_DEFAULT_STEP`; digits outside `1..=9` → error; `host_str().ok_or_else(..)?` for steam; uppercase the algorithm (`to_ascii_uppercase`) and the secret (then only the two RFC 4648 upper alphabets are needed).
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** — `fix(totp): accept lowercase secrets and algorithms, default a zero period, reject bad digits`

______________________________________________________________________

### Task 17: `--field` matches exactly first and fails when nothing matches (finding 17)

**Files:** Modify `src/bin/rbw/commands.rs` (`DecryptedCipher::display_field` ~411 and its 5 custom-field loops, caller ~1453)

**Interfaces:**

- Produces: `fn custom_field(&self, field: &str) -> Option<&str>` on `DecryptedCipher` — case-insensitive exact name match first, then first substring match; value `""` when the field has no value. `display_field(&self, desc, field, clipboard) -> bool` returns whether the field was **found** (present with a value), not whether showing it worked: clipboard and TOTP-generation failures keep their own messages and must not turn into "no field".

- Caller: `if !decrypted.display_field(..) { return Err(anyhow!("no field '{field}' on entry '{desc}'")); }`

- The changelog bullet says that `--field` on a field the entry lacks (e.g. `--field username` with no username) now exits non-zero.

- [ ] **Step 1: Failing test** — a cipher with custom fields `Spinner`, `PIN`: `custom_field("pin") == Some(<PIN value>)`, `custom_field("spin") == Some(<Spinner value>)`, `custom_field("nope") == None`.

- [ ] **Step 2: Run** → compile error.

- [ ] **Step 3: Implement** — replace all 5 loops with `custom_field`; every arm returns whether the field was found.

- [ ] **Step 4: Run** `cargo test --all-features` → PASS.

- [ ] **Step 5: Commit** — `fix(get): --field prefers an exact name and fails when no field matches`

______________________________________________________________________

### Task 18: One bad entry no longer breaks lookups (finding 18)

**Files:** Modify `src/bin/rbw/commands.rs` (`find_entry_undecrypted` ~2090-2099, `search` ~1547, `list` ~1411, `decrypt_search_cipher` ~2300)

**Interfaces:** `fn decrypt_search_cipher(entry: &rbw::db::Entry, with_text: bool) -> anyhow::Result<DecryptedSearchCipher>` — `with_text == false` leaves `notes = None`, `fields = vec![]` (nothing decrypted for them). Only `search` passes `true`.

- [ ] **Step 1: Implement** — in `find_entry_undecrypted`, `search` and `list`: `filter_map` that `log::warn!("skipping entry {}: {e:#}", entry.id)` on error.
- [ ] **Step 2: Test** — `cargo test --all-features`.
- [ ] **Step 3: Commit** — `fix(get): skip entries that fail to decrypt and decrypt less per lookup`

______________________________________________________________________

### Task 19: Drop four small dependencies (finding 19, part 1)

**Files:** Modify `Cargo.toml`, `Cargo.lock`, `src/edit.rs:5`, `src/api.rs:1113`, `src/bin/rbw-agent/notifications.rs:11`

- [ ] **Step 1: Implement** — remove `futures-channel`, `futures`, `is-terminal`, `urlencoding` from `[dependencies]`; `use std::io::IsTerminal as _;` in `edit.rs`; `futures_util::stream::SplitSink`; `percent_encoding::utf8_percent_encode(&callback_url, percent_encoding::NON_ALPHANUMERIC)` for the redirect URI.
- [ ] **Step 2: Test** — `cargo test --all-features`, `cargo deny check`.
- [ ] **Step 3: Commit** — `build(deps): drop futures, futures-channel, is-terminal and urlencoding`

______________________________________________________________________

### Task 20: Replace axum with a one-request tokio listener (finding 19, part 2)

**Files:** Modify `src/api.rs` (`start_sso_callback_server` ~1515, `sso_server_graceful_shutdown`, `handle_sso_callback`, `SSOHandlerState`), `Cargo.toml`, `Cargo.lock`

**Interfaces:** `async fn start_sso_callback_server(listener: tokio::net::TcpListener, state: &str) -> Result<String>` (same as now). `sso_query_code` unchanged.

- [ ] **Step 1: Failing test** — `#[tokio::test]` binds `127.0.0.1:0`, spawns the server with state `"abc"`, sends `GET /?code=XYZ&state=abc_identifier=foo HTTP/1.1\r\nHost: x\r\n\r\n` over a `TcpStream`, asserts the server returns `Ok("XYZ")` and the response starts with `HTTP/1.1 200`. A second test with `state=bad` returns `Err` and a `400`.
- [ ] **Step 2: Run** → expected PASS against the axum server: the tests pin today's behaviour before the rewrite.
- [ ] **Step 3: Implement** — loop on `accept`: for each connection, read until `\r\n\r\n` with a 5 s per-connection read timeout and a 64 KiB cap (localhost cookies from other ports ride along); drop connections that time out, overflow, or whose first line is not `GET /?…` (browsers open idle spare sockets and ask for `/favicon.ico`) and keep accepting. For the first `GET /?…`: take the request target from the first line; parse its query with `url::form_urlencoded::parse` into a `HashMap`; reply with the existing HTML and `Connection: close`; return `sso_query_code`'s result. Delete `sso_server_graceful_shutdown`, `handle_sso_callback`, `SSOHandlerState`, the mpsc channel. Remove `axum` from `Cargo.toml`.
- [ ] **Step 4: Run** `cargo test --all-features`, `cargo deny check` → PASS.
- [ ] **Step 5: Commit** — `build(deps): replace axum with a minimal sso callback listener`

______________________________________________________________________

### Task 21: Delete dead code (finding 20, part 1)

**Files:** Modify `src/api.rs:1182-1286` (`Client::add`), `src/error.rs:151-152`

- [ ] **Step 1: Implement** — `Client::add`: `let crate::db::EntryData::Login { username, password, totp, uris } = data else { unreachable!("only login entries are added") };` and delete the card/identity/note/ssh arms (and any request structs/fields only they used: grep before deleting). Delete `Error::ParseMatchType` after `grep -rn ParseMatchType /Users/dhorkhover/dev/oss/github.com/DimkaGorhover/rbw/src` shows only the definition.
- [ ] **Step 2: Test** — `cargo test --all-features`, `mise run lint`.
- [ ] **Step 3: Commit** — `refactor(api): drop unreachable entry types from add and an unused error`

______________________________________________________________________

### Task 22: One master-password prompt loop in the agent (finding 20, part 2)

**Files:** Modify `src/bin/rbw-agent/actions.rs` (`unlock_state` ~376, reprompt in `decrypt_cipher` ~600-680)

**Interfaces:** `async fn prompt_master_password(description: &str, environment: &rbw::protocol::Environment) -> anyhow::Result<(rbw::locked::Keys, std::collections::HashMap<String, rbw::locked::Keys>)>` — loads the db, reads KDF settings and keys, runs the 3-attempt pinentry loop with `"Master Password"` as the prompt and `description`, returns the result of `rbw::actions::unlock`. Error texts unchanged.

- [ ] **Step 1: Implement** — `unlock_state` passes `&format!("Unlock the local database for '{}'", rbw::dirs::profile())` and calls `unlock_success`; the reprompt passes `"Accessing this entry requires the master password"` and discards the keys.
- [ ] **Step 2: Test** — `cargo test --all-features`.
- [ ] **Step 3: Commit** — `refactor(agent): share the master password prompt between unlock and reprompt`

______________________________________________________________________

### Task 23: One folder lookup-or-create helper (finding 20, part 3)

**Files:** Modify `src/bin/rbw/commands.rs` (`add` ~1633-1663, `generate` ~1717-1747)

**Interfaces:** `fn folder_id(db: &mut rbw::db::Db, folder_name: &str) -> anyhow::Result<String>` — uses Task 12's `(tokens, res)` shape for `list_folders` / `create_folder`.

- [ ] **Step 1: Implement** — both callers: `let folder_id = folder.map(|f| folder_id(&mut db, f)).transpose()?;`.
- [ ] **Step 2: Test** — `cargo test --all-features`.
- [ ] **Step 3: Commit** — `refactor(add): share folder lookup between add and generate`

______________________________________________________________________

### Task 24: Drop the async copies of config and db loading (finding 20, part 4)

**Files:** Modify `src/config.rs:85-108`, `src/db.rs:245-264`, `src/error.rs` (`LoadConfigAsync`, `LoadDbAsync`), callers `src/actions.rs:353-360` (`api_client_async`), `src/bin/rbw-agent/actions.rs:829-900` (incl. 882, 893, 897)

- [ ] **Step 1: Implement** — delete `Config::load_async`, `Db::load_async` and both `*Async` error variants; callers use `load()` (small local files; the agent runs a multi-thread runtime, so a blocking read is fine). Clippy pedantic `unused_async` then fires on functions left with no `.await`: make the agent's `load_db`, `config_email`, `config_base_url`, `config_pinentry` (and any other helper this empties) plain `fn` and drop the `.await` at their ~21 call sites; delete `api_client_async` in `src/actions.rs` (it becomes a copy of `api_client`) and point its callers at `api_client`. The agent's `load_db_or_new` matches `Error::LoadDb` instead of `LoadDbAsync`. `save_async` keeps its `spawn_blocking`.
- [ ] **Step 2: Test** — `cargo test --all-features`; `grep -rn "load_async\|Async {" /Users/dhorkhover/dev/oss/github.com/DimkaGorhover/rbw/src` → nothing for these names.
- [ ] **Step 3: Commit** — `refactor(config): load config and db with one synchronous function`

______________________________________________________________________

### Task 25: Ledger row and full check

**Files:** Modify `docs/backports.md`

- [ ] **Step 1:** Add one `own` row to "Taken or ported": `own | audit 2026-12-04 | 20 audit fixes (completion injection, git-credential lookalike hosts, exact rm, editor notes, …) | P0 | taken | <first>..<last> | docs/superpowers/specs/2026-12-04-repo-audit.md`.
- [ ] **Step 2:** `mise run ci` → all green.
- [ ] **Step 3: Commit** — `docs: record the audit fixes in the backport ledger`
