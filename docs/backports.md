# Backport ledger

Every upstream commit, fork commit or issue this fork has evaluated, and what
happened to it. Check here before porting anything, so nothing is ported
twice or silently dropped. Policy: [ADR 0001](adr/0001-fork-policy.md).

- **Source:** a fork (`neumannt`, `pschmitt`, ...), `doy#N` for an upstream
  issue or PR, or `own` for the fork's own work.
- **Status:** `taken` (cherry-picked), `ported` (rewritten from the source),
  `skipped` (decided against; see reason), `pending` (not done yet),
  `reference` (used as a design reference; code not taken).
- **Pri:** P0 security, P1 dependencies or correctness against the official
  Bitwarden cloud, P2 useful feature, P3 nice to have.

When a row from a new upstream is first taken or ported, add its author to
the "Backports from" line of `rbw --version` (`LONG_VERSION` in
`src/bin/rbw/main.rs`).

Research behind the rows: [docs/research/2026-12-04/](research/2026-12-04/).

## Taken or ported

| Source | SHA / ref | Summary | Pri | Status | Our commit | Reason |
| -- | -- | -- | -- | -- | -- | -- |
| neumannt | d153cf0 | Protocol version calculation; also fixes the collision pschmitt 3ea5eeec reports | P0 | taken | 294276b | Different versions could encode to the same number |
| neumannt | 5d70db9 | Save the db atomically (doy#393) | P1 | taken | c4438e7 | Sync right after first login could fail |
| neumannt | 6f3eae1 | Keep rotated refresh tokens (doy#378) | P1 | taken | 95b9d8d | Bitwarden cloud rotates refresh tokens |
| neumannt | b635571 | Stop retrying once the refresh token is rejected (doy#378) | P1 | taken | 979b44a | Endless failing syncs |
| neumannt | aebae27 | No panic when the client disconnects before an error response | P1 | taken | 44b194f | Agent crash |
| neumannt | 5ac3f99 | Cached entries stay usable after the refresh token is rejected | P1 | taken | b59e589 | Offline use after token rejection |
| neumannt | 842dc71 | Refuse empty piped input in `rbw edit` (doy#377) | P1 | taken | cecf894 | Empty stdin wiped password and notes |
| neumannt | 418a4f1 | Pinentry uses the agent's environment until a client connects | P2 | taken | 1af07e7 | Conflict resolved: kept the clipboard field |
| neumannt | feb7847 | Lock and sync timers keep running through suspend | P1 | taken | 50d1425 | Conflict resolved: rustix `time` feature |
| neumannt | 4019e47 | Send `encryptedFor` on create and update (doy#385) | P1 | ported | a98fc3b | Dropped its SSO server test; JWT test rewritten |
| neumannt | 99dc658 | Edit from the server's raw cipher JSON, using the item key (doy#364) | P1 | ported | 6604982 | [ADR 0003](adr/0003-raw-cipher-edit.md); also sends `lastKnownRevisionDate` |
| neumannt | 8372c9b | Strip escape sequences and bidi overrides from terminal output | P0 | ported | ec5e7ca | Vault data could control the terminal |
| neumannt | f05863b, 1725906, fdd0d8e (part) | Page-aligned locked memory; drops `arrayvec` and `region` | P0 | ported | 5118b08 | [ADR 0004](adr/0004-page-aligned-locked-memory.md) |
| own | df1c419 | `cargo update` for advisories (rustls 0.23.46, rustls-webpki 0.103.16, anyhow, spin); deny.toml cleanup | P0 | taken | df1c419 | Covers neumannt 53bd782 and pschmitt's dependency bumps |
| own | 7690390 | Clippy lints from Rust 1.96 | P3 | taken | 7690390 | CI runs clippy with `-Dwarnings` |
| own | e843b71 | Release workflow, Renovate, fork changelog | P2 | taken | e843b71 | Modelled on torreirow's release workflow |
| own | — | url 2.5.9 (RUSTSEC-2026-0592), pin-project-lite (yanked) | P0 | taken | 0dddf9e | Advisories published after df1c419 |
| doy#399 | pschmitt e74bea80 (idea) | Archived items hidden from `list`/`search`/`get` and never served by the SSH agent; `--archived`; edit keeps archive and favorite state; 1.15.1 so old agents are replaced | P1 | ported | ea09712, 6bbe7a6, f4fabb6, dfad335, d2da5d2 | [ADR 0002](adr/0002-archived-items.md); reimplemented, pschmitt's version is mixed with TUI and nix code |
| pschmitt | 3ea5eeec (part) | No panic on a cipherstring whose type byte is below `'0'` (`wrapping_sub`) | P1 | ported | 7773303 | Version-collision half already fixed by 294276b; `cargo deny check` passes with the ignores above (2026-12-04) |
| own | — | Toolchain pinned with mise (Rust 1.96.0 exact, tools via mise.lock), tasks mirroring CI | P1 | taken | 1a9f791 | One tool list for local and CI; new Rust releases can't break `-Dwarnings` unannounced |
| own | — | prek git hooks; shellcheck fix in `bin/rbw-pinentry-keyring` (`printf '%b'`: a `%` in a prompt broke it) | P2 | taken | 0bd38ad | Deliberate one-off edit of an upstream script |
| own | — | CI installs tools from mise.toml; lint job runs `mise run pre-commit` | P1 | taken | 0e5f1d8 | Not run until pushed |
| own | — | GitHub Actions removed; Makefile replaced by mise tasks; README for the fork | P2 | taken | 2bd2bc8, 7a3ef82, 38c1d6e | [ADR 0005](adr/0005-source-only-distribution.md); reverts the workflows of e843b71 and 0e5f1d8 |
| own | audit 2026-12-04 | Audit fixes: completion injection, git-credential lookalike hosts, exact `rm` to trash, editor `#` lines, sync_interval 0 loop, client cert on writes, pinentry/KDF/key-length/mlock hardening, atomic config, refresh-token keep, agent lock/accept/timeouts, TOTP, `--field`, skip undecryptable entries, 5 deps dropped, dead/duplicate code | P0 | taken | 12208e4..a1c0bd2 | [audit](superpowers/specs/2026-12-04-repo-audit.md) |
| own | audit 2026-12-05 | Audit 2 fixes: pinentry escaping, git-credential plain get, `--full` with `-c` clipboard, ssh unlock timer, ssh accept retry, skip bad ssh/org keys, stderr escape stripping, get/code exit codes, single unlock prompt, oversized ciphertext, argon2/hmac zeroize, clipboard error and 45 s auto-clear, no request text in parse errors, vim undo/backup off, coalesced background sync, `--full` custom fields, identity sub-fields, helper scripts, reprompt list from server, shared add flow | P0 | taken | c828624..68858d4 | [audit](superpowers/specs/2026-12-05-repo-audit-2.md) |
| own | audit 2026-12-12 | Audit 9 fixes: `rm` of a reprompt item asks for the master password, quit keeps the sync lock, CLI saves a rotated refresh token before the retry, TUI never waits for the folder download on the UI thread, warning when only the sync after a write fails, full FIDO2 time after a late key, PIN after blocked UV, no re-prompting SSH clients after a failed unlock, SSH prompt tty only when prompting, stray SSO callbacks skipped, SSO 2FA token redacted, TUI draws only visible rows, rbw-rofi copies the password, pass-import needs a git store, more vim names, passkey `null` fields, merged domain/host match and TUI quit rule, small deletions, `add --help` line break | P0 | taken | eff681b | [audit](superpowers/specs/2026-12-12-repo-audit-9.md) |
| rylos | tui (ae376ca, affb318, b9aefd6) | Terminal vault manager `rbw tui` | P2 | in progress | 2a2c28e, 3888dc0, c2279c9, 14a9337, 021904c (stage 1, 1.19.0) | [ADR 0007](adr/0007-tui-port.md); create and edit (login, secure note) and the generator popup done; the rest of stages 2 to 5 pending |
| rylos | 4a96f28 | TUI mouse: click, double/right click, wheel | P2 | ported | 08285fd, bbda6ce, 731121e, 8830a2f | [ADR 0007](adr/0007-tui-port.md); shipped ahead of stage 5; e2e tmux checks not taken |
| rylos 010d736, neumannt | cfe3a59, 4f4a9b0 | `DecryptMany` batch decrypt; one reprompt per entry | P2 | ported | 2ecc1d0, 81a9825 | [ADR 0007](adr/0007-tui-port.md); reprompt reworked into a 60 s per-entry grace |
| doy#383 | pschmitt fd8248fc | WebAuthn / FIDO2 2FA at login, `authenticator` 0.5, plug-in dialog, `Response::Progress` ([ADR 0008](adr/0008-fido2-2fa.md)) | P2 | ported | bf0b188, a3d5a1c, 4f22d2e, 1f5e1b0, 1c67915, 9e17c5c, 789e6d8 | Author Frederik Schwan (freswa). Own: `rbw-pinentry-keyring` passes SETOK/SETCANCEL/CONFIRM through (789e6d8), so the plug-in dialog works with it. Dropped: workflows, `flake.nix`, `justfile`, `kill_on_drop` in pinentry (we end pinentry with SIGTERM), `config_pinentry_timeout` (our `getpin` has a fixed timeout and no socket argument), unrelated clippy hunks in `src/actions.rs`, `daemon.rs`, `commands.rs`, `dirs.rs`, the `account` parameter, the `async`/`pub` `config_pinentry` change. Own: pinentry confirm 29aabdb, build f06b617 |
| own | — | Passkey login and PRF unlock (`fido2_unlock`): log in with a Bitwarden passkey, unlock the vault with the key's PRF secret | P2 | taken | 2ece3db..479ce91 | [ADR 0009](adr/0009-passkey-login-prf-unlock.md); flow shape from doy#395 (see Reference); builds on release A's `authenticator` stack |
| own | bitwarden/server #8252 | Edits were dropped on bitwarden.com: stop echoing the stale `data` blob on update; refuse blob-encrypted items | P1 | taken | e697dcb | [ADR 0003](adr/0003-raw-cipher-edit.md); the server takes `data` over the structured fields |
| pschmitt | b79c44db | `rbw remove` deleted permanently instead of moving to trash | P1 | ported | 5a0f8b4 | `remove` PUTs `/ciphers/{id}/delete` (`src/api.rs:1629`) and matches the name exactly. neumannt f411e26's `--permanent` flag not taken |
| pschmitt | d134808d | RSA 0.10 bump | P1 | ported | bdd819d | `rsa = 0.10` in `Cargo.toml:53`; the rest of the RustCrypto stack went with it ([ADR 0006](adr/0006-dependency-updates.md)). The 0.9.10 copy that ssh-key 0.6 pulls in is still ignored in `deny.toml` |
| doy#392 | pschmitt 762758c (bundled) | `rbw get` exits 0 when decryption failed | P1 | ported | e45b143 | Rewritten as the fork's own fix: `get` and `code` exit non-zero when nothing was shown or copied (`src/bin/rbw/commands.rs`, `couldn't show or copy`). A failed decrypt leaves no value, so it ends in that error; not tested against 762758c itself |
| doy#349 | neumannt 0b71497 | SSO login hung after the user gave up waiting for the browser | P3 | ported | 83eaf7d (1.26.5) | Rewritten as the fork's own fix, not neumannt's: the agent drops the login when its client is gone (`until_gone`, `src/bin/rbw-agent/actions.rs`). The 300 s wait for the browser callback stays (`src/api.rs:1486`). Not tried against a real SSO org |
| own | review 2026-12-04 | CLI `store_tokens` saves the db loaded at command start; a long `rbw edit` can write back pre-sync entries (pre-existing race) | P2 | taken | cbb79ce, 88c2b1c | `store_tokens` loads the db again and writes only the tokens (`src/bin/rbw/commands.rs:2934`, through `Db::update_configured`); no other CLI path saves the db |

## Pending

| Source | SHA / ref | Summary | Pri | Status | Our commit | Reason |
| -- | -- | -- | -- | -- | -- | -- |
| deade1e | fix/disable_field_oracle (129b6ff), doy PR #2 on deade1e | Agent works as a field decryption oracle; bypasses master-password reprompt (doy#391) | P0 | pending | — | Next project; large refactor, diff not yet read ([ADR 0001](adr/0001-fork-policy.md)) |
| own | RUSTSEC-2026-0387 | crypto-bigint 0.5 timing variability | P0 | pending | — | Ignored in deny.toml; rbw's own RSA is on crypto-bigint 0.7 since rsa 0.10, only the ssh-key path is left; needs ssh-key 0.7 ([ADR 0006](adr/0006-dependency-updates.md)) |
| own | ssh-rsa signing | The agent errors on legacy `ssh-rsa` (SHA-1) sign requests: ssh-key 0.6 rejects the signature (`Encoding(Length)`) | P2 | pending | — | Found by the known-answer tests, present before the upgrade; OpenSSH has not asked for `ssh-rsa` by default since 8.8 ([ADR 0006](adr/0006-dependency-updates.md)) |
| own | RUSTSEC-2026-0620 | curve25519-dalek 4.x AVX-512 bug | P0 | pending | — | Ignored in deny.toml; needs ssh-key 0.7 |
| own | RUSTSEC-2021-0127 | serde_cbor unmaintained | P1 | pending | — | Ignored in deny.toml; maintenance notice only, pulled in by `authenticator` 0.5 (fido2); drop when it leaves serde_cbor ([ADR 0006](adr/0006-dependency-updates.md)) |
| own | RUSTSEC-2026-0542 | humantime unmaintained | P1 | pending | — | Ignored in deny.toml; three call sites: `src/bin/rbw/commands.rs:1800` (password history timestamp), `src/bin/rbw/tui/feed.rs:168` (TUI, parses a revision date) and `src/bin/rbw/tui/app.rs:1848` (test support). neumannt 664d952 trims it. The `deny.toml` comment still says it only formats the time |
| pschmitt | 46186ec6 | Modern `Bitwarden-Client-Version` header: EU login `invalid_client_version` (doy#400), FIDO2 edits (doy#328), maybe doy#318, doy#267 | P1 | pending | — | Login sends the crate version, sync hardcodes `2024.12.0` (`src/api.rs`) |
| doy#401 | pschmitt 87fc5ed (reference) | New account crypto format (`data` blob, COSE keys) breaks sync | P1 | pending | — | Separate project with an ADR; owner's vault not affected |
| lvadla | 507c3a0c | Refresh token handling with 12 tests | P1 | pending | — | Overlaps 95b9d8d/979b44a; its 12 tests have not been compared with ours, so no row can be closed |
| nadzyah | c36b6aed | `daemonize` (unmaintained) → `daemonix` (also doy PR #322, pschmitt fe64f418) | P1 | pending | — | Not done: `daemonize = "0.5.0"` is still in `Cargo.toml:28` and used in `src/bin/rbw-agent/daemon.rs`. No advisory is ignored for it in `deny.toml` |
| doy#205 | — | One bad or nameless cipher fails the whole vault | P1 | pending | — | An undecryptable entry is skipped since audit 2, but sync still needs a `Name` on every cipher (`name: String`, `src/api.rs:659`); a nameless one fails the sync. Overlaps doy#401 |
| pschmitt | 5900e994 | `locked::Vec` unlock-after-free panic on musl | P1 | pending | — | 5118b08 gives each `locked::Vec` its own pages (`src/locked.rs`), which should remove the cause, but 5900e994 has not been read against it |
| torreirow, deade1e, rylos | — | Full review of these forks | P1 | pending | — | Research agent blocked in auto mode; run where tool calls are approved |
| rylos | enhanced | Folders, trash, attachments core of the raw-cipher commit | P2 | pending | — | Release 2; skip TUI, polkit, face unlock |
| deade1e | feature/confirm_ssh (4c1389e), doy PR #335 | Per-use confirmation for SSH signing | P2 | pending | — | Release 3; also NanShanFish's GUI-pinentry variant |
| neumannt | 6ae6b8d | Pinentry over ssh: drop `DBUS_SESSION_BUS_ADDRESS`; empty env = unset | P2 | pending | — | Builds on 1af07e7 |
| NanShanFish | d02e5ae6, f6b51cea, 4c392607 | `edit --field`; keep URI match types on edit | P2 | pending | — |  |
| neumannt | be534a9 | `rbw show` without secrets | P3 | pending | — |  |
| nadzyah | — | Man page (doy PR #360) | P3 | pending | — |  |
| NanShanFish | — | SSH public-key cache | P3 | pending | — |  |
| own | review 2026-12-04 | gitleaks hook scans only the staged index, so `mise run pre-commit` scans nothing; add a full `gitleaks git` run to `mise run ci` | P2 | pending | — | Still true: `.pre-commit-config.yaml` runs `gitleaks git --staged` and `mise run ci` (`mise.toml`) is `pre-commit` plus `doc`. Final review of round 1 |
| own | review 2026-12-04 | Old db + locked agent: ssh opens pinentry, then refuses keys; check `archive_aware` before `unlock_state` | P2 | pending | — | Final review of round 1 |
| own | review 2026-12-04 | No hint when a name matches only an archived entry in `code`/`edit`/`remove`/`history` | P3 | pending | — | Final review of round 1 |
| own | review 2026-12-05 | `rbw-fzf`/`rbw-rofi` `\|\| exit 0` cancel guard also hides an `rbw ls` failure | P3 | pending | — | Still true: `bin/rbw-fzf:9` and `bin/rbw-rofi:9` end the pipeline with `\|\| exit 0`, so a failed `rbw ls` (an earlier pipe stage, under `pipefail`) exits 0 too. Deferred minor, audit 2 task review |
| own | review 2026-12-05 | First decrypt after an agent restart can wait up to 5 s for the reprompt sync | P3 | pending | — | Still true: `tokio::time::timeout(5 s, sync)` in `src/bin/rbw-agent/actions.rs` (`RepromptDecision::Sync`, ~1471). Deferred minor, audit 2 task review |
| own | review 2026-12-05 | CHANGELOG audit-2 bullet for stderr escape stripping names entry names; the sources are TOTP algorithm text and server messages | P3 | pending | — | Still wrong: `CHANGELOG.md:562` (66a4e80) says "an error that echoed an entry name or field". The bullet at `CHANGELOG.md:153` is a different one (warning lines, 82de89a). Deferred minor, audit 2 task review |
| own | review 2026-12-05 | When every SSH key fails to decrypt or parse, the SSH agent returns an empty key list instead of an error | P3 | pending | — | Still true: `get_ssh_public_keys` skips a key it can't decrypt (`src/bin/rbw-agent/actions.rs:2060`) and `identities` skips one it can't parse (`src/bin/rbw-agent/ssh_agent.rs:66`), then both return `Ok` with what is left. Final review of audit 2 |
| own | review 2026-12-05 | The Task-12 test (oversized ciphertext) only asserts `is_err()`, not which error | P3 | pending | — | Still true: `test_oversized_ciphertext_is_error` (`src/cipherstring.rs:313`, 1f94fe4) ends in `assert!(...is_err())`. Final review of audit 2 |
| own | review 2026-12-05 | A panicking background sync can leave the `AGAIN` follow-up flag set until the next notification | P3 | pending | — | Still true: `SlotGuard::drop` (`src/bin/rbw-agent/agent.rs:136`) resets only `running`, not `again`. Final review of audit 2 |
| own | review 2026-12-05 | No test that a SecureNote's notes print once under `rbw get --full` | P3 | pending | — | Still true: nothing in `src/bin/rbw/commands.rs` tests `display_long` (:556). Final review of audit 2 |
| own | review 2026-12-05 | Clipboard `get_text`/`set_text` run under the state lock; an X11 clipboard hang stalls the agent | P3 | pending | — | Still true: `set_text` in `clipboard_store` (`src/bin/rbw-agent/actions.rs:1832`), and `get_text` in the 45 s clear timer (:1845) and at shutdown (`src/bin/rbw-agent/agent.rs:350`) all run with the state guard held. Final review of audit 2 |
| rylos | 3cb031a | TUI mouse: drag-to-copy in notes | P3 | pending | — | Stage 5 of [ADR 0007](adr/0007-tui-port.md) |

## Reference

| Source | SHA / ref | Summary | Pri | Status | Our commit | Reason |
| -- | -- | -- | -- | -- | -- | -- |
| doy#324 | doy PR #395 | Touch ID unlock, YubiKey `ctap-hid-fido2` | P2 | reference | — | Flow shape used for release B ([ADR 0009](adr/0009-passkey-login-prf-unlock.md)); `ctap-hid-fido2`, the `needs_login` relaxation, Touch ID and multi-account not taken |

## Skipped

| Source | SHA / ref | Summary | Pri | Status | Our commit | Reason |
| -- | -- | -- | -- | -- | -- | -- |
| pschmitt | — | Browser API and MCP server | — | skipped | — | Never port: they expose the vault to other processes |
| neumannt | 8191cae, 09a849e, … | Dependency-removal series (ssh-agent-lib, arboard, axum, totp, uuid, daemonize, directories) | — | skipped | — | Large rewrite, out of scope |
| neumannt | 9f66a78, b349bd0, 1fa3be3 | `rbw tui` and its clipboard work | P3 | skipped | — | Superseded by the rylos port ([ADR 0007](adr/0007-tui-port.md)); its lazy decryption and per-batch reprompt ideas were reused |
| neumannt | 5e12dc5 | SSO stray-request tolerance | — | skipped | — | Upstream already rejects callbacks with the wrong state; needs axum removal |
| torreirow | 03c17d7 | "Tier 1" patches | — | skipped | — | Conflicts; panic fix covered by 44b194f, dependency bumps by df1c419 |
| torreirow | e0f01b9, 8eb0f5e | Edit fixes | — | skipped | — | Replaced by 6604982 |
| rylos | polkit/howdy, face unlock, personal setup | — | — | skipped | — | Out of scope |
| own | review 2026-12-04 | Release jobs install every mise tool | P3 | skipped | — | CI removed ([ADR 0005](adr/0005-source-only-distribution.md)) |
| natsukagami | — | Skip master-password reprompt in `get`/`search` | — | skipped | — | Built before 1.15; superseded upstream |
| pschmitt | 6d0c86c0 (idea) | Create config and device_id with mode 0600 | P1 | skipped | — | Data dir is forced to 0700 on every start, the db is written 0600 through `tempfile`, and config.json holds no secrets |
| doy | 7c34109 | EU default URLs (doy#309, doy#234) | — | skipped | — | Already upstream, in 77464d4 |
| doy#324 | doy PR #355 | Touch ID unlock | P2 | skipped | — | Desktop-app biometrics, not a YubiKey path |
| doy#334 | doy PR #334 | WebAuthn 2FA with `webauthn-authenticator-rs` | P2 | skipped | — | Overlaps doy#383, crate not picked ([ADR 0008](adr/0008-fido2-2fa.md)) |
| pschmitt | 78b5c17e | Edits drop item fields rbw doesn't model | P1 | skipped | — | Covered by 6604982: edit changes only the fields it owns in the server's JSON ([ADR 0003](adr/0003-raw-cipher-edit.md)) |
| neumannt | ae179b4 | Cargo `--locked`, actions pinned by SHA, read-only CI token | P1 | skipped | — | CI removed ([ADR 0005](adr/0005-source-only-distribution.md)), so no workflows to pin; `--locked` is not in `mise.toml` either |
| own | audit 2026-12-19 | Audit 10 fixes: see the 1.26.8 section of the changelog | P0 | taken | 6f02785 | [audit](superpowers/specs/2026-12-19-repo-audit-10.md) |
| own | audit 2026-12-23 | Audit 11 fixes: see the 1.26.9 section of the changelog | P0 | taken | e90ccf0 | [audit](superpowers/specs/2026-12-23-repo-audit-11.md) |
| own | audit 2026-12-25 | Audit 12 fixes: see the 1.26.10 section of the changelog | P0 | taken | df9185d | [audit](superpowers/specs/2026-12-25-repo-audit-12.md) |
| own | audit 2026-12-28 | Audit 13 fixes: see the 1.26.11 section of the changelog | P0 | taken | be8a989 | [audit](superpowers/specs/2026-12-28-repo-audit-13.md) |
