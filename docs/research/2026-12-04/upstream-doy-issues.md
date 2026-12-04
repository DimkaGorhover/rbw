# doy/rbw upstream triage (2026-12-04)

Snapshot: 75 open issues, 38 open PRs. Upstream last release 1.15.0 (2025-12-31), no maintainer activity since.
Target profile: official Bitwarden cloud (US/EU), macOS. Vaultwarden is low priority.
Already handled in earlier fork work (not re-triaged): #364 / PR #366 #368, #378, #385 / PR #386, #338.

Note: this checkout's `main` is still identical to upstream 77464d4 (`src/api.rs:850` sends `CARGO_PKG_VERSION`, `src/api.rs:1162` sends `2024.12.0`). Trash filtering already exists (`src/api.rs:425-438`, `deleted_date`), so "trash items showing up" has no open issue.

Fork key: tor = torreirow, dea = deade1e, neu = neumannt, ryl = rylos (`enhanced`), psc = pschmitt.

## P0 / P1 issues

| # | Title | Category | Pri | Fix available (PR / fork) | Notes |
| -- | -- | -- | -- | -- | -- |
| 400 | Login fails HTTP 400 `invalid_client_version` on Bitwarden EU | breakage (BW cloud) | **P1 (top)** | PR #328 (edit path only); psc `v2-encryption` 46186ec + b6f65bd "Spoof a modern Bitwarden-Client-Version" | `reqwest_client` sends `Bitwarden-Client-Version: 1.15.0`; server now rejects. Fix: send a current official-looking version (e.g. 2026.x) everywhere, one constant. Will hit bitwarden.com too sooner or later. |
| 401 | Sync fails `ciphers[0].name: invalid type: null` on new BW accounts | breakage (BW cloud, new cipher format / encryption v2) | **P1 (top)** | Partial only: psc `v2-encryption` 87fc5ed (read-only COSE account keys); ryl 6ca8ae7 refuses edit of "blob-encrypted entries, whose content is all in data", 4c6b2d6 stops sending stale `data` back. No fork decrypts the `data` blob on sync as far as commit titles show. | New accounts store the whole cipher in an encrypted `data` string, `name`/`notes` null. Sync dies for the whole vault. Needs: `name: Option`, parse + decrypt `data` (JSON of the cipher body, encrypted with item key). Largest piece of work; likely ADR. |
| 318 | Login 400 with email 2FA (`version_header_missing`) | breakage (BW cloud, login) | P1 | PR #319 (email 2FA); same root cause as #400 per comments (inconsistent client-version header) | Fix #400 first, then re-test. |
| 309 | Can't register to EU server | docs / config | P1 (cheap) | tor 7c34109 "fix url defaults for bitwarden.eu" | Root cause trailing `/` on URLs; normalize URLs or document EU config. Related #234 (404). |
| 393 | `Db::save_async` not atomic, load after save fails EOF | bug (correctness) | P1 | neu 5d70db9 "save the db atomically"; ryl dbc6de1 | Hits first login → sync. Write-temp + fsync + rename. Small. |
| 392 | `rbw get` exits 0 when it printed nothing (decrypt failed) | bug (correctness, scripts) | P1 | psc 762758c "exit codes" (bundled, large commit) | Silent empty password in `pw=$(rbw get x)`. Small fix in `commands.rs` `get`. |
| 399 | Archived items listed like regular items | breakage (new BW feature) | P1 | psc `agent/group-help-color` e74bea8 (archiving + `hide_archived`), 1c622e5; tor 8eb0f5e preserves `archivedDate` on edit | Parse `archivedDate`, hide from list/search/get by default (like trash). Small. |
| 342 / 32 / 202 | Rejected refresh token surfaces as "missing field access_token" | bug (UX, BW cloud) | P1 | PR #362; tor 2.0.3 "report rejected refresh tokens"; neu "stop retrying once refresh token is rejected", "keep cached entries usable" | #378 already handled; #362 is the remaining half. |
| — (dea PR #2) | Agent is a generic field decryption oracle (any client on the socket can decrypt arbitrary cipherstrings, bypassing per-entry reprompt context) | **security** | **P0** | dea `fix/disable_field_oracle` (dea PR #2, open, large refactor moving entry handling into agent); neu "decrypt entries with a single agent request" partially | No upstream issue; referenced from #391. Same-user socket so impact is local, but defeats master-password reprompt. Big refactor; ADR. |
| 391 | Reprompt asks once per protected field, not per entry | bug | P2 | dea PR #2; neu "ask for the master password only once per batch"; ryl "one prompt for commands started together" | Fixed for free if the oracle refactor or batch decrypt (#344/#359) lands. |
| 377 | `rbw edit` with empty non-tty stdin wipes password+notes | bug (data loss) | P1 | tor "refuse to save empty piped contents"; neu "refuse empty piped input"; ryl | Data loss. Tiny fix. |
| 205 | `failed to decrypt: invalid mac` after edit / item with no name breaks whole vault | bug (data loss + robustness) | P1 | Mostly #364 fix; nameless item part overlaps #401 | One bad cipher should not kill list; skip-and-warn. |

## P2 issues (useful features / non-critical bugs)

| # | Title | Category | Pri | Fix available | Notes |
| -- | -- | -- | -- | -- | -- |
| 349 | SSO login hangs waiting for callback | bug (SSO) | P2 | neu 0b71497 "serve sso callback without axum", 5e12dc5 "ignore sso callback requests without expected state" | Can't test without SSO org. |
| 270 | SSO + forced email 2FA loop / reprompt JSON parse | bug (SSO) | P3 | — | Self-hosted BW. |
| 311 | Key Connector support | feature (SSO) | P3 | — | Only for Key-Connector orgs. |
| 353 | Better ssh-agent flow (lazy unlock, no-daemonize) | feature (ssh) | P2 | PR #348 (pinentry stuck on ssh req); tor 4a8d3d9, 269de60 |  |
| 335 (PR) | Confirm each SSH signature (`confirm_ssh`) | security hardening (ssh) | P2 | PR #335 / dea `feature/confirm_ssh` | Mitigates "agent exposes keys to any process"; recommended. No separate issue about SSH agent leaking keys exists. |
| 294 | SSH agent fails for RSA 3072 (sha1 / rsa-sha2) | bug (ssh) | P2 | neu 09a849e (own ssh-agent impl), 88e0c88 |  |
| 267 | SSH keys not returned by server | breakage (client version) | P2 | Same as #400 (version header) |  |
| 289 | ssh-agent with multiple keys | question | P3 | PR #313 (keep key comments) |  |
| 281 | `-sk` FIDO SSH keys | feature | P3 | — |  |
| 361 | Update ssh-agent-lib | maintenance | P2 | PR #376, #325; neu dropped the lib |  |
| 352 | pinentry-tty not killed on Ctrl+C | bug | P2 | psc 8b280d9 (author OK with porting) |  |
| 358 | direnv freezes when agent auto-starts | bug | P2 | PR #388 / neu 418a4f1, 6ae6b8d; PR #322 (daemonize) | Likely stdio inheritance on daemonize. |
| 354 | Shared agent in container, pinentry | bug | P3 | PR #388 |  |
| 324 / 355 (PR) | Biometrics / Touch ID unlock | feature (macOS) | P2 | PR #355 (via BW desktop), PR #395 (Touch ID + FIDO2, huge) | Relevant to macOS owner. |
| 320 | Doc macOS pinentry for Touch ID | docs (macOS) | P2 | — | Cheap. |
| 156 / PR #334 / PR #383 | FIDO2/WebAuthn 2FA | feature | P2 | PRs #334, #383, #395 |  |
| 365 | `rbw edit --field` | feature | P2 | PR #367 |  |
| 35 / 21 | rename entry / edit username; no-op edit should not save | feature | P3 | PR #367 partly |  |
| 11 | Getting passwords is slow | perf | P2 | PRs #344, #359; neu "decrypt entries with a single agent request" |  |
| 130 | Attachments | feature | P3 | PR #389; ryl, psc |  |
| 102 | Orgs/collections on add | feature | P3 | PRs #379, #351 |  |
| 101 / 67 | custom fields of secure notes / field type | feature | P3 | PR #384 (set custom fields) |  |
| 333 | Export vault | feature | P3 | psc |  |
| 246 / 304 | template/inject, `serve` | feature | P3 | PR #323 (inject/run); psc REST API |  |
| 65 | unlock password via CLI param | feature | P3 | PR #336 (stdin) | Security trade-off. |
| 297 | PIN unlock | feature | P3 | PR #308 |  |
| 207 (PR) | Timers continue during sleep | bug | P2 | PR #207; neu | macOS sleep relevant. |
| 185 | 4 KB limit on encrypted fields (ArrayVec panic) | bug | P2 | neu 1725906 "plain array for locked::Vec", "allocate whole pages" | Panic on long notes/keys. |
| 231 | AesCbc256_B64 (type 0) cipher | bug | P3 | — | Legacy, unclear. |
| 168 | HTTPS_PROXY ignored | bug | P3 | — |  |
| 254 | Private CA cert not trusted | bug | P3 | — | rustls-native-certs config. |
| 339 / PR #340 | Document `client_cert_path` | docs | P3 | PR #340 | Trivial. |
| 237 | Automated releases / ARM | infra | P3 | tor release workflow |  |
| 330 | AUR points at dead git.tozt.net | packaging | P3 | — | Fork-irrelevant. |
| 143 | Agent crash at login (mlock PermissionDenied) | bug | P3 | — | Old, Linux/macOS 1.12. |

## Vaultwarden-only / skip

| # | Title | Pri | Notes |
| -- | -- | -- | -- |
| 316 | Email 2FA mail never sent (VW) | P3 | PR #319 may help |
| 161 | 1.9.0 vs vaultwarden | Skip | stale |
| 329 (PR) | RecoveryCode 2FA provider (new VW installs) | P3 | Cheap enum add, harmless for cloud |
| 68 | port in config.json | Skip |  |
| 87 | systemd service | P3 | see #353 |
| 106 | distrobox pinentry | Skip |  |
| 100 | Windows build | Skip |  |
| 266 | Linux clipboard selection | Skip | Linux |
| 253 | WSL2 login redirect | Skip |  |
| 224 | secret service spec | Skip | Linux |
| 382, 153 | yubikey challenge-response | P3 |  |
| 357 | keyring instead of agent | Skip |  |
| 350 | register: sequential pinentry dialogs | P3 |  |
| 347, 302, 220, 210, 195, 119, 77, 58, 337 | misc features (python frontend, pass migration, batch create, match type, sort, TOTP filter, strip spaces, Send, search) | P3/Skip |  |
| 317, 106 | pinentry dupes | P3 |  |
| 338, 364, 378, 385 | already handled | — |  |

## Open PRs worth taking (beyond issues above)

| PR | Title | Pri | Note |
| -- | -- | -- | -- |
| 328 | client version header for edit | P1 | superseded by global #400 fix |
| 362 | clear error on rejected refresh token | P1 |  |
| 376 / 325 | lints + RUSTSEC advisories | P0 (deps security) | Re-run `cargo audit`; tor/dea also patched RUSTSEC-2026-0097/0190/0194 |
| 332 | don't panic when client disconnected | P2 | also in neu |
| 348 | avoid tty stuck forever (pinentry pile-up at 100% CPU) | P2 |  |
| 322 | daemonize -> daemonix (unmaintained dep) | P2 |  |
| 313 | keep ssh key comments | P3 |  |
| 344 / 359 | batch decrypt | P2 | overlapping; pick one |
| 335 | confirm SSH signatures | P2 |  |
| 319 | email 2FA | P2 |  |
| 395 | multi-account + FIDO2 + Touch ID | P3 | huge, review risk |
| 187 | apikey login | P3 |  |
