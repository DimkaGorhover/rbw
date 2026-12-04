# neumannt/rbw vs doy/rbw (base 77464d4, 1.15.0)

Fetched 2026-12-04. Only branch: `neumannt/main` (tip 6ae6b8d, 2026-11-03), 39 commits ahead of 77464d4.
Issues are disabled on the repo; 0 PRs; 0 releases/tags. Author Thomas Neumann, all commits Nov 2-3 2026.

## NEW since previous evaluation

| SHA | Description | Category | Prio | Effort | Risks / deps |
| -- | -- | -- | -- | -- | -- |
| 53bd782 | Bump rustls 0.23.35->0.23.46, rustls-webpki 0.103.8->0.103.16 (TLS cert-verification/handshake advisories), bytes, rand, anyhow, spin (yanked); deny.toml: ignore RUSTSEC-2026-0386 (tokio AsyncFd), `[sources]` crates.io only | security/dependency | **P0** | S - redo as `cargo update -p rustls -p rustls-webpki -p bytes -p rand -p anyhow -p spin`, don't cherry-pick Cargo.lock | deny.toml hunks assume dependency removals (drops skip entries for bitflags/thiserror, MPL-2.0 license); our tree still has ssh-agent-lib/region etc., so keep those entries. Verify with `cargo deny check`. |
| ae179b4 | `--locked` on all cargo invocations, GH Actions pinned by commit SHA, CI token read-only | infra (supply-chain) | P1 | S | Workflow file may differ; adapt by hand |
| 6ae6b8d | Over SSH (SSH_CONNECTION set) drop DBUS_SESSION_BUS_ADDRESS for pinentry so gnome3 pinentry falls back to tty; treat empty env vars as unset | bugfix | P2 | S (+tests included) | Builds on 418a4f1 (pinentry env), so port after it. Behaviour change for users who deliberately want desktop prompt over ssh |
| cfe3a59 | `DecryptMany` agent request: decrypt all cipherstrings in one socket round-trip (big speedup on large vaults); based on rylos/rbw@010d736 (doy/rbw#359) | feature/perf | P2 | M-L (372 lines, protocol change) | Protocol addition: client/agent version must match (d153cf0 protocol version calc handles that). Likely overlaps with rylos backport - port once only |
| 4f4a9b0 | Master-password reprompt asked once per DecryptMany batch instead of per field | bugfix | P2 | M | Requires cfe3a59 |
| f411e26 | `rbw rm` moves to trash (PUT /ciphers/{id}/delete); `rm --permanent`, `rbw trash`, `rbw restore`; sync keeps trashed entries in separate `db.trash` | feature (**trash**) | P2 | M | Changes default semantics of `rbw rm` (safer, matches bw). db schema gains `trash` (serde default, backward compatible). Removes deleted_date filter from `to_entry` and partitions in sync instead - any other caller of `to_entry` would now see deleted ciphers; check. |
| be534a9 | `rbw show`: entry like `get --full` but secrets replaced by the command to copy them | feature | P3 | M | CLI surface; prereq for TUI |
| 9f66a78 | `rbw tui` full-screen browser (fuzzy search, folder/type sidebar, copy, live TOTP), no new deps beyond rustix "event" | feature | P3 | L (2.4k lines) | Depends on be534a9, cfe3a59, 8372c9b, and clipboard.rs from 6c46f23 (skipped arboard removal). rylos/rbw has its own TUI - pick one |
| b349bd0 | TUI clears clipboard after 30 s / on exit (only if unchanged; hash kept) | feature/security-hardening | P3 | M | Needs TUI + external-tool clipboard.rs (6c46f23) |
| 1fa3be3 | `wl-copy --sensitive` so clipboard managers skip passwords | security-hardening | P3 | S logic, but needs 6c46f23 | Our tree uses arboard; no clipboard.rs exists at 77464d4. Equivalent for arboard: set `x-kde-passwordManagerHint` via arboard's `exclude_from_history()` (wayland/linux SetExtLinux) - possible small independent port |
| 09a849e | ssh-rsa (SHA-1) signing branch made explicit error (was always failing + missing DigestInfo) | bugfix | Skip (tied to 88e0c88 custom ssh agent) | - | Only relevant if ssh-agent-lib removal is ported |
| 392ddd4 | Only enable used tokio features (drops parking_lot) | dependency | P3 | S | Compile check only |
| 9066894 | idna unicode-rs backend instead of icu4x (-15 crates) | dependency | P3 | S | Cargo.toml feature tweak on url/idna |
| 1170012 | Remove is-terminal, urlencoding, rand 0.8 direct dep, futures | dependency | P3 | S | Touches ssh_agent.rs/notifications; trivial |
| 664d952 | jiff instead of humantime for history timestamps | dependency | P3 | S | Output format changes slightly (trailing zeros) |
| 8191cae | XDG dirs computed directly, drop `directories` crate | dependency (removal series) | Skip | - | Same class as deliberately skipped series |
| 0c1a916 | `make lint` target | infra | P3 | XS | - |
| 55ff9f3 | README describes the fork, Cargo.toml repo URL | noise | Skip | - | - |

## Previously evaluated (approved, now only in reflog e843b71; NOT on main)

| SHA | Description | Category | Prio | Status |
| -- | -- | -- | -- | -- |
| d153cf0 | fix protocol version calculation | bugfix | P1 | approved, needs re-apply |
| 5d70db9 | atomic db save | bugfix (data loss) | P1 | approved, re-apply |
| 6f3eae1 + b635571 | keep rotated refresh tokens / stop retrying on rejected token (#378) | bugfix (official cloud) | P1 | approved, re-apply |
| aebae27 | no panic if client disconnected before error | bugfix | P1 | approved, re-apply |
| 5ac3f99 | cached entries usable after refresh token rejected | bugfix | P1 | approved, re-apply |
| 842dc71 | refuse empty piped input in `rbw edit` | bugfix (data loss) | P1 | approved, re-apply |
| 418a4f1 | agent's own env for pinentry until client connects | bugfix | P2 | approved, re-apply (prereq of 6ae6b8d) |
| feb7847 | lock/sync timers keep running through suspend | security/bugfix | P0/P1 | approved, re-apply |
| 4019e47 | send encryptedFor on create/update (#385) | bugfix (official cloud) | P1 | approved, re-apply |
| 99dc658 | edit based on server's current raw cipher (#364) | bugfix (data loss) | P1 | approved, re-apply |
| 8372c9b | strip terminal escape sequences from vault data | security | P0 | approved, re-apply |
| f05863b + 1725906 + fdd0d8e | page-aligned locked memory (fdd0d8e also replaces open/textwrap/region) | security | P0 | approved; fdd0d8e partly overlaps dep removal |
| 5e12dc5 | ignore SSO callback without expected state | (security-ish) | Skip | deliberately skipped (lives in axum path) |
| 88e0c88, 6c46f23, 0b71497, 7955a5e, 8f28049, aff2711 | remove ssh-agent-lib, arboard, axum, totp, uuid, daemonize | dependency removal | Skip | deliberately skipped |

## Flags

- **Archived items (Bitwarden archive / `archivedDate`)**: nothing in neumannt. `git grep -i archiv neumannt/main -- src` hits only Apple doc URLs. Archived ciphers will still show up in list/get/ssh-agent there, same as upstream.
- **Trash filtering**: upstream 77464d4 already drops `deleted_date` ciphers in `SyncResCipher::to_entry` (src/api.rs:438). f411e26 moves that filter into sync (`partition` at neumannt src/api.rs:1164) and stores trashed entries in `db.trash`. Net filtering for `entries` unchanged; risk only if `to_entry` is used elsewhere.
- **SSH agent key filtering**: no new filtering in neumannt. Keys come from `db.entries`, so trashed keys stay excluded (unchanged); archived keys are NOT excluded. 09a849e only touches the signing path.

## Suggested order

1. 53bd782 (as cargo update) - P0
1. Re-apply reflog e843b71 approved set (P0/P1)
1. ae179b4 CI hardening
1. 6ae6b8d, then cfe3a59 + 4f4a9b0 (coordinate with rylos DecryptMany origin), f411e26
1. Optional: be534a9, TUI (only if choosing neumannt's over rylos'), arboard `exclude_from_history` instead of 1fa3be3
