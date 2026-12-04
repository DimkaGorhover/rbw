# Low-priority upstream fork survey (vs doy/rbw main, 1.15.0, last commit 2025-12-31)

Method: `gh api repos/<o>/rbw/branches`, `gh api repos/doy/rbw/compare/main...<o>:<branch>`,
`gh issue list` / `gh pr list --state all`. Commit bodies + file lists read for every candidate.
Upstream open PRs (`gh pr list -R doy/rbw`) cross-checked for duplicates.
Survey date: 2026-12-04.

Legend: Priority P0 security / P1 deps + correctness vs official Bitwarden cloud / P2 useful feature / P3 / Skip. Effort S/M/L.

## Fork overview

| Fork | Branches | Ahead of doy/main | Issues/PRs | Activity |
| -- | -- | -- | -- | -- |
| natsukagami | main (0 ahead, 30 behind), fix-repeat-password-prompt (+2, 30 behind = based on pre-1.15 code) | 2 | issues disabled, no PRs | last push 2025-09 |
| NanShanFish | main (+9), dev (+16), feat/edit-field (+7), fix/edit-item-key (+1), fix/fish-completion (+1), fix/refresh-token-error-handling (+1) | 16 (dev) | issues disabled; PR #1 merged (devgar edit-field fix) | last push 2026-10-14 |
| nadzyah | main (0 ahead), daemonize-to-daemonix (+1), manpage (+1) | 2 | issues disabled, no PRs | last push 2026-07 |
| lvadla | main = lvadla/vaultwarden-compat (+2) | 2 | issues disabled, no PRs | last push 2026-10-30 |
| pschmitt | main (+1256), plus json\*, v2-encryption, agent/\*, renovate | ~1256 | Renovate dashboard + ~200 Renovate PRs | daily |

## Classified changes

### natsukagami

| Commit | Change | Category | Prio | Effort | Notes |
| -- | -- | -- | -- | -- | -- |
| 4f654938 | `get`/`search` skip ciphers needing master-password reprompt (`skip_protected` in agent decrypt req, `--include-protected-fields`) | bugfix | P3 | M | Based on old code; doy already fixed most of this (2fff6d69 "don't force reprompt for empty fields", bb0e1b54/e7690a20 "decrypt fewer entries", 2651343d "don't search hidden fields"). Verify before porting; probably Skip. |
| f547890a | Do not decrypt fields when `get` only matches names | bugfix | Skip | S | Superseded by doy's bb0e1b54 "decrypt fewer entries when using rbw get". |

### NanShanFish (all mirrored as upstream PRs #362, #366, #367)

| Commit | Change | Category | Prio | Effort | Notes |
| -- | -- | -- | -- | -- | -- |
| d02e5ae6 | Encrypt with the per-item key (cipher `key`) when editing keyed entries | bugfix (data integrity) | **P1** | S-M | Bitwarden cloud now creates items with individual cipher keys; editing them without this mixes keys and corrupts the item for official clients. Dup: doy PR #366 (same), doy PR #368 (Mic92), pschmitt 5d01e639 (also round-trips `Key` on PUT + soft history-decrypt failures). Pick one; pschmitt's is most complete but entangled. |
| f51c5042 | Clear error when refresh token is rejected (invalid_grant) | bugfix | P1 | S | Dup: doy PR #362, lvadla 507c3a0c (superset), pschmitt a0f286ab (`Error::SessionExpired`). |
| 8b72b4f8, 4c392607, f6b51cea, 3b5eccd2, e9155893 | `rbw edit --field NAME` (single-field edit), keep URI match types, exact/ci/substring custom-field matching, `--create`, verbatim stdin, fish completions | feature | P2 | M | f6b51cea fixes a real bug in 8b72b4f8 (compared against encrypted field names) - port together. 8b72b4f8 also adds a `src/bin/rbw-dbcheck.rs` helper bin (skip it). Dup: doy PR #367; pschmitt 5bd0ab33/56379fd6 (own impl). 4c392607 (keep URI match type on edit) is a correctness fix worth taking even without `--field`. |
| 5419983b, 7be17cfb, ceb99dae, 6419c176 | SSH agent: require pinentry confirmation per signature, GUI-pinentry-only for confirmations, confirm without password | security feature | P2 | L | Touches agent, config, pinentry, protocol (~800 lines). Dup concept: doy PR #335 (deade1e "confirmation on SSH signature request") - compare with the top-tier deade1e fork survey. |
| 82c9c3b7 | Cache SSH agent public keys on disk so `ssh-add -L` works while locked | feature | P3 | M | Writes key list to a new cache file (`src/ssh_agent_cache.rs`); privacy trade-off (public keys + names on disk). |
| 52f61844, f1f054bc | README fork notes / deployment docs | noise | Skip | - |  |

### nadzyah (mirrored as upstream PRs)

| Commit | Change | Category | Prio | Effort | Notes |
| -- | -- | -- | -- | -- | -- |
| c36b6aed | Replace unmaintained `daemonize` 0.5 with `daemonix` | dependency (RUSTSEC unmaintained) | **P1** | S | 3-line code change. Dup: doy PR #322 (alexanderkjall), pschmitt fe64f418 (same author). |
| 23c9e299 | Add `rbw.1` man page (234 lines, hand written) | docs | P3 | S | Dup: doy PR #360. Hand-written page drifts; consider clap_mangen instead. |

### lvadla (Vaultwarden compat patchset, documented in PATCHES.md, version 1.15.0-patched.1)

| Commit | Change | Category | Prio | Effort | Notes |
| -- | -- | -- | -- | -- | -- |
| 841f2ac1 | Store user id from sync, send `encryptedFor` on cipher create/update; sync first if cache lacks id | bugfix (server compat) | **P1** | S | Vaultwarden 1.37.4 rejects writes without it (422); Bitwarden server also checks it when present. Cherry-pick of doy PR #386 (junmo-kim). Dup: pschmitt e66c6ce0 (takes id from JWT `sub`, no db change - simpler). |
| 507c3a0c | Persist rotated refresh tokens (CLI + agent paths, folders), keep old token if none returned, handle non-2xx refresh before JSON parse, actionable error; 12 new tests | bugfix | **P1** | M | Best-tested version. Supersedes NanShanFish f51c5042. Dup: doy PR #378 (fredrikekre), pschmitt 9341502a + a0f286ab. Recommended source. |

### pschmitt (scan only; browser/MCP/TUI/passkey/remote-API ignored)

Security / hardening:

| Commit | Change | Category | Prio | Effort |
| -- | -- | -- | -- | -- |
| 3ea5eeec | Protocol VERSION encoding collided (major/minor/patch all \*1e6) so version check could pass wrongly; `CipherString::new` underflow panic on bad type char; agent no longer dies on failed accept(); websocket notification panics removed | security/bugfix | **P0/P1** | S (split: protocol.rs + cipherstring.rs + agent.rs). Check local version encoding (recent commit c8f1ad3 "constify the rbw version") first. |
| 5900e994 | `locked::Vec` field order: munlock after free -> panic on musl; reorder fields | security/bugfix | P1 | S (one-line reorder in src/locked.rs) |
| 6d0c86c0 | Create db temp file, config.json, device_id with mode 0600 | security | **P0** | S (cherry-pick only the file-mode part; rest is clippy noise) |
| c2909003 | Atomic db save (temp + rename), removes `XXX need to make this atomic` | bugfix | P1 | S. Combine with 0600 temp file. |
| 8b280d9c | Kill pinentry when client disconnects (Ctrl+C) | bugfix | P2 | M |
| 062f1b37, 04a19fd0, 49d01d93, a723b406, 69cd648a, 91b4fc17(FluffyDiscord), c661f4d5 | RUSTSEC fixes: crypto-bigint timing (2026-0387), ctutils (2026-0385), rustls (2026-0346/7/8), rustls-webpki, anyhow (2026-0190), misc transitive | dependency | **P1** | S each - do as our own `cargo update` + `cargo deny`, not cherry-picks. Dup: doy PR #376, #325. |
| d134808d | RSA crate -> 0.10 (Marvin timing advisory RUSTSEC-2023-0071) | dependency/security | P1 | M (API changes) |

Bitwarden API correctness:

| Commit | Change | Category | Prio | Effort |
| -- | -- | -- | -- | -- |
| b79c44db | `rbw remove` used `DELETE /ciphers/{id}` = permanent delete; switch to `PUT /ciphers/{id}/delete` (trash), add `--force` | bugfix (data loss) | **P1** | S |
| 26be1cad | Send `lastKnownRevisionDate` on edits so server rejects stale overwrites; sync after set | bugfix (data loss) | P1 | S |
| 78b5c17e, f74d6d60 | Full-replace PUT drops unmodeled fields: carry identity company, passwordRevisionDate, autofillOnPageLoad, URI checksum, linked fields, reprompt, etc. | bugfix (data loss) | P1 | L (heavily entangled with fork-only types) - re-implement the idea (serde-flatten unknown fields) rather than port |
| 5d01e639 | Per-item cipher key on edits (see NanShanFish d02e5ae6) | bugfix | P1 | dup |
| e66c6ce0 | `encryptedFor` from JWT `sub` (see lvadla) | bugfix | P1 | dup |
| 9341502a, a0f286ab, 1c7d0a89, bf8404a6 | Rotated refresh tokens; SessionExpired; include response body in errors | bugfix | P1 | dup of lvadla 507c3a0c |
| 46186ec6, b6f88f44? (b6f65bd9) | Send fixed modern `Bitwarden-Client-Version` (>=2023.10.0, \<2025.11.0) so cloud allows editing FIDO2-bearing logins | bugfix | P1 | S. Upstream already sends "2024.12.0" at one site (api.rs:1162) - check all call sites incl. blocking client (dup: doy PR #328). |
| f09f8c9c | Attachment filename must be encrypted with cipher key, not attachment key | bugfix | P2 (only if attachment upload exists here) | S |
| d5edacf8 | Fallback to entry key for legacy attachment filenames | bugfix | P3 | S |
| 9e01924b | `add` dropped custom fields | bugfix | P3 (fork-only add paths) | S |
| c0b57339, 0719338e | camelCase sshKey fields on create/edit | bugfix/feature | P3 | S |
| 4c224976 | Reencrypt kept PKCS#7 padding (fork-only move feature) | bugfix | Skip | - |

Archive (archivedDate):

| Commit | Change | Category | Prio | Effort |
| -- | -- | -- | -- | -- |
| e74bea80 | Parse `ArchivedDate`; archived/trashed survive sync but hidden from list/search by default (`--include-archived`, config `hide_archived`); `rbw archive/unarchive/restore` | feature + correctness | **P1** for the hide-archived-from-list part (upstream only knows `deleted_date`, api.rs:426, so archived items show as live entries); P2 for archive/unarchive/restore commands | M (entangled with TUI/nix module; reimplement the minimal filter) |
| cb304fde | Exclude trashed entries from export | bugfix | Skip (export is fork-only) |  |

SSH agent key filtering: no dedicated commit found in pschmitt's log (searched agent/ssh/key/filter/sign/identity). Only SSH-adjacent items are unlock-over-SSH UX (dc48da6d, 0ade4cc2), OSC52 clipboard (f27f0e97) - Skip. For key filtering look at top-tier forks / doy PR #313 (don't truncate key comments), #335.

Skip (noise / out of scope): all Renovate PRs, multi-account, TUI, passkeys, browser extension, MCP, remote REST API, Home Assistant, Termux, nix/HM module, collections/orgs management, import/export, mirror, rbw security (change-password/rotate-key/kdf), WebAuthn 2FA (port of doy PR #383 - evaluate from source PR if wanted, P2/L).

## Duplicate map

| Change | Sources |
| -- | -- |
| Item-key encryption on edit | NanShanFish d02e5ae6 = doy#366; doy#368 (Mic92); pschmitt 5d01e639 |
| encryptedFor | lvadla 841f2ac1 = doy#386; pschmitt e66c6ce0 |
| Refresh token rotation / rejected refresh | lvadla 507c3a0c; doy#378; doy#362 = NanShanFish f51c5042; pschmitt 9341502a + a0f286ab |
| daemonize -> daemonix | nadzyah c36b6aed; doy#322; pschmitt fe64f418 |
| edit --field | NanShanFish (doy#367 + devgar fix); pschmitt 5bd0ab33 |
| SSH signature confirmation | NanShanFish 5419983b..6419c176; doy#335 (deade1e) |
| Man page | nadzyah 23c9e299 = doy#360 |
| RUSTSEC bumps | pschmitt many; doy#376, #325 |
| Client-Version header for edits | pschmitt 46186ec6/b6f65bd9; doy#328 |

## Recommended backport order

1. P0: pschmitt 6d0c86c0 (0600 file modes, file-mode part only) + c2909003 (atomic db); pschmitt 3ea5eeec (protocol version collision + cipherstring panic) after checking local c8f1ad3.
1. P1 deps: daemonix (nadzyah c36b6aed), `cargo update` + `cargo deny` for RUSTSEC set, RSA 0.10.
1. P1 correctness: lvadla 841f2ac1 (encryptedFor) + 507c3a0c (refresh tokens, has tests); NanShanFish d02e5ae6 (item key); pschmitt b79c44db (soft delete), 26be1cad (lastKnownRevisionDate), archivedDate filtering (reimplement from e74bea80), client-version header audit (46186ec6).
1. P2: NanShanFish edit --field set (8b72b4f8+4c392607+f6b51cea+fish), SSH signature confirmation (compare with deade1e), pinentry cancel on disconnect (8b280d9c).
1. P3/Skip: man page, ssh pubkey cache, natsukagami reprompt skip.
