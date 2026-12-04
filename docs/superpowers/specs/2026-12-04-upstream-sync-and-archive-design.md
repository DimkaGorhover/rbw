# Upstream sync round 1 and archived-item handling — design

Date: 2026-12-04. Status: revised after three reviews, pending owner approval.

## Intent

This fork of doy/rbw (upstream stale since 1.15.0, 2025-12-31) follows
several community forks and takes reviewed fixes from them. Two problems
drive this round:

1. **No visible record of backports.** Decisions live in the uncommitted
   `HANDOFF.local.md`, and `main` was reset to upstream `77464d4`, which
   dropped 16 reviewed commits (kept on `backup/handoff-e843b71`). The owner
   wants to see, in committed docs, what was taken, from where, and what was
   skipped and why, so nothing is backported twice or silently lost.
1. **Archived items leak.** Bitwarden's Archive feature (`archivedDate` on a
   cipher) hides items in every official client, and the desktop SSH agent
   skips archived keys (`!c.isDeleted && !c.isArchived`). rbw ignores the
   flag, so archived logins appear in `list`/`search`/`get` and archived SSH
   keys are offered and used by the rbw SSH agent. Trashed items are already
   dropped (`src/api.rs`, `SyncResCipher::to_entry` returns `None` when
   `deleted_date` is set).

Backend priority: official Bitwarden cloud. Vaultwarden fixes welcome, not a
priority. Platform: macOS daily use; Linux musl builds in CI.

## Goals

- G1. `main` carries the 16 reviewed commits again (fast-forward to
  `e843b71`; it descends from `77464d4`).
- G2. Committed backport record: `docs/backports.md` ledger, ADRs in
  `docs/adr/`, `CHANGELOG.md` `[Unreleased]` entries with inline source
  tags, and the research behind them in `docs/research/2026-12-04/`.
- G3. Security hygiene: confirm the advisory state after the fast-forward;
  no panic on a malformed encrypted string.
- G4. Archived items hidden by default from the CLI and not served by the
  SSH agent after the agent's next successful sync; reachable on purpose
  with `--archived` or an exact UUID; `edit` keeps archive and favorite
  state.
- G5. One pinned toolchain (`mise.toml` + `mise.lock`) used both locally and
  in CI, with `mise run ci` reproducing every CI check, and prek git hooks
  that never rewrite upstream-owned files.

## Non-goals (this round; recorded in the ledger as pending)

- Agent field-decryption oracle (deade1e `fix/disable_field_oracle`), P0 —
  the next project, once its diff has been read. Deferred, not
  deprioritised: it is a large refactor whose diff could not be reviewed in
  this round (ADR 0001 records this).
- crypto-bigint RUSTSEC-2026-0387 — needs ssh-key 0.7; stays ignored in
  `deny.toml`, pending row in the ledger.
- New account crypto format breaking sync (doy #401), P1 — separate project
  with an ADR. Owner's vault is not affected today.
- Deep review of torreirow, deade1e, rylos — the research agent was blocked
  in auto mode; its own task, run where the owner approves tool calls.
- Remaining P1/P2 items from the priority table below.
- `rbw archive` / `rbw unarchive` commands. A maximum cache age for SSH keys.
  Choosing the release version number, cutting a release, pushing, tagging
  (the archive commit only bumps to 1.15.1, see below).
- File-mode hardening for config.json and device_id: skipped. The data dir is
  forced to 0700 on every start, the db is written 0600 through `tempfile`,
  and config.json holds no secrets (email, URLs, timeouts, device id).
  Ledger row: skipped, with that reason.

## Anti-goals

- After the agent has completed a sync with archive support, an archived SSH
  key is listed or used for signing.
- The agent serves SSH keys from a DB that predates archive support.
- `rbw edit` changes an item's archive or favorite state.
- Ledger rows with neither a source (fork SHA, doy issue/PR, or `own`) nor a
  reason.
- Porting pschmitt's browser API or MCP server (standing decision).

## Constraints

- Trust model: pin a commit, read its diff, then take it. Each commit names
  its source in a `(cherry picked from commit …)` trailer or its message.
  Never track another fork's HEAD.
- Checks that must stay green: `cargo build`, `cargo test`,
  `cargo clippy --all-targets --all-features -Dwarnings`, `cargo fmt --check`,
  `cargo deny check`. On macOS use plain `cargo`, not the musl `Makefile`
  targets.
- Global gitignore ignores `.github/` and `*.local.md`: new workflow files
  need `git add -f`.
- Commit on `main` (no feature branch requested). Do not push.
- Existing on-disk DBs (no archive data) must still load.

## Upstream priority classification

Sources: `docs/research/2026-12-04/` (neumannt, low-prio forks, doy issues,
Bitwarden archive behaviour). Every row must be re-checked against the
`e843b71` tree before it is written to the ledger; two rows from the first
draft were already shipped (doy 7c34109 is upstream; `lastKnownRevisionDate`
is sent by restored 6604982).

| Pri | Item | Source | This round? |
| -- | -- | -- | -- |
| P0 | 16 reviewed commits (atomic DB save, refresh tokens #378, escape-sequence strip, locked memory, encryptedFor #385, raw-cipher edit #364, dependency advisories, release workflow, …) | `backup/handoff-e843b71` | yes |
| P0 | rustls / rustls-webpki / spin / anyhow advisories | covered by restored df1c419 | confirm with `cargo deny check` only |
| P0 | crypto-bigint RUSTSEC-2026-0387 | needs ssh-key 0.7 | no — pending |
| P0 | protocol version encoding collision | pschmitt 3ea5eeec; fixed by restored neumannt d153cf0 (`src/protocol.rs:15-17`) | done — record in ledger |
| P1 | crash on malformed encrypted string: `ty[0] - b'0'` underflows (`src/cipherstring.rs:40`); panics in debug/test, wraps to an error in release | pschmitt 3ea5eeec | yes — `wrapping_sub`, one line |
| P0 | Agent field-decryption oracle | deade1e fix/disable_field_oracle, doy #391 | no — next project |
| P1 | Archived items exposed; edit unarchives | doy #399, pschmitt e74bea80 (idea) | yes |
| P1 | config and device_id 0600 | pschmitt 6d0c86c0 (idea) | no — skipped (see Non-goals) |
| P1 | `rbw remove` deletes permanently instead of moving to trash (`src/api.rs:1355`, DELETE) | pschmitt b79c44db | no — pending |
| P1 | `locked::Vec` unlock-after-free panic on musl | pschmitt 5900e994 | no — pending; check against restored 5118b08 first |
| P1 | RSA 0.10 bump | pschmitt d134808d | no — pending |
| P1 | Modern client-version header (EU `invalid_client_version` #400, FIDO2 edit #328, maybe #318/#267) | pschmitt 46186ec, torreirow | no |
| P1 | `get` exits 0 on decrypt failure (#392) | own fix | no |
| P1 | Better refresh-token handling | lvadla 507c3a0c | no |
| P1 | `daemonize` → `daemonix`; CI `--locked` + SHA-pinned actions | nadzyah c36b6aed, neumannt ae179b4 | no |
| P1 | Skip one bad cipher instead of failing the vault (#205) | — | no |
| P1 | New account crypto format (#401) | pschmitt 87fc5ed (reference) | no — separate project |
| P2 | rylos folders/trash/attachments; deade1e SSH sign confirm (doy PR #335); `DecryptMany` (neumannt cfe3a59); `edit --field` (NanShanFish); pinentry over ssh (neumannt 6ae6b8d); Touch ID (#324) | various | no |
| Skip | neumannt dependency-removal series; pschmitt browser API/MCP; natsukagami reprompt patches (superseded) | — | recorded as skipped |

## Approaches considered (archive handling)

- **A. Store the flag, filter where entries are read (chosen).** Parse
  `archivedDate` at sync into `db::Entry`, keep archived entries in the DB,
  filter in the SSH agent and in CLI lookups. Supports `--archived` and UUID
  lookup.
- B. Drop archived items at sync like trash. Smallest, but makes `--archived`
  impossible; rejected by the owner's choice of an opt-in flag.
- C. Filter only in the agent. Does not work: the CLI reads `db.entries`
  directly (`src/bin/rbw/commands.rs` `find_entry`, `list`, `search`).

## Decided behaviour

### Archive: data

- Sync reads the cipher's archive date into `Entry` as an optional
  timestamp, with the same serde style as `DeletedDate`:
  `rename = "ArchivedDate", alias = "archivedDate"`, plus
  `#[serde(default)]` so old DBs load. Trash handling unchanged (an item both
  trashed and archived stays dropped).
- `Db` gets a `#[serde(default)]` marker meaning "written by a sync with
  archive support". Old DBs load with it unset.

### Archive: SSH agent

- Guarantee: an archived key is not listed or used for signing **after the
  agent's next successful sync**. Between syncs (hourly by default; never
  with `sync_interval = 0`; never after the refresh token is rejected) the
  agent works from what it last knew. Keys keep working offline.
- No new agent state. `get_ssh_public_keys` and `find_ssh_private_key`
  (`src/bin/rbw-agent/actions.rs`) already load the DB on every request;
  both skip entries with an archive date. When the DB lacks the
  archive-support marker, both refuse SSH keys until a sync succeeds. (An
  in-memory set like master-password reprompt was considered and dropped: it
  would only copy what the agent just wrote to the DB.) ADR 0002 records that
  a same-user process editing the DB file is out of scope: that process can
  already use the agent socket to sign with any active key.
- Refusing is never silent: the agent logs one line to its log with the
  reason and the cure (`rbw sync`, or `rbw login` if the refresh token was
  rejected). The changelog entry says the same. Note the interaction with
  restored b59e589: with a rejected refresh token and an old DB, SSH keys
  stay unavailable until `rbw login`.
- When the refresh token has been rejected, the agent logs a warning that
  archive changes in Bitwarden can no longer be seen.
- Upgrade: the archive commit bumps `Cargo.toml` to **1.15.1**. The CLI
  restarts the agent when the protocol version differs
  (`src/bin/rbw/commands.rs` `check_agent_version`), so the old agent, which
  would otherwise keep syncing and writing archive-less DBs, is replaced on
  the next `rbw` command. `ssh` never runs the CLI, so the changelog and ADR
  0002 still say to run `rbw stop-agent` (or any `rbw` command) after
  upgrading. The release version is chosen later and must be higher.

### Archive: CLI

- `list`, `search`, `get` (and the other commands that resolve an entry by
  name/URL/fuzzy match: `code`, `edit`, `remove`, `history`) hide archived
  entries by default.
- `--archived` on `list`, `search`, `get`: show **only** archived entries
  (same meaning as `bw list items --archived`).
- The UUID bypass applies only to an **exact id match**: an exact UUID finds
  the entry whether it is archived or not, with or without `--archived`.
  Name, URL and fuzzy fallbacks (including the fallback in
  `find_entry_undecrypted`) always apply the archive filter.
- `--raw` output uses the same filter as normal output.
- Other name-resolving commands reach archived items by UUID only.

### Archive: edit

- The restored raw-cipher edit (`get_cipher` → modify → `update_cipher`)
  round-trips the server JSON, which includes `archivedDate` and `favorite`.
  The server clears both when a PUT omits them (Bitwarden server
  `CipherRequestModel.cs:195`).
- To make this testable, the JSON change inside `edit()`
  (`src/bin/rbw/commands.rs`) is split into a pure function: cipher JSON plus
  the new encrypted values in, cipher JSON out. A unit test checks that
  `archivedDate` and `favorite` come out unchanged.
- The unit test covers only the client side. A manual check against
  bitwarden.com is required: archive a throwaway item, `rbw edit` it, confirm
  it is still archived and still a favorite in the web vault.

### Archive: tests

Besides the edit test above, three small unit tests, so a later cherry-pick
cannot silently bring archived keys back:

- an archived entry is skipped by the SSH entry filter (extract the filter
  into a function both SSH loops call, if needed to test it);
- `find_entry_undecrypted` hides an archived entry by name but finds it by
  exact UUID;
- a DB JSON without archive fields loads, with the marker unset.

### Toolchain (mise)

Why: Rust is unpinned today (CI uses latest stable, local is 1.96 via
rustup), and clippy runs with `-Dwarnings`, so a new Rust release can turn
CI red with no code change. One pinned tool list for local and CI.

- `mise.toml`, committed, in the style of the owner's other projects
  (cc-private, terraform-gitlab):
  - `[settings] minimum_release_age = "7d"`.
  - `rust = { version = "1.96.0", components = "clippy,rustfmt" }` — the
    only exact pin, because a clippy release can break `-Dwarnings`.
  - `latest` (frozen by `mise.lock`): `cargo-deny`, `jq` (Makefile version
    lookup), `gh` (backport research), `prek`, `gitleaks`, `shellcheck`,
    `ryl` (`[tool_alias] ryl = "github:owenlamont/ryl"`), `uv` (mdformat
    runs as a `language: python` hook). Prefer prebuilt-binary backends over
    `cargo:`; builder's choice.
  - Not included: cargo-audit (overlaps cargo-deny), cross, cargo-deb,
    shfmt (no fork-owned shell scripts yet; add it with the first one).
- `mise.lock`, committed, with per-platform checksums (macOS arm64/x86_64,
  Linux x86_64), matching the pin-and-review trust model. A `lock:mise` task
  bumps it (`mise lock --bump`), as in cc-private.
- Tasks, one definition per command, used by both hooks and CI:
  `fmt` (`cargo fmt`), `lint` (clippy
  `--all-targets --all-features -- -Dwarnings`, `fmt --check`), `test`
  (`--all-features`), `deny` (`cargo deny check`), `pre-commit`
  (`prek run --all-files` for the pre-commit stage, then
  `--stage pre-push`, `--cd {{config_root}}`), `ci` (`pre-commit` plus
  anything CI runs that no hook covers, e.g. `cargo doc` with
  `-Dwarnings`). The Makefile stays for packaging; its targets are
  musl-only.

### Git hooks (prek)

- `.pre-commit-config.yaml`, prek-only (`repo: builtin`, `groups`), header
  comment saying so, `minimum_prek_version` set,
  `default_install_hook_types: [pre-commit, pre-push]`,
  `default_stages: [pre-commit]`. Groups: `modify` (rewrites files) and
  `validate` (read-only), validate hooks at a shared `priority` after all
  modify hooks, as in cc-private.
- Hooks:
  - meta: `check-hooks-apply`, `check-useless-excludes`.
  - Rust, pre-commit: `mise run fmt` (modify), `mise run lint` (validate),
    both `pass_filenames: false`, `types: [rust]`.
  - Rust, pre-push: `mise run test`, `mise run deny` (deny needs network
    for the advisory DB).
  - `gitleaks` on staged changes (same args as cc-private's
    `check:gitleaks`).
  - `shellcheck` (validate) on all shell scripts, upstream included. Fix the
    2 current findings in `bin/rbw-pinentry-keyring` (the only script with
    findings); ledger row with source `own`. This is a deliberate one-off
    exception to "never rewrite upstream files", by hand, not by a hook.
  - `ryl` YAML lint with a `.yamllint.yaml` modelled on terraform-gitlab's.
  - builtin read-only: `check-added-large-files`, `check-case-conflict`,
    `check-json`, `detect-private-key`, `check-merge-conflict`,
    `check-executables-have-shebangs`, `check-symlinks`; pre-commit-hooks
    `forbid-submodules`.
  - Fork-owned-only rewriting hooks: `trailing-whitespace`,
    `end-of-file-fixer`, `mixed-line-ending --fix=lf`, `pretty-format-json`
    (`--autofix --no-sort-keys --no-ensure-ascii`), and `mdformat` (with
    mdformat-gfm, mdformat-frontmatter).
- **Fork-owned scope:** rewriting hooks touch only `docs/`, `.github/`,
  `mise.toml`, `.pre-commit-config.yaml`, `.yamllint.yaml`, `renovate.json`
  (one shared `files:` regex). Upstream-owned files (README.md, CHANGELOG.md,
  `src/` except via rustfmt, `bin/`, `tools/`, Makefile) are never rewritten
  by a hook, so cherry-picks from doy and other forks keep applying cleanly.
  `src/` is already rustfmt-clean, so `cargo fmt` is safe.
- Setup: `prek install` (both hook types). CI's lint job runs
  `mise run pre-commit`, replacing its separate clippy/fmt/deny steps.
- CI (`.github/workflows/tests.yaml`, `release.yaml`) installs tools with
  `jdx/mise-action` instead of `dtolnay/rust-toolchain` and
  `cargo binstall cargo-deny`. Cross targets (musl, x86_64-apple-darwin) are
  added per job with `rustup target add`, not listed in `mise.toml`, so a
  local install stays light. clang-18 for musl still comes from apt. The
  Android job keeps installing `cross` itself with binstall.
- Renovate bumps `mise.toml` and `mise.lock`; a Rust bump PR carries its own
  clippy fixes. If the restored `renovate.json` restricts
  `enabledManagers`, add `mise`.
- `.github/` is globally gitignored: workflow edits need `git add -f`.

### Backport record

- `docs/backports.md` is written first, before any code work, seeded from
  `docs/research/2026-12-04/` after the re-check above. One row per evaluated
  upstream commit or issue: source (fork SHA, doy issue/PR, or `own`),
  summary, priority, status (taken / ported / skipped / pending), our commit,
  reason. It is the single list of skips, the never-port items included.
- `docs/adr/`, for big decisions and big backports:
  - 0001 fork policy — trust model, sources and tiers, release sequencing,
    why the oracle fix is deferred; links to the ledger for the never-port
    list instead of repeating it. Moved from HANDOFF.local.md.
  - 0002 archived items — this design's archive decisions and threat model.
  - 0003 raw-cipher edit (neumannt 99dc658 → our 6604982).
  - 0004 page-aligned locked memory (neumannt f05863b + 1725906 + part of
    fdd0d8e → our 5118b08).
- `CHANGELOG.md` `[Unreleased]`, Keep a Changelog groups, inline source tags,
  e.g. `* Atomic database save (neumannt@5d70db9, doy#393)`. Use the
  changelog-generator skill. The archive entry tells users to run
  `rbw stop-agent` after upgrading, and how to recover when SSH keys are
  refused (`rbw sync` / `rbw login`).
- `HANDOFF.local.md` keeps only private session notes; decisions and the
  commit table move to the ADRs and ledger.

## Order

1. Fast-forward `main` to `e843b71`, so the restored SHAs match the ledger.
1. Ledger and research commit; ADRs 0001, 0003, 0004.
1. Archive with plain `cargo` (data → agent → CLI → edit split → tests),
   version bump to 1.15.1, ADR 0002, changelog. First, because it is the
   only user-facing security fix this round and must not wait on CI
   plumbing.
1. `wrapping_sub` fix in `src/cipherstring.rs`; `cargo deny check`; record
   both in the ledger.
1. Toolchain: `mise.toml`, `mise.lock`, tasks, `.pre-commit-config.yaml`,
   `.yamllint.yaml`, shellcheck fix, `prek install`, CI on mise-action. From
   here on, `mise run ci` is the check.
1. Manual checks against the real vault: unlock, sync, get, the archived-SSH
   key case, and the edit check above.

## Left to the builder

- Exact field/type names, flag wiring in clap, test layout.
- ADR template (short MADR style is fine).
