# Upstream Sync Round 1 and Archived Items Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Restore the 16 reviewed backports, record every backport decision in committed docs, stop rbw from exposing Bitwarden-archived items (above all archived SSH keys), and pin the toolchain with mise + prek.

**Architecture:** Archive state is stored per entry (`archived_date`) plus a DB-level `archive_aware` marker set by the agent's sync. The SSH agent reads both through one helper on `Db`; the CLI filters through one predicate, with exact-UUID lookup bypassing it. Docs (ledger, ADRs, changelog) land before code so every later commit has a row to point at.

**Tech Stack:** Rust 1.96 (edition 2021), serde/serde_json, clap, tokio, ssh-agent-lib; mise, prek, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-04-upstream-sync-and-archive-design.md`

## Global Constraints

- Commit on `main`; never push, tag or release.
- Each backport names its source in a `(cherry picked from commit …)` trailer or its message.
- Checks green after every code task: `cargo build`, `cargo test`, `cargo clippy --all-targets --all-features -- -Dwarnings`, `cargo fmt --check`, `cargo deny check`. On macOS use plain `cargo`, never the musl `Makefile` targets. From Task 9 on, `mise run ci` replaces this list.
- Existing on-disk DBs (no archive fields) must still load.
- Never rewrite upstream-owned files by hook (README.md, CHANGELOG.md history, `src/` except rustfmt, `bin/`, `tools/`, Makefile). Only exception: the hand fix to `bin/rbw-pinentry-keyring` in Task 10.
- `.github/` and `*.local.md` are globally gitignored: `git add -f` for workflow files.
- Version for this round: `1.15.1` (Task 7). Do not choose a release version.
- Never port pschmitt's browser API or MCP server.

## Review Focus

1. Server sends `"archivedDate": null` (not absent) → entry is not archived. Test in Task 3.
1. Item both trashed and archived → still dropped at sync, never shown with `--archived`. Test in Task 3.
1. Sign request for an archived key whose public key matches → refused, same as listing. Both SSH paths use `Db::ssh_key_entries`; test in Task 3.
1. `rbw get <uuid-of-archived-item>` without `--archived`, and `rbw get --archived <uuid-of-active-item>` → both found. Test in Task 5.
1. Agent upgraded but DB still old (no marker), possibly offline → SSH keys refused with a log line naming `rbw sync` / `rbw login`, never silently served from archive-less data. Test in Task 3 (marker), log wording pinned in Task 4.

______________________________________________________________________

### Task 1: Restore main and commit the spec

**Files:**

- Commit: `docs/superpowers/specs/2026-12-04-upstream-sync-and-archive-design.md`, `docs/research/2026-12-04/*.md`, this plan

- [ ] **Step 1: Fast-forward**

Run: `git merge --ff-only backup/handoff-e843b71`
Expected: `Fast-forward`, `git log --oneline 77464d4..HEAD | wc -l` prints `16`.

- [ ] **Step 2: Verify the restored tree**

Run: `cargo build && cargo test && cargo clippy --all-targets --all-features -- -Dwarnings && cargo fmt --check && cargo deny check`
Expected: all pass (HANDOFF says they passed at e843b71 on rustc 1.96).

- [ ] **Step 3: Commit docs**

```bash
git add docs/superpowers docs/research
git commit -m "docs: design, plan and research for upstream sync round 1"
```

### Task 2: Backport ledger and ADRs 0001, 0003, 0004

**Files:**

- Create: `docs/backports.md`, `docs/adr/0001-fork-policy.md`, `docs/adr/0003-raw-cipher-edit.md`, `docs/adr/0004-page-aligned-locked-memory.md`

- Modify: `HANDOFF.local.md` (not committed)

- [ ] **Step 1: Write `docs/backports.md`**

Columns exactly: `Source | SHA / ref | Summary | Pri | Status | Our commit | Reason`. Status ∈ `taken`, `ported`, `skipped`, `pending`. Source ∈ fork name, `doy#N`, or `own`. Rows:

- the 16 commits from HANDOFF's table (our SHAs from `git log 77464d4..HEAD`); df1c419, 7690390, e843b71 have source `own`;
- HANDOFF "Skipped on purpose" items;
- every row of the spec's priority table (re-check each against the current tree first: grep for the fix before marking `pending`);
- skipped: config/device_id 0600 (reason from spec Non-goals), pschmitt browser API/MCP, neumannt dependency-removal series, natsukagami reprompt patches;
- pending: torreirow/deade1e/rylos deep review (blocked in auto mode).

Rows for this round's own work (archive, `wrapping_sub`, shellcheck fix, toolchain) are added by the task that does them.

- [ ] **Step 2: Write ADRs** (short MADR: Context / Decision / Consequences)

- 0001 fork policy: trust model, upstream tiers (from `AGENTS.local.md`), release sequencing, why the field-decryption oracle is deferred (diff unread, large refactor) not deprioritised. Links to `docs/backports.md` for the never-port list; does not repeat it.

- 0003 raw-cipher edit: neumannt 99dc658 → our 6604982; edit fetches `GET /ciphers/{id}` and PUTs it back so unknown fields survive.

- 0004 page-aligned locked memory: neumannt f05863b + 1725906 + part of fdd0d8e → our 5118b08; drops `arrayvec`, `region`.

- [ ] **Step 3: Trim `HANDOFF.local.md`** to private session notes; replace the commit table and decisions with links to the ledger and ADR 0001.

- [ ] **Step 4: Verify**

Run: `grep -c '^|' docs/backports.md` → at least 35. `grep -E '\| *\| *\|' docs/backports.md` → no row with both Source and Reason empty.

- [ ] **Step 5: Commit**

```bash
git add docs/backports.md docs/adr
git commit -m "docs: backport ledger and ADRs for fork policy, raw-cipher edit, locked memory"
```

### Task 3: Archive state in the DB

**Files:**

- Modify: `src/db.rs` (`Entry` ~l.10, `Db` ~l.179, `mod test` ~l.311)
- Modify: `src/api.rs` (`SyncResCipher` ~l.400, `to_entry` ~l.435, `Entry` literal ~l.547, `mod test` ~l.1713)
- Modify: `src/bin/rbw-agent/actions.rs` (`sync`, after `db.entries = entries;` ~l.565)
- Modify: `src/bin/rbw/commands.rs` test helper `make_entry` (~l.4210)

**Interfaces:**

- Produces:

  - `rbw::db::Entry::archived_date: Option<String>` — `#[serde(default, skip_serializing_if = "Option::is_none")]`
  - `rbw::db::Entry::is_archived(&self) -> bool`
  - `rbw::db::Db::archive_aware: bool` — `#[serde(default, skip_serializing_if = "std::ops::Not::not")]`
  - `rbw::db::Db::ssh_key_entries(&self) -> Option<impl Iterator<Item = &Entry>>` — `None` when `!archive_aware`; otherwise every `EntryData::SshKey` entry that is not archived.

- [ ] **Step 1: Failing tests in `src/db.rs` `mod test`**

```rust
#[test]
fn test_old_db_is_not_archive_aware() {
    let db: Db = serde_json::from_str(OLD_DB_JSON).unwrap(); // reuse the JSON literal from test_refresh_token_rejected_serialization
    assert!(!db.archive_aware);
    assert!(db.ssh_key_entries().is_none());
}

#[test]
fn test_ssh_key_entries_skip_archived() {
    // two SshKey entries, one with archived_date = Some("2026-11-01T00:00:00Z")
    // and one Login entry; archive_aware = true
    let ids: Vec<_> = db.ssh_key_entries().unwrap().map(|e| e.id.as_str()).collect();
    assert_eq!(ids, vec!["active-key"]);
}
```

- [ ] **Step 2: Failing tests in `src/api.rs` `mod test`**

```rust
#[test]
fn test_archived_date_parsed() {
    // SyncResCipher JSON (camelCase, as the cloud sends) with "archivedDate":"2026-11-01T00:00:00Z"
    assert!(cipher.to_entry(&[]).unwrap().is_archived());
}
#[test]
fn test_archived_date_null_is_not_archived() {
    // same JSON with "archivedDate": null, and a third variant with the key absent
    assert!(!cipher.to_entry(&[]).unwrap().is_archived());
}
#[test]
fn test_trashed_and_archived_is_dropped() {
    // "deletedDate" and "archivedDate" both set
    assert!(cipher.to_entry(&[]).is_none());
}
```

- [ ] **Step 3: Run, expect compile failure**

Run: `cargo test --lib archive` → FAIL (`no field archived_date`).

- [ ] **Step 4: Implement**

`SyncResCipher.archived_date: Option<String>` with `#[serde(rename = "ArchivedDate", alias = "archivedDate", default)]`; `to_entry` copies it (trash check stays first). Add the `Entry`/`Db` items above. In agent `sync`, set `db.archive_aware = true;` next to `db.entries = entries;`. Add `archived_date: None` to the `make_entry` literal.

- [ ] **Step 5: Run**

Run: `cargo test` → PASS. Then clippy/fmt per Global Constraints.

- [ ] **Step 6: Commit**

```bash
git add src/db.rs src/api.rs src/bin/rbw-agent/actions.rs src/bin/rbw/commands.rs
git commit -m "store Bitwarden archive state on entries and mark archive-aware syncs (doy#399)"
```

### Task 4: SSH agent serves no archived keys

**Files:**

- Modify: `src/bin/rbw-agent/actions.rs` (`get_ssh_public_keys` ~l.908, `find_ssh_private_key` ~l.943, `sync` refresh-token branch ~l.540)

**Interfaces:**

- Consumes: `Db::ssh_key_entries` (Task 3).

- [ ] **Step 1: Implement**

Both functions iterate `db.ssh_key_entries()` instead of `db.entries`. When it returns `None`: `log::warn!` and return `Err(anyhow!(…))` with exactly:
`SSH keys are unavailable until the vault is synced by this version of rbw: run 'rbw sync' (or 'rbw login' if the session was rejected)`.
Put the message in one `const SSH_NEEDS_SYNC: &str` used by both.

In `sync`, in the `RefreshTokenInvalid` branch, add `log::warn!("refresh token rejected: archive changes in Bitwarden are not seen until 'rbw login'")`.

- [ ] **Step 2: Verify**

Run: `cargo test && cargo clippy --all-targets --all-features -- -Dwarnings` → PASS. `grep -n "db.entries" src/bin/rbw-agent/actions.rs` → no hit inside the two SSH functions.

- [ ] **Step 3: Commit**

```bash
git add src/bin/rbw-agent/actions.rs
git commit -m "ssh agent: skip archived keys, refuse keys from pre-archive databases (doy#399)"
```

### Task 5: CLI hides archived items; `--archived`

**Files:**

- Modify: `src/bin/rbw/commands.rs` (`list` ~l.1390, `get` ~l.1416, `search` ~l.1517, `find_entry` ~l.2042, `find_entry_undecrypted` ~l.2056, callers at ~l.1572, 1780, 1923, 1952; tests)
- Modify: `src/bin/rbw/main.rs` (`Opt::List`, `Opt::Get`, `Opt::Search` and their dispatch ~l.341-370)

**Interfaces:**

- Consumes: `Entry::is_archived` (Task 3).

- Produces:

  - `fn archive_visible(entry: &rbw::db::Entry, archived: bool) -> bool` — `entry.is_archived() == archived`
  - `fn find_by_uuid(entries: &[rbw::db::Entry], uuid: uuid::Uuid) -> Option<&rbw::db::Entry>` — extracted unchanged from `find_entry_undecrypted`, no archive filter
  - `find_entry(…, ignore_case: bool, archived: bool)`, `find_entry_undecrypted(…, ignore_case: bool, archived: bool)`
  - `list(fields: &[String], raw: bool, archived: bool)`, `search(term, fields, folder, raw, archived: bool)`, `get(…, list_fields: bool, archived: bool)`
  - `code`, `edit`, `remove`, `history` pass `archived: false`.

- [ ] **Step 1: Failing tests in `commands.rs` `mod test`**

```rust
#[test]
fn test_archive_visible() {
    // active entry: visible(false) && !visible(true); archived: the reverse
}
#[test]
fn test_find_by_uuid_ignores_archive() {
    // entries: active A, archived B; find_by_uuid(&entries, B.id) == Some(B)
    // and find_by_uuid(&entries, A.id) == Some(A)
}
```

- [ ] **Step 2: Run** → FAIL (functions missing).

- [ ] **Step 3: Implement**

`find_entry_undecrypted`: UUID branch calls `find_by_uuid` first (bypass); name/URL/fuzzy fallback builds `ciphers` only from entries where `archive_visible(entry, archived)`. `list` and `search` filter `db.entries` with `archive_visible` before decrypting; `--raw` goes through the same path. CLI: `#[arg(long, help = "Show only archived entries")] archived: bool` on `List`, `Get`, `Search` (not on `FindArgs`).

- [ ] **Step 4: Run** → `cargo test` PASS; clippy/fmt clean. `cargo run --bin rbw -- list --help | grep archived` shows the flag.

- [ ] **Step 5: Commit**

```bash
git add src/bin/rbw/commands.rs src/bin/rbw/main.rs
git commit -m "hide archived entries from list, search and get; add --archived (doy#399)"
```

### Task 6: `edit` keeps archive and favorite state

**Files:**

- Modify: `src/bin/rbw/commands.rs` (`edit` tail ~l.1880-1893; tests)

**Interfaces:**

- Produces: `fn prepare_cipher_update(cipher: &mut serde_json::Value)` — the existing tail of `edit` moved verbatim: set `lastKnownRevisionDate` from `revisionDate`, remove `attachments`. `edit` calls it before `update_cipher`.

- [ ] **Step 1: Failing test**

```rust
#[test]
fn test_prepare_cipher_update_keeps_archive_and_favorite() {
    let mut c = serde_json::json!({
        "archivedDate": "2026-11-01T00:00:00Z", "favorite": true,
        "revisionDate": "2026-11-02T00:00:00Z", "attachments": [{"id": "a"}]
    });
    prepare_cipher_update(&mut c);
    assert_eq!(c["archivedDate"], "2026-11-01T00:00:00Z");
    assert_eq!(c["favorite"], true);
    assert_eq!(c["lastKnownRevisionDate"], "2026-11-02T00:00:00Z");
    assert!(c.get("attachments").is_none());
}
```

- [ ] **Step 2: Run** → FAIL. **Step 3:** extract the function. **Step 4:** `cargo test` → PASS.

- [ ] **Step 5: Commit**

```bash
git add src/bin/rbw/commands.rs
git commit -m "edit: test that archive and favorite state survive an update"
```

### Task 7: Version 1.15.1, ADR 0002, changelog, ledger rows

**Files:**

- Modify: `Cargo.toml` (`version = "1.15.1"`), `Cargo.lock` (via `cargo build`)

- Create: `docs/adr/0002-archived-items.md`

- Modify: `CHANGELOG.md` `[Unreleased]`, `docs/backports.md`

- [ ] **Step 1: Bump and build**

Run: `cargo build` → `Cargo.lock` shows `rbw` `1.15.1`.

- [ ] **Step 2: ADR 0002**

Content from spec "Archive" sections: stored flag (approach A; B and C rejected), guarantee "not served after the next successful sync", marker and refusal, no in-memory set and why, same-user DB editor out of scope, UUID bypass, 1.15.1 bump restarts the agent on the next `rbw` command, `rbw stop-agent` still needed for ssh-only use.

- [ ] **Step 3: Changelog** — use the changelog-generator skill. Under `[Unreleased]`, Keep a Changelog groups, inline sources, e.g. `* Atomic database save (neumannt@5d70db9, doy#393)` for each restored commit. Archive entry (`### Security`) must say: archived items hidden; `--archived`; run `rbw stop-agent` after upgrading; if ssh reports no identities, run `rbw sync` (or `rbw login`).

- [ ] **Step 4: Ledger** — add rows for Tasks 3-6 (source `doy#399`, status `taken`, our SHAs).

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml Cargo.lock CHANGELOG.md docs/adr/0002-archived-items.md docs/backports.md
git commit -m "release prep: 1.15.1 so the CLI restarts old agents; archive ADR and changelog"
```

### Task 8: Malformed cipherstring, advisory check

**Files:**

- Modify: `src/cipherstring.rs:40` (`CipherString::new`), its `mod test`; `docs/backports.md`

- [ ] **Step 1: Failing test**

```rust
#[test]
fn test_cipherstring_type_below_zero_is_error() {
    assert!(CipherString::new("!.abc").is_err());
}
```

- [ ] **Step 2: Run** `cargo test test_cipherstring_type_below_zero` → FAIL (panic: subtract with overflow).
- [ ] **Step 3:** `let ty = ty[0].wrapping_sub(b'0');` **Step 4:** test PASS.
- [ ] **Step 5:** `cargo deny check` → record the result (expected: pass, RUSTSEC-2026-0387 still ignored) in the ledger rows for the advisory and crypto-bigint items.
- [ ] **Step 6: Commit**

```bash
git add src/cipherstring.rs docs/backports.md
git commit -m "no panic on cipherstrings with a type below '0' (idea from pschmitt 3ea5eeec)"
```

### Task 9: mise toolchain and tasks

**Files:**

- Create: `mise.toml`, `mise.lock`

- [ ] **Step 1: Write `mise.toml`** (`#:schema https://mise.en.dev/schema/mise.json` header)

- `[settings] minimum_release_age = "7d"`

- `[tools]`: `rust = { version = "1.96.0", components = "clippy,rustfmt" }`; `latest` for `cargo-deny`, `jq`, `gh`, `prek`, `gitleaks`, `shellcheck`, `ryl`, `uv`; `[tool_alias] ryl = "github:owenlamont/ryl"`.

- `[tasks]`, all with `dir = "{{config_root}}"`:

  - `fmt`: `cargo fmt`
  - `lint`: `cargo clippy --all-targets --all-features -- -Dwarnings` then `cargo fmt --check`
  - `test`: `cargo test --all-features`
  - `deny`: `cargo deny check`
  - `doc`: `RUSTDOCFLAGS=-Dwarnings cargo doc --all-features` then `cargo test --doc --all-features`
  - `pre-commit`: `prek run --all-files --cd {{config_root}}` then same with `--stage pre-push`
  - `ci`: depends on `pre-commit`, `doc`
  - `lock:mise`: as cc-private (`mise lock --bump` per tracked `mise.lock`)

- [ ] **Step 2: Verify the rust spec works** — `mise install && mise exec -- rustc --version` → `1.96.0`; `mise exec -- cargo clippy --version` works. If mise rejects `components` with an exact version, fall back to a `rust-toolchain.toml` with the same channel/components and drop `rust` from `[tools]`; note it in the commit message.

- [ ] **Step 3: Lock** — `mise lock --platform macos-arm64,macos-x64,linux-x64` → `mise.lock` lists every tool with checksums.

- [ ] **Step 4: Run** `mise run lint && mise run test && mise run deny && mise run doc` → all pass.

- [ ] **Step 5: Commit**

```bash
git add mise.toml mise.lock
git commit -m "pin the toolchain with mise; tasks mirror CI"
```

### Task 10: prek hooks

**Files:**

- Create: `.pre-commit-config.yaml`, `.yamllint.yaml`
- Modify: `bin/rbw-pinentry-keyring` (shellcheck findings at l.70, l.84), `docs/backports.md`

**Interfaces:**

- Consumes: mise tasks `fmt`, `lint`, `test`, `deny` (Task 9).

- [ ] **Step 1: Write `.pre-commit-config.yaml`**, modelled on `/Users/dhorkhover/dev/oss/github.com/DimkaGorhover/cc-private/.pre-commit-config.yaml` (header comment, `minimum_prek_version` = installed prek, `default_install_hook_types: [pre-commit, pre-push]`, `default_stages: [pre-commit]`, validate hooks at `priority: 100`). Hooks exactly as spec "Git hooks (prek)":

  - meta `check-hooks-apply`, `check-useless-excludes`
  - local: `cargo-fmt` → `mise run fmt` (modify), `clippy` → `mise run lint` (validate), both `types: [rust]`, `pass_filenames: false`; `cargo-test` → `mise run test` and `cargo-deny` → `mise run deny`, `stages: [pre-push]`, `always_run: true`, `pass_filenames: false`; `gitleaks` (args as cc-private `check:gitleaks`); `shellcheck` (`types: [shell]`); `ryl --no-warnings` (`types: [yaml]`); `mdformat` (`language: python`, deps `mdformat`, `mdformat-gfm`, `mdformat-frontmatter`)
  - builtin read-only: `check-added-large-files`, `check-case-conflict`, `check-json`, `detect-private-key`, `check-merge-conflict`, `check-executables-have-shebangs`, `check-symlinks`; pre-commit-hooks `v6.0.0` `forbid-submodules`
  - fork-owned rewriting: `trailing-whitespace`, `end-of-file-fixer`, `mixed-line-ending --fix=lf`, `pretty-format-json --autofix --no-sort-keys --no-ensure-ascii`, `mdformat` — each with `files: ^(docs/|\.github/|mise\.toml$|\.pre-commit-config\.yaml$|\.yamllint\.yaml$|renovate\.json$)` (mdformat additionally limited to `docs/`).

- [ ] **Step 2: `.yamllint.yaml`** — copy `/Users/dhorkhover/dev/tnet/gitlab.tnet.ge/devops/terraform-gitlab/.yamllint.yaml`, drop terraform-specific ignores.

- [ ] **Step 3: Fix shellcheck** in `bin/rbw-pinentry-keyring` (2 findings, minimal edits); `shellcheck bin/* tools/*` → no output. Ledger row: source `own`, reason "shellcheck hook; deliberate exception to the upstream-file rule".

- [ ] **Step 4: Run** `prek install && mise run pre-commit` → all hooks pass; `git diff --stat` shows no change outside fork-owned paths (mdformat may reformat `docs/`; commit that).

- [ ] **Step 5: Commit**

```bash
git add .pre-commit-config.yaml .yamllint.yaml bin/rbw-pinentry-keyring docs
git commit -m "prek hooks; shellcheck fix in rbw-pinentry-keyring"
```

### Task 11: CI on mise

**Files:**

- Modify: `.github/workflows/tests.yaml`, `.github/workflows/release.yaml`

- [ ] **Step 1: Edit workflows**

Replace `dtolnay/rust-toolchain@stable` (and the `cargo-binstall` + `cargo binstall cargo-deny` steps) with `jdx/mise-action` (pin by commit SHA, comment with tag). `lint` job: single step `mise run pre-commit`. `doc` job: `mise run doc`. Musl and release matrix jobs: after mise, `rustup target add ${{ matrix.target }}` (or the job's fixed target); keep `clang-18` apt steps and `TARGET_CC`/`TARGET_AR` env. Android job: mise for Rust, keep `cargo binstall cross`.

- [ ] **Step 2: Verify** — `ryl .github/workflows/*.yaml` clean; `mise run pre-commit` passes. The workflows run for real only on push, which this round does not do; say so in the commit message.

- [ ] **Step 3: Commit**

```bash
git add -f .github/workflows/tests.yaml .github/workflows/release.yaml
git add docs/backports.md
git commit -m "ci: install tools from mise.toml"
```

### Task 12: Manual checks against the real vault (owner)

Not automatable; the owner runs these with `target/release/rbw` after `cargo build --release` and `rbw stop-agent`.

- [ ] `rbw unlock`, `rbw sync`, `rbw get <throwaway>` work.
- [ ] Archive an SSH key in the web vault → `rbw sync` → `ssh-add -L` (with `SSH_AUTH_SOCK` on rbw's socket) no longer lists it; an `ssh` using it fails.
- [ ] Archived login missing from `rbw list`; present in `rbw list --archived`; `rbw get <its uuid>` works.
- [ ] Archive + favorite a throwaway login, `rbw edit <uuid>`, change the password → web vault still shows it archived and favorite.
- [ ] Record results in `docs/backports.md` (row for doy#399: "verified on bitwarden.com <date>") and commit.
