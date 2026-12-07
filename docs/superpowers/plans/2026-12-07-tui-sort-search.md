# TUI sort modes and substring search Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `rbw tui` lists items A–Z by default with F3 cycling Name / Usage / Modified, and search matches every word as a case- and accent-insensitive substring instead of fuzzy.

**Architecture:** `feed::entries` returns the list unsorted; a new `tui/sort.rs` orders `App::entries` in place for the current mode (at load, reload and F3); `query::filter` only filters and keeps input order. The DB gains `revision_date` from sync; config gains `tui_sort`.

**Tech Stack:** Rust, ratatui, nucleo-matcher 0.3.1 (operator parsing and char folding only), humantime 2.3 (RFC 3339 parse), serde.

**Spec:** `docs/superpowers/specs/2026-12-07-tui-sort-search-design.md` (read it; this plan argues from it).

## Global Constraints

- TUI only: `rbw list` and `rbw search` keep their behavior.
- Search never matches secret values: no password, note or custom field value enters the decrypt batch for the list or the haystack.
- F3 makes no agent call (no decrypt, no `on_select`).
- Mode labels: title suffix ` · A–Z` / ` · Used` / ` · Modified`; footer item `F3 A–Z` / `F3 used` / `F3 modified`, last in the bar after `Esc quit`.
- Config key `tui_sort`, values `name` | `usage` | `modified`, default `name`; invalid value in the file warns once and falls back to `name`; `rbw config set` with an invalid value errors; changing it does not stop the agent.
- Case/accent fold for substring atoms, both sides, per char: `nucleo_matcher::chars::to_lower_case(nucleo_matcher::chars::normalize(c))`.
- Run checks with `cargo fmt --check`, `cargo test --all-features` and `cargo clippy --all-targets --all-features -- -D warnings` from the worktree root at every Step 4. Before the last commit also run the clipboard-only set: `cargo clippy --all-targets --no-default-features --features clipboard -- -Dwarnings` and `cargo test --no-default-features --features clipboard`.
- Commit messages: Conventional Commits.

## Review Focus

1. A query typed with capitals or accents ("GitLab", "Zürich", "zurich") finds the same items as its lowercase/plain form. Pinned in Task 4.
1. An item with no username, no URI, no folder, an undecryptable name or an undecryptable field name still sorts deterministically and stays findable by name, and its neighbours' cells don't shift. Pinned in Task 3.
1. A DB written by an older build (no `revisionDate`) loads, and Modified mode puts all such items last in A–Z order. Pinned in Tasks 1 and 3.
1. Pressing F3 while text is in the search box does not insert anything into the query and keeps the filter. Pinned in Task 5.
1. A sync while in Modified mode keeps that mode and the selected entry (Usage can't be pinned through `reload`: tests use `Usage::default()`). Pinned in Task 3.

______________________________________________________________________

### Task 1: Store `revision_date` from sync

**Files:**

- Modify: `src/api.rs` (`SyncResCipher` ~line 556, construction ~line 702-714, tests near `test_archived_date_parsed` ~line 2393)
- Modify: `src/db.rs` (`Entry` ~line 8, tests)
- Modify fixtures: every `db::Entry { .. }` literal in `src/db.rs`, `src/bin/rbw-agent/reprompt.rs`, `src/bin/rbw/draft.rs`, `src/bin/rbw/commands.rs`, `src/bin/rbw/tui/app.rs`, `src/bin/rbw/tui/feed.rs` (add `revision_date: None`; `cargo build --all-targets --all-features` finds them)

**Interfaces:**

- Produces: `rbw::db::Entry::revision_date: Option<String>` (raw RFC 3339 string from the server).

- [ ] **Step 1: Write failing tests**

  - `api.rs`: `test_revision_date_parsed` — `sync_cipher(r#","RevisionDate":"2024-01-02T03:04:05.123Z""#)` converts to an entry with `revision_date == Some("2024-01-02T03:04:05.123Z")`; same with `"revisionDate"` key; `null` and absent give `None`.
  - `db.rs`: `test_entry_without_revision_date_loads` — deserialize an `Entry` JSON that lacks the field; `revision_date == None`; serializing an entry with `None` omits the key.

- [ ] **Step 2: Run `cargo test --all-features revision_date` — expect compile failure / FAIL.**

- [ ] **Step 3: Implement.** `SyncResCipher`: `#[serde(rename = "RevisionDate", alias = "revisionDate", default)] revision_date: Option<String>`, passed through like `archived_date`. `db::Entry`: `#[serde(default, skip_serializing_if = "Option::is_none")] pub revision_date: Option<String>`. Fix all fixtures.

- [ ] **Step 4: Run `cargo test --all-features` — all PASS; clippy clean.**

- [ ] **Step 5: Commit** `feat(db): store cipher revision date from sync`

### Task 2: `tui_sort` config key

**Files:**

- Modify: `src/config.rs` (next to `TuiIcons`, `lenient_tui_icons`, `Default`, tests ~414-460)
- Modify: `src/bin/rbw/commands.rs` (`stops_agent` ~1135, `config_set` ~1176, `config_unset` ~1213, test ~2896)
- Modify: `README.md` config list, after the `tui_icons` entry (~line 83)

**Interfaces:**

- Produces: `rbw::config::TuiSort { #[default] Name, Usage, Modified }` deriving `Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize` with `#[serde(rename_all = "lowercase")]`; `impl FromStr` (error text: `"tui_sort must be name, usage or modified"`); `pub fn next(self) -> Self` (Name→Usage→Modified→Name); `Config::tui_sort: TuiSort` with `#[serde(default, deserialize_with = "lenient_tui_sort")]`.

- [ ] **Step 1: Write failing tests**, each a twin of the `tui_icons` test it sits next to: `test_tui_sort_parse` (the three values parse; `"bogus".parse::<TuiSort>()` errors), `test_tui_sort_lenient_load` (bad value in JSON loads as `Name`), round trip and serialized twins; `test_tui_sort_next` (cycle of three returns to `Name`). The `FromStr` error test stands in for "`config set` with an invalid value errors": `config_set` only forwards that error, as for `tui_icons`. In `commands.rs`: `assert!(!stops_agent("tui_sort"))` in the existing test.

- [ ] **Step 2: Run `cargo test --all-features tui_sort` and `stops_agent` — FAIL.**

- [ ] **Step 3: Implement** the type, `lenient_tui_sort` (warning `"invalid tui_sort in config, using name"`, once per process like `lenient_tui_icons`), `Default`, `config_set` arm with `.context("failed to parse value for tui_sort")`, `config_unset` arm, `stops_agent` exempting both `tui_icons` and `tui_sort` (update its comment). README entry:

  ```markdown
  * `tui_sort`: Order of the list in `rbw tui`: `name` (default, A–Z),
    `usage` (most used first) or `modified` (last changed first). F3
    switches it for the session. Changing it does not lock the vault. Older
    builds ignore it, and their `rbw config set` drops it.
  ```

- [ ] **Step 4: Run `cargo test --all-features` — PASS; clippy clean.**

- [ ] **Step 5: Commit** `feat(config): add tui_sort`

### Task 3: List entries carry field names and dates; sort module

**Files:**

- Create: `src/bin/rbw/tui/sort.rs` (register in `tui/mod.rs`)
- Modify: `src/bin/rbw/tui/feed.rs` (`ListEntry`, `list_items`, `entries`, tests incl. `test_entries_usage_order` ~462)
- Modify: `src/bin/rbw/tui/app.rs` (`App::new`, `reload`, new field `sort`)
- Modify: `src/bin/rbw/tui/mod.rs:33-53` (load config before `App::new`; `icons_mode` takes `Result<&Config, E>`, update `test_icons_mode`)
- Modify: `src/bin/rbw/tui/query.rs` `haystack` only: append `field_names` after the folder, before URI hosts (so the field is read in the bin target and clippy's `dead_code` stays quiet; Task 4 tests it)
- Modify: `src/bin/rbw/tui/app.rs` `test_support::db` (~1623-1665): write `revision_date` from `ListEntry::modified` (`humantime::format_rfc3339`) and one field per `field_names` entry (name and a value)
- Modify: the `App { .. }` literal in `test_support::app_with` (app.rs ~1669) gets `sort: TuiSort::default()` and does not sort its input; existing `feed::entries` test calls (feed.rs ~448, 479, 500) drop the `usage` argument
- Modify fixtures: every `ListEntry { .. }` literal (app.rs ~13, draw.rs 3, sidebar.rs 2, query.rs 1, feed.rs 1) — add `field_names: vec![]`, `modified: None`

**Interfaces:**

- Consumes: `db::Entry::revision_date` (Task 1); `rbw::config::TuiSort` (Task 2).

- Produces:

  - `ListEntry::field_names: Vec<String>`, `ListEntry::modified: Option<std::time::SystemTime>`
  - `feed::entries(db: &rbw::db::Db, decrypt: DecryptFn) -> anyhow::Result<Vec<ListEntry>>` (the `usage` parameter is removed; output in DB order)
  - `sort::sort(entries: &mut [ListEntry], mode: rbw::config::TuiSort, usage: &rbw::usage::Usage)`
  - `App::new(db, usage, sort: rbw::config::TuiSort, b: &dyn Backend)`; `App` field `pub sort: rbw::config::TuiSort`
  - in `tui/mod.rs`: `let cfg = rbw::config::Config::load();` once, before `App::new`; `icons_mode(cfg.as_ref())` and a new `sort_mode(cfg.as_ref())`, both taking `Result<&rbw::config::Config, E>` and falling back to the default.

- [ ] **Step 1: Write failing tests**

  - `feed.rs` `test_entries_field_names`: an entry with fields `[(name "api", value Some), (name "linked", value None), (name None, value Some)]` gives `field_names == ["api"]`; the echo decrypt log contains no field value cipherstring.
  - `feed.rs` `test_entries_modified`: `revision_date` `"2024-01-02T03:04:05.1234567Z"` parses to `Some`; `"garbage"` and `None` give `None`.
  - `feed.rs`: `test_entries_usage_order` replaced by `test_entries_keep_db_order` (names come out in DB order).
  - `sort.rs` tests:
    - `name_mode`: the `<undecryptable>` placeholder sorts as its literal text (`"<"` before letters); names `["beta","Alpha","alpha"]` with users `[None, Some("b"), None]` → order `alpha(None)`, `Alpha(b)`, `beta`; two entries equal on name and user order by `id`.
    - `usage_mode`: the scores from the old `test_entries_usage_order` (`c`=3, `b`=1) → `["gamma","beta","alpha","zeta"]`.
    - `modified_mode`: dates t2 > t1 and two undated entries `"b"`,`"a"` → `[t2, t1, "a", "b"]`.
    - `stable_across_cycles`: sorting Name, then Usage, then Modified, then Name gives the same ids as the first Name sort.
  - `app.rs` `test_reload_keeps_sort`: `App::new` with `Modified` on the three entries below, select `b`, sync (Ctrl+S) → `visible` order is newest first and `b` is still selected.
  - `mod.rs` `test_sort_mode` (twin of `test_icons_mode`): `Err` → `Name`; `Ok` config with `tui_sort: Modified` → `Modified`.
  - `feed.rs` `test_entries_undecryptable_field_name`: entry 1's first field name fails to decrypt, entry 2 follows; entry 2's name, user and `field_names` are intact and entry 1 keeps its other field names.
  - `app.rs` `test_initial_sort_mode`: three entries whose orders differ per mode: names `a`,`b`,`c`; dates `a` oldest, `c` newest; a `Usage` built from JSON (as `test_entries_usage_order` does) with `b` highest. `App::new` with `Name` → first visible `a`; `Usage` → `b`; `Modified` → `c`; in each case the details fetched are for that first entry.

- [ ] **Step 2: Run `cargo test --all-features` — FAIL (compile).**

- [ ] **Step 3: Implement.** `list_items` appends, after URIs, the names of fields where `name.is_some() && value.is_some()`; `entries` reads them back through `next()` (undecryptable names skipped) and parses `revision_date` with `humantime::parse_rfc3339`. `sort::sort` computes one key per entry (usage score read once, as `feed.rs` does now), comparing: Name → `(name.to_lowercase(), user.map(to_lowercase), id)`; Usage → score descending, then the Name key; Modified → `Some` dates descending before `None`, then the Name key. `App::new` and `reload` call `sort::sort(&mut entries, self.sort, &usage)` before filtering.

- [ ] **Step 4: Run `cargo test --all-features` — PASS; clippy clean.**

- [ ] **Step 5: Commit** `feat(tui): sort the list by name, usage or modified date`

### Task 4: Substring search

**Files:**

- Modify: `src/bin/rbw/tui/query.rs` (`haystack`, `filter`, doc comment, tests)
- Modify: `README.md` "Terminal UI" first paragraph (~line 127)

**Interfaces:**

- Consumes: `ListEntry::field_names` (Task 3).

- Produces: `query::filter(query: &str, entries: &[ListEntry]) -> Vec<usize>` — same signature, now returns matching indices in input order.

- [ ] **Step 1: Write failing tests** (entry helper gains a `fields` argument or a builder; keep it small):

  - `test_no_fuzzy`: entry `github.com`, user `gd.mail.89@gmail.com`, folder `personal`; `filter("gitlab")` is empty.
  - `test_words_and`: `"git lab"` matches `gitlab_personal` and `github lab`, not `github`.
  - `test_case_insensitive`: `"GitLab"` matches `gitlab`; `"gitlab"` matches `GitLab`.
  - `test_non_ascii`: `"gitlab"` matches `Zürich gitlab`; `"гит"` matches `мой гит`; `"zurich"` matches `Zürich`; `"ΟΔΟΣ"` matches `ΟΔΟΣ`.
  - `test_field_names_searched`: `"apikey"` matches an entry with field name `ApiKey`.
  - `test_suffix_anchor`: entry with field `zz` and URI `https://example.com` → `"com$"` matches, `"zz$"` does not; entry with field `zz` and no URI → `"zz$"` matches.
  - `test_keeps_input_order`: two matches come back in input order regardless of match quality.
  - keep `test_exact_prefix_suffix_not` and `test_empty_query_keeps_order` passing (update `git !lab` expectation only if order changes; it should not).
  - `test_negated_anchors` on the three entries of `test_exact_prefix_suffix_not`: `!^github` → `[1, 2]`; `!github$` → `[0, 1]`.
  - `test_escaped_space`: `"my\\ github"` matches `my github`, not `github my`.

- [ ] **Step 2: Run `cargo test --all-features query` — FAIL.**

- [ ] **Step 3: Implement.** Haystack order: name, user, folder, field names, URI hosts. Parse with `Pattern::parse(query, CaseMatching::Ignore, Normalization::Smart)`. Per atom: `Fuzzy` or `Substring` → `fold(hay).contains(&needle)` where `needle = fold(&atom.needle_text().to_string())` is computed once per atom (`needle_text()` returns `Utf32Str`), xor `atom.negative`; other kinds → `atom.score(Utf32Str::new(&hay, &mut buf), &mut matcher).is_some()` with **no** extra negation (`Atom::score` already applies `negative`). `fn fold(s: &str) -> String` folds per char as in Global Constraints. Fold the haystack once per entry. Drop the score sort. Doc comment: words are case- and accent-insensitive substrings; `!not`, `^prefix`, `suffix$`; input order kept. README: "type to filter (every word must appear, case and accents ignored; `^prefix`, `suffix$` and `!not` work)".

- [ ] **Step 4: Run `cargo test --all-features` — PASS; clippy clean.**

- [ ] **Step 5: Commit** `fix(tui): match search words as substrings, not fuzzy`

### Task 5: F3, title, footer, help, docs

**Files:**

- Modify: `src/bin/rbw/tui/app.rs` (`handle_key` main-view arm ~373-447, new `cycle_sort`, `FakeBackend::decrypt_many` ~1439, tests)
- Modify: `src/bin/rbw/tui/draw.rs` (`draw_list` title ~357, `key_bar` ~577 and its caller ~208, help rows ~850, tests)
- Modify: `README.md` key table (~138-147) and the sentence "Entries you use most come first"
- Modify: `docs/adr/0007-tui-port.md` (follow-up row after line 184's row), in a separate `docs(adr)` commit after Step 5 so the row carries the real sha of the Task 3-5 commits

**Interfaces:**

- Consumes: `sort::sort`, `App::sort`, `TuiSort::next` (Tasks 2-3).

- Produces in `draw.rs`: `fn sort_label(mode: TuiSort) -> &'static str` → `"A–Z"` / `"Used"` / `"Modified"` (title); `fn sort_key(mode: TuiSort) -> &'static str` → `"F3 A–Z"` / `"F3 used"` / `"F3 modified"` (footer item); `key_bar(clipboard: bool, sort: TuiSort) -> Line<'static>`.

- [ ] **Step 1: Write failing tests**

  - `FakeBackend` gains `decrypts: Cell<usize>`, incremented in `decrypt_many`.
  - Fixtures for the F3 tests: the three entries of `test_initial_sort_mode` (each mode a different order).
  - `app.rs` `test_f3_cycles_and_keeps_state`: select `b`, reveal it (Ctrl+R), record `decrypts`; press F3 three times. After each press `app.sort` advances Name→Usage→Modified→Name; `visible` order is the mode's order (different each press) while the selected entry id stays `b`; `revealed.is_some()`; `field_cursor`, `details.len()` and the details' labels unchanged; `decrypts` unchanged; `calls` unchanged.
  - `test_f3_in_search_box`: type a query that excludes at least one fixture entry, focus Search, F3 → query unchanged, `visible` holds the same set in the new mode's order, `app.sort` advanced.
  - `test_f3_ignored_under_help`: help open, F3 → `app.sort` unchanged. Same with the new-item chooser open (Ctrl+N), and with a form open (Ctrl+N then Enter).
  - `draw.rs`: for each mode, the Items title row contains `Items (N) · <label>` and the footer row (width 160) contains `F3 <footer label>`; at width 120 the footer still contains `F1 help`; the help overlay lists `F3`.

- [ ] **Step 2: Run `cargo test --all-features` — FAIL.**

- [ ] **Step 3: Implement.** `KeyCode::F(3) => self.cycle_sort()` next to the F2 arm (main view only; the help/popup/form paths already return early). `cycle_sort`: remember the selected id, `self.sort = self.sort.next()`, `sort::sort(&mut self.entries, self.sort, &self.usage)`, `self.filter()`, then set `selected` to the id's new position. No `refilter`, no `on_select`. Title `"{}Items ({}) · {}"`. Footer item appended after `"Esc quit"`. Help row `("F3", "sort: name, usage, last modified")`. README: key-table row `| F3 | sort the list: A–Z, most used, last modified (default from `tui_sort`) |`; replace "Entries you use most come first" with "The list is sorted A–Z; F3 switches to most used or last modified first". ADR 0007 row: `| <sha> | Sort modes (F3, `tui_sort`) and substring search replace Stage 1's fuzzy search and recent-use order; the list also decrypts custom field names, never values; no new ADR |`, using the sha of this task's commit.

- [ ] **Step 4: Run `cargo test --all-features` and clippy — PASS.**

- [ ] **Step 5: Commit** `feat(tui): switch sort mode with F3`

- [ ] **Step 6: ADR row** with the Step 5 sha; commit `docs(adr): record tui sort and substring search`
