# TUI sort modes and substring search

Status: approved 2026-12-07.

## Intent

Two complaints about `rbw tui`, both checked against the code:

1. **Order differs from Bitwarden.** `feed::entries` sorts by usage score
   (`rbw::usage`, recent and frequent first), then by lowercased name.
   Recently used items (`cursor.sh`, `Apple ID`, `Binance`) sit above the
   A–Z list. Bitwarden shows plain A–Z.
1. **Search finds items that don't contain the text.** `query::filter`
   matches nucleo fuzzy patterns against one joined haystack (name, username,
   folder, URI hosts). "gitlab" matches `github.com` because g-i-t…l…a…b
   occur in order across `github.com gd.mail.89@gmail.com personal …`.
   Bitwarden's basic search uses substring matching.

The owner wants Bitwarden-like defaults and a way to switch to the other
orders.

## Settled decisions (from the interview)

1. Sort modes **Name**, **Usage** and **Modified**, cycled with **F3**.
   The current mode shows in the Items pane title and in the footer.
1. Starts in **Name** mode: case-insensitive A–Z, ties broken by username.
   A config key **`tui_sort`** (`name` | `usage` | `modified`) changes the
   default. F3 changes the mode for the session only; it is not saved.
1. **Modified**: the DB stores Bitwarden's `revisionDate` from sync, as an
   optional field with a serde default, so no migration is needed. Newest
   first. Items with no date (a DB written before this change, until the
   next sync) go last, in A–Z order.
1. **Search**: the query splits on whitespace, and every word must appear
   in the item as a case-insensitive substring. nucleo's `!not`, `^prefix`,
   `suffix$` and `'exact` still work. Fuzzy matching goes away.
1. **Results keep the current sort mode.** Search only filters; it does not
   rank by relevance.
1. **Fields searched**: name, username, folder, URI host, and **custom field
   names**, never custom field values.
1. **TUI only.** `rbw list` and `rbw search` keep their behavior.
1. Tests for the filter and each sort mode; a CHANGELOG Unreleased entry.

## Goals

- "gitlab" lists only items with "gitlab" in a searched field.
- Empty search, default config: the list reads A–Z like Bitwarden.
- F3 cycles Name → Usage → Modified → Name. The selection and the filter
  stay as they were.

## Non-goals

- A Created sort mode, saving the F3 choice, CLI sort options, relevance
  ranking.
- Searching notes or custom field values.

## Anti-goals

- Search must never match secret values: hidden field values, passwords or
  notes.
- F3 must not trigger an agent round trip (no re-decrypt). Sorting uses the
  data the list already holds.

## Constraints

- Word splitting and operators stay nucleo's: `Pattern::parse` with
  `CaseMatching::Ignore` (today `Smart`, which turns case-sensitive as soon
  as the query has a capital). Its `\ ` escape, `!`, `^` and `$` keep their
  current meaning.
- Plain words (`AtomKind::Fuzzy`) and `'` words (`AtomKind::Substring`),
  `!` ones included, are **not** matched by nucleo: its `AtomKind::Substring`
  match misses hits after a non-ASCII character (review pass 2 checked
  "gitlab" in "Zürich gitlab" and "гит" in "мой гит" in a scratch crate).
  These atoms match with `str::contains` after both sides are folded the
  same way, one grapheme at a time (`nucleo_matcher::chars::graphemes`, so a
  decomposed "u\\u{308}" folds like "ü"; changed after the final review):
  `to_lower_case(normalize(c))` on each. That is nucleo's own table, so
  accents fold the way `^`/`$` atoms fold them, and an accented query also
  matches unaccented text (accepted: "accents ignored"), and the haystack and needle can't disagree on
  case (final sigma, "İ"). Negated when `atom.negative`. Prefix, Postfix and
  Exact atoms still use `Atom::score`.
  Tests: "gitlab" does not match an entry `github.com` with username
  `gd.mail.89@gmail.com` and folder `personal` (the reported bug); an ASCII
  needle after a non-ASCII word; a non-ASCII needle; "zurich" finds
  "Zürich"; "ΟΔΟΣ" finds itself; mixed case both ways; `!`, `^`, `$`, `\ `.
- `'exact` stays accepted but now means the same as a plain word. It is no
  longer listed in the README or in the `query::filter` doc comment.
- Each word must still match the whole haystack (name + username + …)
  joined with spaces, as it does today. A word can't span two fields unless
  it contains a space, and an unescaped space splits the query into words.
- All list cells are decrypted in one agent round trip (`feed::list_items`).
  Custom field names join that same batch, after the URIs: the names of the
  fields `details` shows (name and value present), never a value. Names pass through
  `one_line`; an undecryptable name is skipped.
- In the haystack the field names go before the URI hosts, so `suffix$`
  keeps anchoring on the last URI host as it does today. For an entry with
  no URI it now anchors on the last field name instead of the folder,
  username or name. That is accepted.
- `revisionDate` is RFC 3339 with variable fractional digits. Parse it with
  `humantime::parse_rfc3339` (already a dependency) rather than comparing
  strings. An unparsable date counts as missing. The agent writes the DB, so
  an agent started before the upgrade keeps dropping the date: users restart
  it (`rbw stop-agent`) and sync. The CHANGELOG entry says so.
- Config follows `tui_icons` everywhere: an invalid value in the file logs a
  warning and falls back to `name`, and older builds ignore the key.
  `rbw config set tui_sort <v>` and `rbw config unset tui_sort` get arms in
  `commands.rs` (`config_set` / `config_unset`). `set` with an invalid value
  errors. `stops_agent` exempts `tui_sort` the way it exempts `tui_icons`,
  so changing it does not lock the vault (extend that test). The config
  tests that `tui_icons` has get a `tui_sort` twin each: parse, lenient load,
  round trip and serialized, plus `set` with an invalid value erroring.
  `tui/mod.rs` loads the config before `App::new` and passes the mode in,
  so the first list and its first selected entry already follow
  `tui_sort`. (Setting it after `App::new` the way `icons` is set would sort
  and decrypt by Name first.) Test: with `tui_sort` = `usage` and with
  `modified`, the initial order and selection follow that mode.

## Approaches

- **A. Sort `App::entries` in place; `query::filter` keeps input order
  (picked).** `feed::entries` returns the list unsorted. `App` sorts it with
  the current mode at load, on sync and on F3. `filter` drops its score sort
  and returns the matching indices in input order. One sort per mode change,
  none per keystroke, no agent calls.
- B. Pass the mode into `feed::entries` and rebuild the list on F3. Simple,
  but every F3 costs a decrypt round trip, which breaks an anti-goal.
- C. Sort the visible indices inside `filter` on every keystroke. Works
  (the vault is small), but every keystroke repeats the work and the sort
  logic ends up inside the query module.

## Design

- `rbw::db::Entry` and `api::SyncResCipher` gain `revision_date: Option<String>` (`RevisionDate` / `revisionDate`), passed through the
  same way as `archived_date`.
  Tests: an api test like `test_archived_date_parsed` (present, null,
  absent), and a db test that JSON without the field loads.
- `ListEntry` gains `field_names: Vec<String>` and `modified: Option<u64>`
  (or `SystemTime`; the builder decides) parsed from `revision_date`.
- `feed::entries` loses its `usage` parameter and its sort.
  `test_entries_usage_order` moves to the sort function's tests, and the
  `query::filter` doc comment ("best score first") is rewritten. A feed test
  asserts that the decrypt batch never holds a field value.
- `query::haystack` appends the field names. `query::filter` turns fuzzy
  atoms into substring atoms and returns matches in input order.
- A `Sort` enum (`Name`, `Usage`, `Modified`) with a `next()`. A sort
  function orders `&mut [ListEntry]` and reads the usage scores once per
  sort, as `feed.rs` does now. Ties fall back to lowercased name, then
  lowercased username, where no username sorts first (`Option` order),
  then `id`, so every mode gives the same order however many times F3 is
  pressed. "A–Z" means lowercased codepoint order, not Bitwarden's locale
  collation; accented letters and punctuation can land in other places. The
  undecryptable placeholder sorts as its literal text. Usage mode uses the
  scores loaded at start or on the last reload, as today: copies made in
  this session count after the next sync or restart.
- `App` holds the current `Sort`. F3 works in every pane of the main view,
  the search box included, and does nothing while help, the new-item chooser,
  a form or the generator is open. On F3 the app re-sorts and rebuilds
  `visible` (the visible set does not change, only its order) and keeps the
  same entry id selected. It does not call `refilter`/`on_select`, so the
  details, reveal state and field cursor stay as they were and the agent is
  not called. Test: reveal a secret, press F3, and check `revealed` is
  still `Some` and `field_cursor` and `details` are unchanged. The fake
  backend also counts `decrypt_many` calls, and the count must not change. On load
  and sync the list is sorted with the current mode before filtering.
- `rbw::config::Config` gains `tui_sort` (lenient parse).
- Draw: Items title `Items (N) · A–Z` / `· Used` / `· Modified`. The footer
  gets `F3 A–Z` / `F3 used` / `F3 modified` as its last item, after
  `Esc quit`, so the items there today keep their columns (`F1 help` still
  shows at 120 columns). `key_bar` takes
  the mode, so it stops being built only from static strings. A narrow
  terminal cuts the footer from the right, as it does today. The footer
  test uses a width wide enough to show the F3 item. The help overlay gets an
  F3 line. Draw tests cover each mode in the title and the footer.

## Docs to update

- README "Terminal UI": replace the fuzzy wording and "Entries you use most
  come first", add F3 to the key table, add `tui_sort` to the config list
  with the same sentences `tui_icons` has ("Changing it does not lock the
  vault. Older builds ignore it, and their `rbw config set` drops it.").
- In-app help overlay (`draw.rs`).
- `docs/adr/0007-tui-port.md`: leave the Stage 1 lines (31-32, fuzzy search
  and recent-use order) as history, and add a follow-up row that replaces
  them (no new ADR), following the convention at line 184. The row also
  says the list now decrypts custom field names too (lines 35-36 say name,
  user, URIs and folder only), never values.
- CHANGELOG.md, Unreleased section.

## Left to the builder

- The field that holds the parsed date.
- Fixtures: the new fields break the `db::Entry` literals (`db.rs`,
  `rbw-agent/reprompt.rs`, `draft.rs`, `commands.rs`, `tui/app.rs`,
  `tui/feed.rs`; `api.rs:714` is the real constructor), about 20
  `ListEntry` literals (app.rs 13, draw.rs 3, sidebar.rs 2, query.rs 1,
  feed.rs 1) and the `Config` literal at `tui/mod.rs:422`. Update them all.
- Test layout: follow the existing tests in `query.rs`, `feed.rs` and
  `app.rs`.
