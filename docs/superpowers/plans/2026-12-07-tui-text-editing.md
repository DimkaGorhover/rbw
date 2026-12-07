# TUI text editing keys Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A real text cursor with readline/macOS/PC editing keys in the `rbw tui` search box and new-item form.

**Architecture:** A new `src/bin/rbw/tui/edit.rs` holds the cursor ops and the key map over a `Zeroizing<String>` plus a byte cursor. `App` (search query) and `Form` (focused text row) call it and own their cursor. `draw.rs` places the terminal cursor and character-wraps form rows itself.

**Tech Stack:** Rust, ratatui 0.30 (crossterm 0.29 backend), zeroize.

**Spec:** `docs/superpowers/specs/2026-12-07-tui-text-editing-design.md` (read it; its key map, rules and anti-goals are requirements of every task).

## Global Constraints

- No new dependency. No kitty keyboard protocol.
- Form buffers and the query are `Zeroizing<String>`; an insert that outgrows capacity goes through a fresh `Zeroizing` buffer (as `form::push` does today), never `String::insert` on a full buffer.
- Drawing makes no owned non-`Zeroizing` copy of form row text: wrapped lines are `&str` slices of the `FormLine` value; widths measured per char.
- Cursor is a byte offset, always `<= len` and on a char boundary; every slice site clamps first.
- Shift is ignored for editor keys; Ctrl+Alt together binds nothing in the editor.
- Main view: Home/End keep moving the list. ^U deletes to line start; copy username is ^Y.
- Masked, unrevealed rows (Password, TOTP, Hidden field value): word keys treat the whole value as one word.
- Commits: conventional commits; `cargo clippy --all-targets --all-features -- -Dwarnings` and `cargo fmt --check` must pass (pre-commit hook runs them).
- Full test run: `cargo test --all-features && cargo test --no-default-features --features clipboard`.

## Review Focus

1. A stale cursor after the text is replaced from outside the editor (generator `set_password`, `query.clear()` after create, tests assigning `app.query`) must not panic on slicing. Pinned in Task 2 (`query_cursor_clamped_after_external_clear`) and Task 3 (`shorter_generated_password_then_type`).
1. Multi-byte text (`é`, `日本`, single-scalar emoji) in every op and in the drawn column. Pinned in Task 1 (`multibyte_ops`) and Task 4 (`search_cursor_after_wide_chars`).
1. ^U in the main view on an empty query (old copy habit) must not refilter, drop a revealed secret or move the selection. Pinned in Task 2 (`noop_delete_keeps_selection`).
1. A tiny terminal (10x8: form body narrower than the label indent, wide chars) must not loop or panic in the character wrap. Pinned in Task 4 (`tiny_form_no_panic_no_cursor`).
1. A query wider than the search box keeps the cursor visible. Pinned in Task 4 (`search_cursor_scrolls_long_query`).

______________________________________________________________________

### Task 1: `edit.rs` line editor

**Files:**

- Create: `src/bin/rbw/tui/edit.rs` (with `#[cfg(test)] mod tests`)
- Modify: `src/bin/rbw/tui/mod.rs:1-8` (add `mod edit;`)

**Interfaces:**

- Produces:
  ```rust
  #[derive(Clone, Copy, Default)]
  pub struct Opts { pub multiline: bool, pub masked: bool, pub home_end: bool }

  #[derive(Debug, PartialEq, Eq)]
  pub enum Outcome { NotMine, Moved, Changed }

  /// Insert `c` at `*cursor` (fresh buffer when it outgrows capacity),
  /// advance the cursor. Clamps the cursor first.
  pub fn insert(buf: &mut Zeroizing<String>, cursor: &mut usize, c: char);

  /// The key map from the spec's table. `Moved` also covers consumed keys
  /// that changed nothing (no-op deletes, a dropped newline).
  pub fn apply(buf: &mut Zeroizing<String>, cursor: &mut usize,
               key: KeyEvent, opts: Opts) -> Outcome;

  /// `*cursor` clamped to `<= len` and back to a char boundary.
  pub fn clamp(buf: &str, cursor: &mut usize);
  ```

Key map inside `apply` (after stripping SHIFT; CONTROL+ALT together → `NotMine`):
`Char(c)` no ctrl/alt → insert (`'\r'`→`'\n'` when multiline; `'\n'`/`'\r'` on single-line → `Moved`, nothing inserted);
`Left`/`Right` plain → char; with ALT or CONTROL → word;
`Home`/`End` → line start/end only when `opts.home_end`, else `NotMine`;
ctrl `a`/`e` → line start/end; alt `b`/`f` (any case) → word left/right;
`Backspace` plain → char back; with ALT or CONTROL → word back; ctrl `h`, ctrl `w` → word back;
`Delete` plain → char fwd; with ALT or CONTROL → word fwd; alt `d` (any case) → word fwd;
ctrl `u` → delete to line start; ctrl `k` → delete to line end; anything else → `NotMine`.
Word: `char::is_alphanumeric`; left skips non-word then word; right skips non-word then word. `opts.masked` → word bounds are 0 and len. Line bounds stop at `'\n'` (only meaningful when multiline; single-line text has none).

- [ ] **Step 1: Write the failing tests** in `edit.rs` (helper `fn ed(s, cur, key, opts) -> (String, usize, Outcome)`):
  - `plain_mid_text`: `"abc"` cursor 1: Backspace → `("bc", 0)`; Delete → `("ac", 1)`; Right → cursor 2.
  - `insert_middle`: `"ac"`, cursor 1, `Char('b')` → `("abc", 2, Changed)`.
  - `insert_grows_fresh_buffer`: buffer with `len == capacity`, insert at 0 → content right, `capacity()` grew.
  - `char_moves_and_deletes`: Left/Right at both ends → `Moved` with cursor unchanged at bounds; Backspace at 0 and Delete at end → `Moved`, text unchanged.
  - `word_back_punctuation`: `"user@example.com"` cursor at end, Alt+Backspace → `"user@example."`; again → `"user@"`; ctrl `w`, ctrl `h`, Backspace+CONTROL behave the same as Alt+Backspace.
  - `word_moves`: `"foo bar.baz"`: Alt+Left from end → 8; Alt+b → 4; Ctrl+Left → 0; Alt+F from 0 → 3; Alt+f (lowercase) → 3; Ctrl+Right from 3 → 7.
  - `word_forward_delete`: `"foo bar"` cursor 0: Alt+d → `" bar"`; Ctrl+Delete, Alt+Delete same.
  - `line_keys_multiline`: `"ab\ncd\nef"` cursor 4 (in `cd`), multiline: ctrl `a` → 3; ctrl `e` → 5; ctrl `u` → `"ab\nd\nef"` cursor 3; from original, ctrl `k` → `"ab\nc\nef"`.
  - `home_end_gated`: Home with `home_end: false` → `NotMine`; with `true` → line start.
  - `masked_one_word`: `"ab.cd"` masked, cursor end: Alt+Left → 0; Alt+Backspace → `""`.
  - `newline_filter`: single-line `Char('\n')` → `Moved`, unchanged; multiline `Char('\r')` inserts `'\n'`.
  - `modifier_rule`: Ctrl+Alt+`h` → `NotMine`; Shift+Left → same as Left; Alt+`x` → `NotMine`; ctrl `s` → `NotMine`.
  - `multibyte_ops`: `"é日本😀"`: Left from end lands on a char boundary each step; Backspace removes whole chars; `clamp` on cursor 1 of `"é"` → 0, on 99 → len.
- [ ] **Step 2: Run** `cargo test --all-features --bin rbw tui::edit` — expect compile failure (module missing).
- [ ] **Step 3: Implement** `edit.rs` per the interface. `insert` reuses the fresh-buffer growth from `form::push` (move that logic here; Task 3 deletes `form::push`).
- [ ] **Step 4: Run** `cargo test --all-features --bin rbw tui::edit` — PASS. `cargo clippy --all-targets --all-features -- -Dwarnings` clean (add `#[allow(dead_code)]` only if needed until Task 2/3 use it; remove it there).
- [ ] **Step 5: Commit** `feat(tui): line editor for text inputs`

### Task 2: Search box editing in `App`

**Files:**

- Modify: `src/bin/rbw/tui/app.rs` (`App` struct ~154, constructor ~262, `handle_key` 315-400, query clear ~858, test `app_with` ~1438, tests)
- Modify: `src/bin/rbw/tui/draw.rs:482-495` (`key_bar`: `"^U user"` → `"^Y user"`), `draw.rs:706-735` (`draw_help`), draw tests that assign `app.query`

**Interfaces:**

- Consumes: `edit::{apply, clamp, Opts}` and `edit::Outcome` used qualified (`app.rs` already has its own `Outcome`).
- Produces: `pub query: Zeroizing<String>` and `pub query_cursor: usize` on `App`; Task 4 draws from them (clamp before slicing).

Behaviour: in `handle_key`, after the existing ctrl arms (^C ^L ^N ^P ^T ^R ^O ^S) and before Esc/F1/Tab/Enter/`move_cursor`, call `edit::apply(&mut self.query, &mut self.query_cursor, key, Opts::default())`; on `Changed` → `refilter`; on `Moved` → nothing; on `NotMine` → fall through. Remove the old `Char(c) if !ctrl && !alt` and `Backspace` arms. `Char('u') if ctrl` copy arm becomes `Char('y') if ctrl`. Every place that sets or clears the query also sets `query_cursor = query.len()`. Up/Down/PgUp/PgDn/Home/End still reach `move_cursor`.

Help (`draw_help`): copy row `("^P  ^Y  ^T", ...)`; after `("type", "filter the list")` add exactly:
`("←→ M-←→ ^A ^E", "move: char, word, line (M = Alt or Ctrl)")`, `("⌫ M-⌫ ^W ^U", "delete back: char, word, line")`, `("Del M-D ^K", "delete forward: char, word, line")`.

- [ ] **Step 1: Write the failing tests** in `app.rs` tests (use existing `press`, `key`, `ctrl`, `app_with`, `FakeBackend`, `calls`):
  - `query_cursor_edits`: type `"gitlab"`, Left×3, type `"X"` → query `"gitXlab"`; ctrl `a`, type `"_"` → `"_gitXlab"`; ctrl `e`, Alt+Backspace → `"_"`. Then for each of Alt+Left, Alt+b, Alt+B, Ctrl+Left, Alt+Right, Alt+f, Alt+F, Ctrl+Right on query `"ab cd"` with a chosen start cursor, insert `"|"` and assert the exact result (e.g. from end Alt+Left then `"|"` → `"ab |cd"`; from 0 Alt+f then `"|"` → `"ab| cd"`).
  - `query_delete_keys`: for each of Delete, ctrl `k`, ctrl `u`, ctrl `w`, ctrl `h`, Alt+d, Ctrl+Delete, Alt+Delete, Backspace+CONTROL on a prepared query/cursor, assert the resulting query and that the list was refiltered (`visible` matches the new query).
  - `ctrl_y_copies_username`: as the existing ^U copy test at ~1723 but with ctrl `y`; ctrl `u` on an empty query copies nothing (no copy call in `calls`).
  - `noop_delete_keeps_selection`: select row 2 and reveal; on empty query press ctrl `u`, Backspace, Delete, Left → `selected == 2`, still revealed, details unchanged.
  - `home_end_still_move_list`: type `"a"` (several entries match), Tab to the list, End → `selected` is the last visible row, query `"a"` and `query_cursor == 1` unchanged; Home → `selected == 0`.
  - `query_cursor_clamped_after_external_clear`: set `app.query_cursor = 5`, assign `app.query = Zeroizing::new("ab".into())`, press Left → no panic, cursor `<= 2`.
  - Key bar / help text: a draw test asserting `"^Y user"` and `"move: char, word, line"` render (help at 80x24 shows its last row, `"quit; asks first only for an unsaved new item"`).
- [ ] **Step 2: Run** `cargo test --all-features --bin rbw tui::` — new tests FAIL.
- [ ] **Step 3: Implement** per Behaviour above; update existing tests/assignments of `app.query` to `Zeroizing` (e.g. `assert_eq!(app.query, "")` at ~2489 becomes `assert_eq!(app.query.as_str(), "")`), and the copy test at ~1723 that presses `ctrl('u')` now presses `ctrl('y')`.
- [ ] **Step 4: Run** the full test run (Global Constraints) — PASS; clippy clean.
- [ ] **Step 5: Commit** `feat(tui)!: cursor editing in the search box; copy username moves to ^Y`

### Task 3: Form editing

**Files:**

- Modify: `src/bin/rbw/tui/form.rs` (struct 99-114, `new`, `edit` 195-248, `handle_key` 266-318, `click` 321-340, `set_password` 355, `focus_name` 360, `lines` 372-450, `FormLine` 19-23; remove `push`), tests.
- Modify: `src/bin/rbw/tui/draw.rs` only if `FormLine` construction in tests needs the new field.

**Interfaces:**

- Consumes: `edit::{insert, apply, clamp, Opts, Outcome}`.
- Produces: `FormLine { label, value, focused, pub cursor: Option<usize> }` — `cursor` is the char index into `value` on the focused text row (None elsewhere). `shown`/`stars` map one char to one char, so it is `raw[..byte_cursor].chars().count()`. Task 4 draws from it.

Behaviour:

- New field `cursor: usize` (byte offset into the focused row's text). One `fn set_focus(&mut self, i: usize)` that sets `focus` and puts `cursor` at the end of that row's text (0 for non-text rows). Every focus change goes through it: Tab, BackTab, Up, Down, `focus_row`, `click` (also on the already focused row), `focus_name`. `remove` calls `set_focus(self.focus)` last, after the removal, so the cursor is at the end of the row that now holds the focus. `set_password` sets the cursor to the new password's end.

- `handle_key` order: Esc; ctrl `s`/`g`/`r`/`d`; Tab/BackTab/Up/Down; then if the row has text (`text_mut` is `Some`): Enter (any modifiers) on Note → `edit::insert('\n')`; otherwise `edit::apply` with `Opts { multiline: row == Note, masked: <Password|Totp|Hidden FieldValue> && !reveal, home_end: true }`; `Changed` → dirty, `Moved` → not dirty, `NotMine` → fall through to the existing arms (Alt+letter swallow, choice-row cycling). Choice rows keep today's arms, including modified arrows cycling. Remove the `(KeyCode::Backspace, _)` and `(KeyCode::Char(c), _)` arms of `Form::edit` (the editor owns text rows), as Task 2 does in `app.rs`.

- Dirty only on `Changed` (and existing add/remove/cycle/toggle/generator paths).

- [ ] **Step 1: Write the failing tests** in `form.rs` tests (existing `key`, `ctrl`, `typ`, `press`, `goto`):

  - `cursor_insert_mid_field`: on Name type `"abd"`, Left, type `"c"` → draft name `"abcd"`.
  - `home_end_in_form`: Name `"abc"`: Home, type `"x"`, End, type `"y"` → `"xabcy"`.
  - `focus_change_resets_cursor_to_end`: Name `"abc"`, Left×2, Tab, BackTab, type `"z"` → `"abcz"`; same after a click on the focused row.
  - `shorter_generated_password_then_type`: Password `"longpassword"`, Left×2, `set_password("ab")`, type `"c"` → `"abc"`, no panic.
  - `note_lines`: Note `"one\ntwo"` (Enter for newline), ctrl `a`, type `">"` → `"one\n>two"`; ctrl `u` on the first line only affects it.
  - `enter_mid_note`: Note `"onetwo"`, Left×3, Enter → `"one\ntwo"`.
  - `alt_enter_in_note_inserts_newline`; `newline_dropped_on_name`: `Char('\n')` on Name → unchanged, not dirty.
  - `masked_word_keys`: Password `"ab.cd"` unrevealed: Alt+Backspace → `""`; with ctrl `r` (revealed) → `"ab."`.
  - `choice_rows_unchanged`: form built with the `folders()` helper (two folders); on Folder, Right, Alt+Right, Ctrl+Left each cycle; Home, Delete, ctrl `k` do nothing; Alt+`x` on a text row does nothing.
  - `moves_not_dirty`: fresh form, Left, Home, ctrl `a`, Esc → `FormAction::Close` at once.
  - `ctrl_alt_ignored`: Name `"abc"`, Ctrl+Alt+Backspace and Ctrl+Alt+`h` → text unchanged; on a fresh form (empty Name) the same keys leave it not dirty.
  - `add_uri_cursor`: Enter on "add URI", type `"x"` → the new URI is `"x"`.
  - `remove_uri_cursor_at_end`: two URIs `"a.com"` and `"longer.example"`, Ctrl+D on the first, type `"z"` → the remaining URI is `"longer.examplez"`.
  - `formline_cursor`: Name `"héllo"`, Left×2 → `lines()[0].cursor == Some(3)`; unfocused rows `None`.

- [ ] **Step 2: Run** `cargo test --all-features --bin rbw tui::form` — FAIL.

- [ ] **Step 3: Implement** per Behaviour; delete `form::push` (callers use `edit::insert`).

- [ ] **Step 4: Run** the full test run — PASS; clippy clean (put `#[allow(dead_code)]` on `FormLine::cursor` until Task 4 reads it; Task 4 removes it).

- [ ] **Step 5: Commit** `feat(tui): cursor editing in the new-item form`

### Task 4: Drawing the cursor and form character wrap

**Files:**

- Modify: `src/bin/rbw/tui/draw.rs` (search box ~115-130, `draw` popup section ~150-170, `scroll_to` ~572, `draw_form` 580-650, `row_hits`/`line_rows` 430-457 as used by the form), tests in `draw.rs`.

**Interfaces:**

- Consumes: `App::{query, query_cursor}` (Task 2), `FormLine::cursor` (Task 3).
- Produces: nothing new for other tasks.

Behaviour:

- Search box: when `app.popup.is_none() && !app.help`, `f.set_cursor_position` at inner.x + prompt width + width of `query[..clamped cursor]`. If the cursor column is `>= inner width`, scroll by hand: drop whole chars from the left of the prompt+query (per-char width walk, as in the form) until the cursor cell fits, and render the remaining `&str` slice. No `set_cursor_position` when the search inner width is 0 or the cell falls outside it.

- Form (only when the form is the top popup: no generator, no help): `draw_form` breaks each row's value itself into `&str` slices by display width (per char: `c.encode_utf8(&mut [0u8; 4])` then the local helper `unicode_width` at `draw.rs:19`; do not add the `unicode-width` crate), wrap width = body width minus the row's indent, at least 1; a char that does not fit moves to the next line, but an empty line always takes one char even if wider than the wrap width (no infinite loop); continuation lines indented as Note lines are today, indent capped at body width minus 1. Note `'\n'` still starts a new line. Render with no `Wrap`; the form counts one row per pre-broken line through a separate form-only path (e.g. a `wrapped: bool` parameter or new helpers). `scroll_to`, `row_hits` and `line_rows` as used by `draw_generator` and the details pane stay unchanged. Form scroll: `top = min(end_of_focused_row.saturating_sub(height), cursor_line)` in pre-broken rows; a focused row without a cursor (`FormLine::cursor == None`) uses `end_of_focused_row.saturating_sub(height)` as today. A cursor at the end of a full Note line followed by `\n` is clamped to that line's last cell too. Cursor cell: the line and column where char index `FormLine::cursor` falls; at a mid-text wrap boundary it is the start of the continuation line; at text end on a full last line it is clamped to the last cell. No `set_cursor_position` when the cell is outside the body.

- `draw_form` returns enough for `draw` to know whether to set the cursor (e.g. an `Option<Position>`), so `draw` sets it only when there is no generator and no help.

- [ ] **Step 1: Write the failing tests** in `draw.rs` tests (TestBackend; `t.get_cursor_position()`, `t.backend_mut().assert_cursor_position(..)` or the backend's `cursor_visible()`; check available ratatui 0.30 accessors):

  - `search_cursor_position`: query `"abc"`, cursor 1 → cursor at search inner x + prompt width + 1, y = search row.
  - `search_cursor_after_wide_chars`: query `"日本"`, cursor at end → column offset 4.
  - `search_cursor_scrolls_long_query`: 40-wide terminal, query 100 chars, cursor at end → cursor inside the box, last query char rendered; same with a query of 40 `日` → cursor cell is right after the last rendered `日`; then ctrl `a` → prompt visible again, cursor right after it.
  - `search_tiny_no_cursor`: 1x1 terminal → `cursor_visible() == false`.
  - `no_cursor_with_help_or_popup`: help open → cursor hidden; chooser open → hidden; form with generator open → hidden.
  - `form_cursor_on_row`: icons mode none, Name `"abc"`, cursor 1 → column body.x + 2 (marker) + 6 (`"Name: "`) + 1.
  - `form_cursor_masked_row`: Password `"secret"` masked, cursor 3 → column of the 4th `*`.
  - `form_cursor_after_unprintable`: Name with `"a\u{1b}b"` (escape shown as one replacement char) cursor at end → column 3 past the label.
  - `form_wrapped_uri_cursor`: URI longer than the body, cursor on a char on the second visual line → cursor row = first row + 1, column per char wrap; cursor at the end of a URI that exactly fills its lines → clamped to last cell.
  - (the `draw.rs` test helper `key(app, code)` ~1301 sends unmodified keys; add a variant taking a `KeyEvent` for Alt+Left)
  - `form_note_cursor_scrolls`: Note of 30 lines (typed with Enter), cursor at the end; press Alt+Left until the focused `FormLine::cursor == Some(0)` → cursor at body.y (top row of the body, since `top == cursor_line` of the Note's first line).
  - `tiny_form_no_panic_no_cursor`: default emoji icons, 10x8 terminal (body narrower than the Name row's indent): (a) Name value `"日本abc"`, cursor at end → draws without panic, and if a cursor is set it lies inside the body rect; (b) empty Name (cursor on the clipped head line) → `cursor_visible() == false`.
  - Existing form click/scroll tests (`row_hits`) still pass.

- [ ] **Step 2: Run** `cargo test --all-features --bin rbw tui::draw` — FAIL.

- [ ] **Step 3: Implement** per Behaviour.

- [ ] **Step 4: Run** the full test run — PASS; clippy clean. Manually: `cargo run --all-features -- tui` is optional (needs a vault); not required.

- [ ] **Step 5: Commit** `feat(tui): draw the text cursor; form rows wrap at the edge`

### Task 5: Docs

**Files:**

- Modify: `README.md:125-170` (Terminal UI section)

- Modify: `docs/adr/0007-tui-port.md` (new section after "Create (ahead of stage 2)"; line ~160 "Text rows have no cursor")

- Modify: `docs/superpowers/specs/2026-12-05-tui-port-design.md:236-245` (stage 5: one line)

- [ ] **Step 1: README**: table row `type, Backspace | filter the list` → `type | filter the list (editing keys below)`; `Ctrl+P, Ctrl+U, Ctrl+T` → `Ctrl+P, Ctrl+Y, Ctrl+T`; replace "Text rows have no cursor: typing adds at the end and Backspace removes the last character" with "Text rows have a cursor and the editing keys below; Home and End also work there."; add an "Editing keys" table (the spec's key map, ^Y note) and a terminal setup paragraph exactly as the spec's "Docs to update" README bullet says (Terminal.app Option as Meta; iTerm2 Natural Text Editing preset; kitty `map cmd+left send_text all \x01`, `cmd+right \x05`, `cmd+backspace \x15`; Ghostty defaults; Ctrl+Backspace via ^H; Backspace-sends-^H caveat).

- [ ] **Step 2: ADR 0007**: section `## Text editing (ahead of stage 5)` dated 2026-12-07 listing: own `edit.rs` editor (no crate: zeroize), readline sequences, no kitty protocol, ^U → delete and copy username → ^Y, ^H bound, masked rows one word, Alt+Delete, form character wrap, out of scope (click-to-place, Windows). In Create, change "Text rows have no cursor." to "Text rows got a cursor later (see Text editing)."

- [ ] **Step 3: Port spec stage 5**: add "Text editing keys shipped early (see `2026-12-07-tui-text-editing-design.md`)."

- [ ] **Step 4: Run** `mdformat --check README.md docs/` if available, else rely on the pre-commit hook; re-stage if it reformats.

- [ ] **Step 5: Commit** `docs(tui): editing keys, ^Y, terminal setup`

The CHANGELOG entry is done in the step below, after the final review.

### After the final review

- [ ] CHANGELOG unreleased via the changelog-generator skill: Added — editing keys in the search box and form; Changed — copy username ^U → ^Y; Alt+Backspace deletes a word instead of a character; form rows wrap at the edge instead of at spaces.
