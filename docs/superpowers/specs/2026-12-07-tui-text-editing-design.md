# TUI text editing keys

Status: approved 2026-12-07 (owner also approved the character wrap and Alt+Delete). A comfort feature for `rbw tui`, not in rylos's
fork and not in the five-stage port plan
(`docs/superpowers/specs/2026-12-05-tui-port-design.md`); recorded in that
plan's stage 5 as an addition.

## Intent

Typing in `rbw tui` is append-only today: the search box and the new-item
form fields have no cursor, keys add at the end and Backspace removes the
last character. A typo in the middle of a URI or a long search means
deleting back to it. The owner wants the editing keys they use in every
other terminal program: on macOS Option/Cmd with arrows and Delete, on
Linux and Windows keyboards the Ctrl, Home/End and Delete equivalents.

## Settled decisions (from the interview)

1. Real text cursor in the search box and every form text field, Note
   included. In Note, "line" means the current line (between newlines);
   Up/Down still move between form rows.
1. Bind the readline sequences terminals send. No kitty keyboard protocol.
   Mac (kitty/Ghostty, as the owner's configs send them): Cmd+←/→ = ^A/^E,
   Cmd+⌫ = ^U, Opt+←/→ = Alt+b/f or Alt+arrows, Opt+⌫ = Alt+Backspace.
   Linux/Windows: Ctrl+←/→, Ctrl+Backspace, Ctrl+Delete, Delete, and
   Home/End (form only).
1. Extra keys: ^W (delete word back), ^K (delete to end of line), Alt+D
   (delete word forward). No kill ring or yank.
1. ~~^U deletes to line start when the search has text and copies the
   username when it is empty. In the form, ^U always deletes.~~ Changed
   after the first spec review (a filter then ^U would clear the filter, so
   the copy would almost never fire): ^U always deletes to line start, in
   the search box and the form. Copy username moves to ^Y.
1. Home/End in the main view keep moving the list.
1. The real terminal cursor is shown at the edit point of the focused
   input.
1. Words are runs of letters and digits.
1. Out of scope: click-to-place cursor, kitty protocol, Windows support for
   the TUI as a whole (ADR 0007 dropped it; these keys only follow PC
   conventions).
1. Docs: help screen (F1), ADR 0007, README if it lists keys, CHANGELOG.
1. (Spec review) Bind ^H to delete-word-back: kitty, Ghostty, Alacritty and
   GNOME Terminal send Ctrl+Backspace as 0x08, which crossterm reports as
   Ctrl+H. On a terminal whose plain Backspace sends ^H, Backspace then
   deletes a word; it does nothing there today.
1. (Spec review) On a masked, unrevealed row (Password, TOTP, Hidden field
   value) the whole value is one word, so word keys never show the secret's
   structure. Revealed rows (^R) use normal words.

## Goals

- Insert, delete and move anywhere in the search query and in form text
  fields, with the keys in the table below.
- The terminal cursor shows where the next character goes.
- Everything that works today keeps working: list moves, copy keys, form
  row moves, choice rows cycling with ←/→, Boolean toggles.

## Non-goals

- Selection, copy/paste inside the TUI (the terminal's own paste still
  types characters at the cursor), undo, kill ring / yank.
- Vertical cursor moves inside Note.
- Mouse click to place the cursor.
- Kitty keyboard protocol, Super/Cmd as a modifier.
- Editing in the generator popup (it has no text input) or the details
  pane (read-only).

## Anti-goals

- A secret typed in the form must not be left behind in freed memory. The
  form's buffers are `Zeroizing<String>` and grow through a fresh buffer
  (`form::push`); mid-text inserts must keep that guarantee.
- No key that works today may silently change meaning outside the cases
  listed under "Where these keys overlap today's bindings".
- The cursor on a masked row must not reveal where the secret's words
  break (decision 11).
- Drawing must not copy row text either. Today `draw_form` borrows the
  `FormLine` value on purpose ("drawing makes no copy of a revealed
  secret"). The wrap helper and the cursor column measure keep that:
  wrapped lines are `&str` slices of the `FormLine` value, widths are
  measured by iterating chars, and no owned non-`Zeroizing` copy of row
  text is made.

## Key map

"Text input" is the search query in the main view, whichever pane has
focus (typing reaches the query from every pane today, and so do these
keys), or the focused form row when it holds text (Name, Username,
Password, TOTP, URI, Note, field name, non-Boolean field value).

| Keys | Action |
| -- | -- |
| ← / → | one character left / right |
| Alt+← / Alt+→, Alt+B / Alt+F, Ctrl+← / Ctrl+→ | one word left / right |
| ^A / ^E | start / end of line (Cmd+← / Cmd+→ on macOS) |
| Home / End | start / end of line, form only |
| Backspace | delete the character before the cursor |
| Delete | delete the character after the cursor |
| Alt+Backspace, Ctrl+Backspace, ^H, ^W | delete the word before the cursor |
| Alt+D, Ctrl+Delete, Alt+Delete | delete the word after the cursor (Alt+Delete: owner-approved addition) |
| ^U | delete to start of line (Cmd+⌫) |
| ^Y | main view: copy username (was ^U) |
| ^K | delete to end of line |

Alt+letter matches are case-insensitive (crossterm reports `b` or `B`
depending on Shift and Caps Lock). Ctrl+Backspace arrives as a real
Backspace+CONTROL only on Windows and terminals with an extended key
protocol; elsewhere it arrives as ^H (bound) or as plain 0x7f, where it
deletes one character and the README points to ^W / Alt+Backspace.

Modifier rule: Shift is ignored for every key in the table (Shift+← moves
like ←; there is no selection). A key with both Ctrl and Alt binds nothing
in the editor (crossterm reports ESC 0x08 as Ctrl+Alt+H). Every other
modifier combination not in the table binds nothing in the editor.

Refilter rule (main view): the query is re-filtered only when its text
changed. Cursor moves never refilter, and a delete that removes nothing
(^U/^W/^H/Backspace at offset 0, ^K/Delete/Alt+D at the end, any of them
on an empty query) leaves `selected`, revealed secrets and `details`
untouched, as Backspace on an empty query does today.

Enter and newlines (form): Enter with any modifiers inserts `\n` at the
cursor in Note, as today. The shared insert keeps today's filter: `\n` and
`\r` typed on a single-line row insert nothing, and `\r` becomes `\n` in
Note.

Dirty rule (form): only a change to the text marks the form dirty. Cursor
moves and no-op deletes do not, so ←/Home/^A then Esc on a fresh form
closes at once.

Word motion, as in zsh/emacs: left skips non-word characters then word
characters; right skips non-word characters then word characters, landing
after the word. A word character is `char::is_alphanumeric`. `\n` in Note
is a non-word character, so word moves cross lines; line keys stop at `\n`.
On a masked, unrevealed row the whole value is one word (decision 11).

Where these keys overlap today's bindings:

- Main view: ←/→ do nothing today and become cursor moves in the query.
  ^A, ^E, ^W, ^K, ^H, ^Y, Alt+letters and Delete are unbound today.
  Home/End stay list moves (decision 5). ^U changes from copy username to
  delete to line start; copy username moves to ^Y (decision 4).
- Both: Alt+Backspace (and Ctrl+Backspace where reported) delete one
  character today, because the Backspace arms ignore modifiers
  (`app.rs` ~384, `form.rs` ~234); they become word deletes.
  Ctrl+Alt+Backspace used to delete one character and now does nothing
  (modifier rule).
- Form: ←/→ keep cycling on Folder, Match, Field type and toggling a
  Boolean value; on text rows they move the cursor. Modified arrows
  (Alt/Ctrl+←/→) on those choice rows still cycle, unchanged. Home/End,
  Delete and the word/line keys do nothing on choice rows and on "add
  URI"/"add field". Alt+letters are
  swallowed today and now edit. ^S, ^G, ^R, ^D keep their meaning. Enter in
  Note inserts `\n` at the cursor.

## Cursor state

- Main view: a byte offset into `App::query`, always on a char boundary.
  Every place that sets or clears the query (Esc, the clear on line ~858 of
  `app.rs`, tests) leaves the cursor at the query's end. Typing inserts at
  the cursor. Same invariant as the form: `<= len`, on a char boundary,
  and both the editor and the search-box draw clamp before slicing.
- Form: one cursor for the focused row. Invariant: any change of the
  focused row, or replacement of its text from outside the editor
  (`Form::set_password` from the generator, `Form::focus_name`, Tab,
  Shift+Tab, Up, Down, click, "add URI"/"add field", Ctrl+D), puts the
  cursor at the end of that row's text, so today's "type to append" habit
  still works. A click on the already focused row also puts it at the end
  (no click-to-place, decision 8). The cursor is always `<= len` and on a
  char boundary; the editor clamps defensively before slicing.
- The cursor moves by `char`, not grapheme cluster. Accepted limit: inside
  a ZWJ emoji or a combining sequence the drawn column can be off by the
  cluster's width; editing stays correct.

## Approaches

1. **A small shared line editor in the TUI (chosen).** A new module
   `tui/edit.rs` with the cursor ops (insert, the deletes, the moves, word
   and line bounds) over a `Zeroizing<String>` plus a byte cursor, and one
   function that maps a `KeyEvent` to an op (returning "not mine" for other
   keys). The search box and the form both call it. The query may become a
   `Zeroizing<String>` so both share one type; that also wipes it on drop.
   Decided: `App::query` becomes `Zeroizing<String>`; tests that assign it
   change accordingly.
   About 200 lines plus tests, no new dependency, and it keeps the form's
   fresh-buffer growth for secrets.
1. **A crate (tui-textarea, tui-input).** Gives cursor and emacs keys for
   free, but stores plain `String`s (reallocations leave secrets in freed
   memory), couples us to its ratatui version, and its key map would need
   overriding for ^U, ^H and Home/End anyway. Rejected: breaks the zeroize
   anti-goal.
1. **Edit logic inline at each call site.** Two copies of the word and
   line logic (search and form), drift between them. Rejected.

## Drawing the cursor

ratatui shows the terminal cursor when a frame calls
`Frame::set_cursor_position`, and hides it otherwise.

- Main view, no popup or help open: the cursor goes in the search box at
  prompt width plus the display width of `query[..cursor]`. If the query is
  wider than the box, scroll the line horizontally so the cursor stays
  visible.
- Form popup: on the focused row when it is a text row, after the label,
  at the display width of the shown text before the cursor. Masked rows
  show one `*` per character, so the column is the character count. The
  shown text goes through `strip_unprintable_into`, so the column is
  measured on the shown prefix (each replaced character counts as what it
  is drawn as), not the raw one. Note rows: the cursor's line within the
  note picks the screen line. The form scrolls (`scroll_to`) so the
  cursor's screen line is visible.
- Elsewhere (help, chooser, generator, the form while the generator is
  open, other popups): no cursor. No cursor either when its cell falls
  outside the visible body (tiny terminal, clipped).

Wrapping (owner-approved): the form stops relying on `Paragraph`'s word wrap
for its rows. `draw_form` breaks each row's text itself, by display width,
at the body width (character wrap, continuation lines indented under the
value as Note lines are today), and renders without `Wrap`. The cursor's
screen position then follows directly from the same breaking, and
`row_hits`, `line_rows` and `scroll_to` count each pre-broken line as one
row (no `Wrap` in their measuring for the form either). The continuation
indent is capped at body width minus 1 so every pre-broken line fits.
`scroll_to` scrolls so the cursor's screen line is visible (today it
shows the end of the focused row). Look change:
a long URI or note breaks at the edge instead of at a space. A cursor at
the end of a line that exactly fills the width is drawn on the last cell
of that line (clamped), not on a new row. A cursor at a wrap boundary
inside the text is drawn at the start of the continuation line. The wrap
width is at least 1 cell, and a wide character that does not fit on the
current line moves to the next one, so a tiny terminal cannot loop or
panic. Tested with `TestBackend`
`get_cursor_position` for a wrapped long URI and a multi-line Note.

## Testing

Every key in the table gets at least one observable check.

- Unit tests for `edit.rs`: each op at start, middle and end; multi-byte
  characters (`é`, a single-scalar emoji); word bounds around punctuation
  (`user@example.com`: Alt+Backspace at the end leaves `user@example.`,
  again leaves `user@`); line bounds in a multi-line note; the masked
  one-word rule.
- Required: an insert at the cursor past capacity yields a new allocation
  (capacity grows) with the right content, like `form::push`.
- `App::handle_key`: ←/→, Alt+←/→, Alt+b/f (both cases), Ctrl+←/→, ^A/^E
  move the query cursor; Delete, ^K, ^U, ^W, ^H, Alt+Backspace, Alt+D,
  Ctrl+Delete, Alt+Delete edit the query and refilter; ^Y copies the
  username; Home/End still move the list.
- `Form::handle_key`: ←/→ on text rows move, on choice rows cycle;
  Home/End move in the text; focus change puts the cursor at the end;
  generating a shorter password over a longer one then typing does not
  panic and appends; Enter in Note inserts at the cursor; word keys on a
  masked row act on the whole value.
- Draw tests: cursor position in the search box (including a query wider
  than the box, scrolled), on a form row, on a masked row, after a
  replaced unprintable character, on a wrapped URI and a Note line; no
  cursor with the help open or the generator open; a tiny terminal (form
  body narrower than the label) draws without panicking and
  `cursor_visible()` is false when the cell is clipped; a Note taller than
  the body with the cursor moved to its first line keeps the cursor cell
  visible; F1 help fits in 80x24.
- Modifier rule and unchanged overlaps: Ctrl+Alt+H edits nothing; Shift+←
  moves like ←; Alt/Ctrl+←/→ on a choice row still cycle; an unlisted
  Alt+letter does nothing in the form; Backspace+CONTROL deletes a word; a
  `\n` char on Name inserts nothing.
- Refilter and dirty rules: a cursor move and a no-op delete keep
  `selected` and revealed state; ←/Home/^A then Esc closes a fresh form.

## Docs to update

- F1 help (`draw_help`): the `^P ^U ^T` copy row becomes `^P ^Y ^T`, and
  three rows are added after "type": `←→ M-←→ ^A ^E` "move: char, word,
  line (M = Alt or Ctrl)"; `⌫ M-⌫ ^W ^U` "delete back: char,
  word, line"; `Del M-Del ^K` "delete forward: char, word, line". The help must still fit
  80x24.
- Key bar (`key_bar` in `draw.rs`): "^U user" becomes "^Y user".
- Form footer in `draw_form`: unchanged (no room); the README documents
  the form's editing keys.
- README `rbw tui` section: the row "type, Backspace | filter the list"
  points at the editing keys; the key table row "Ctrl+P, Ctrl+U, Ctrl+T"
  becomes "Ctrl+P, Ctrl+Y, Ctrl+T"; replace "Text rows have no cursor:
  typing adds at the end and Backspace removes the last character" with the
  editing keys; add the key map and a terminal setup note: Terminal.app
  needs "Use Option as Meta key"; iTerm2 needs the "Natural Text Editing"
  key preset for Cmd keys; kitty needs `map cmd+left send_text all \x01`
  style mappings; Ghostty sends them by default; Ctrl+Backspace works where
  the terminal sends ^H or reports it, otherwise use ^W. On a terminal
  whose plain Backspace sends ^H, Backspace deletes a word; set it to send
  DEL (0x7f).
- ADR 0007: a new dated section "Text editing (ahead of stage 5)" like
  "Create (ahead of stage 2)": own editor, readline sequences, no kitty
  protocol, ^U to ^Y, ^H bound, masked rows one word, form character wrap.
  Update "Text rows have no cursor" in the Create section to point at it.
- Port design spec stage 5: one line that text editing keys shipped early.
- CHANGELOG unreleased, written with the changelog-generator skill: an
  "Added" entry for the editing keys and a "Changed" entry for: copy
  username moving from ^U to ^Y; Alt+Backspace deleting a word instead of a
  character; the form wrapping long rows at the edge instead of at spaces.

## Left to the builder

- Exact names, how the cursor is stored in `Form` and `App`.
- Horizontal scroll details for the search box.
