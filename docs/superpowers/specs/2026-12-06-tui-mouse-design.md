# TUI mouse support

Status: proposed. The mouse part of stage 5 ("Comfort") of
`docs/superpowers/specs/2026-12-05-tui-port-design.md`, pulled ahead of
stages 2 to 4.

## Intent

Let `rbw tui` users pick a pane, a row, a view or a field by clicking it, the
way rylos's fork does (rylos 4a96f28, "tui: mouse support"). Today focus only
moves with Tab/Shift+Tab, and reaching an entry far down the list takes many
key presses.

## Settled decisions (from the interview)

1. Port all of rylos 4a96f28's behaviour, adapted to this TUI: a left click
   focuses the pane under the pointer and selects the row, view or field
   there; a double click (or a right click) does what Enter does in that
   pane; the wheel moves the cursor in the pane under the pointer.
1. Mouse capture is always on. No config key, no toggle. The help popup and
   the README say that Shift+drag still selects text.
1. A click while the help popup is open closes it.
1. *Pending user confirmation at the spec gate:* a double or right click
   runs Enter only when it lands on a row, view or field. On the search box,
   empty space, the details name or TOTP line, or a border it only focuses,
   so it never copies a secret the user did not point at. This is what
   rylos does, and narrows the literal reading of decision 1.

## Goals

Which mouse events count. The TUI turns on button reporting only (`?1000h`
plus SGR `?1006h`), not crossterm's `EnableMouseCapture`, which also turns
on any-motion reporting (`?1003h`) and would flood the loop as the pointer
moves. Only `Down(Left)`, `Down(Right)`, `ScrollUp` and `ScrollDown` are
input. Every other event (releases, drags, the middle button) is dropped in
`run_with` before the draw, the tick and the stale check. It leaves no
trace: the status stays, there is no reload and no redraw.

Hit-testing uses each pane's *inner* rect (inside the border). A click on a
pane's border or on blank space inside it only focuses that pane. The key
bar and status line ignore clicks.

Left click:

- **Search box**: focus `Search`. rylos focuses its list here, but this TUI
  has a `Search` focus and decision 1 says the pane under the pointer.
- **Views (sidebar)**: focus `Sidebar` and select the clicked view: index
  `y - inner.y` into `sidebar::views`. The sidebar does not scroll, so views
  below the pane cannot be clicked (they can't be seen today either) (refilter,
  as the arrows do).
- **Items (list)**: focus `List` and select the clicked row (`on_select`, as
  the arrows do).
- Clicking the view or row that is already selected only focuses. As with
  the arrows (guards at `app.rs:449` and `480`), it does not refilter, run
  `on_select`, hide revealed secrets or reset the field cursor.
- **Details**: focus `Details`, put `field_cursor` on the clicked field and
  reset `details_scroll`, as the arrows do.

The list never scrolls on a click. Its scroll offset is kept across
frames: it is stored on `App` and seeded into `ListState::with_offset`.
Today `draw_list` builds a fresh `ListState` each frame, so selecting a row
past the first page re-scrolls the list under the pointer.

Keeping the offset also changes keyboard scrolling, and the change is
intended: Up inside a page moves the highlight instead of re-pinning the
selection to the bottom row. It gets a CHANGELOG line.

The details pane may re-scroll after a click, because `details_top` anchors
on the cursor field. This is safe, since a double click does not hit-test
again.

Selecting a row whose details need the master password suspends for
pinentry on the press, as holding Down does today. This is accepted.

A wheel report crossterm has already parsed survives the flush and acts
after `resume`. This is accepted too.

Double click: a second `Down(Left)` on the same cell within 400 ms (rylos's
value) of a first one that hit a row, view or field. It runs `enter` on what
the first click selected, without hit-testing again. A third click starts a
new pair. A click that hit nothing, or the click that closed help, never
arms a double click. `last_click` is cleared by every key, and by every
counted mouse event other than the left click that arms it. A click that
the stale reload swallows clears it too.

Right click: the left-click effect, then `enter`, only if it hit a row, view
or field (decision 4).

`enter` is the existing one: copy in List/Search/Details, move focus to the
list in Sidebar.

Wheel over Views, Items or Details: focus that pane and act as Up or Down
there. Over anything else, nothing happens.

Help popup open: a left or right press closes it, whether or not the stale
reload below ran (closing help needs no hit map), and nothing else happens. The
wheel does nothing.

Input bookkeeping: counted mouse events clear the status line and run the
stale-db reload, like keys do. If the reload succeeded, the event does
nothing more, because the hit map describes the frame before the reload. The
next frame shows the new list. If the reload failed, the event goes on as a
key would.

Terminal restore. Mouse capture is off on every way out: quit, error,
SIGTERM/SIGHUP, panic, and while suspended for pinentry or unlock. `resume`
turns it back on. After disabling reporting, and before leaving raw mode, `suspend`
and the restore path discard the kernel's pending input with
`tcflush(STDIN, TCIFLUSH)` (libc is already a dependency). Otherwise a
queued report lands in the shell, or in a tty pinentry as passphrase input.
The flush is best effort: a report still in flight arrives after it. There
is no crossterm `poll`/`read` drain, because after a SIGHUP crossterm's read
loop can spin on EOF or EIO. The flush error is ignored on every path, `suspend` included: with stdin
not a tty it returns ENOTTY. On the restore and panic paths, a failed
disable write is ignored too, so `ratatui::restore()` always runs. In
`suspend`, a failed disable write is an error.

The flush is best effort. Over a slow link, a report still in flight can
reach a tty pinentry. That is accepted and deliberately left out of the
README.

Known limit: an external `kill -INT`, `-QUIT` or `-TSTP` leaves reporting
on, as it already leaves raw mode on. There is no handler for those
signals.

## Non-goals

- Drag-to-select-and-copy in notes (rylos 3cb031a). Separate change.
- Popups other than help (this TUI has none yet).
- The tmux mouse checks rylos added to `tests/vw/e2e.sh`. This fork's e2e
  has no TUI section yet.
- Hover effects, a clickable key bar, mouse config.

## Constraints

- `draw` takes `&App` and runs inside `term.draw`. A field's screen rows are
  known only after `draw` has wrapped and scrolled the details.
- Secrets: hit data holds only rectangles and indices, never field text.
- Tests drive `run_with` and `App::handle_key` with fake events. Mouse
  handling must be testable the same way: a TestBackend frame, then a
  synthetic `MouseEvent`.

## Approaches

1. **Hit map written by `draw` (picked).** `App` gets a `Cell`/`RefCell` hit
   map, like the existing `details_scroll` Cell. `draw` records each pane's
   inner rect, and for the details each field's first screen row and row
   count, clipped to the pane. `handle_mouse` hit-tests the last frame. This
   is what rylos does, and the hits always match what the user sees.
1. **Recompute layout in the handler.** Factor the `Layout` split into a
   function and call it from `handle_mouse` with the terminal size. Pane
   rects are easy, but the list offset and the wrapped detail rows would have
   to be recomputed too, duplicating `draw` and drifting from it.
1. **Translate clicks into key events in `mod.rs`.** Turn a click into Tab
   presses plus arrows. It cannot pick a row without the same geometry, so
   it still needs (1) underneath and only adds indirection.

## Design

- `mod.rs`:
  - Enable reporting after `ratatui::try_init`, through the same function
    `resume` uses. If that fails, call the disable-and-flush function, then
    `ratatui::restore()`, as the
    `try_init` line does.
  - Disabling reporting and flushing go in one function. The `restore`
    closure calls it inside its raw-mode branch. `Real::suspend` calls it
    before leaving raw mode. A panic hook installed after `try_init` calls it
    and then the previous (ratatui's) hook. A second disable is harmless.
  - Write the enable and disable sequences as functions over `impl Write`, so
    a test can assert the bytes: `\x1b[?1000h\x1b[?1006h` on, and
    `\x1b[?1006l\x1b[?1000l` off.
  - `run_with`: `Event::Mouse(m)` of a counted kind goes to
    `app.handle_mouse(m, backend)`, which returns `anyhow::Result<Outcome>`
    like `handle_key`. Other mouse events are skipped in an inner loop that
    pulls events until it gets a counted mouse event, any non-mouse event, a
    tick (`Some(None)`) or the end of the iterator (return). A
    plain `continue` would redraw, because the loop draws at its top. The end
    of the iterator still returns.
- `app.rs`: the hit map; `handle_mouse`; the "clear status, maybe reload"
  prologue taken out of `handle_key` and shared by both, telling the caller
  whether it reloaded; `last_click: Option<(Instant, u16, u16)>`. Tests set
  `last_click` directly to put a click in or out of the 400 ms window.
- `draw.rs`: fill the hit map every frame. The early-return branches ("No
  items", "Nothing selected") still record the pane rect with no rows. Field
  row counts use `Paragraph::line_count` (word wrap), the same as
  `details_top`. Computing them for every field is new per-frame work; it is
  accepted. `draw_list` seeds and stores the list offset.
- Help popup and README: the mouse and Shift+drag, in the help as two short
  rows of 46 columns or fewer. `draw_help` sizes the popup from unwrapped
  rows, so a longer row would wrap and cut off the last one. With
  `clipboard` off, the line must not promise that a double click copies. The
  builder may add that iTerm2 uses Option+drag.

## Docs to update

- `README.md` TUI section; the help popup (`draw_help`).
- `CHANGELOG.md` `[Unreleased]`.
- `docs/adr/0007-tui-port.md`: a mapping row for rylos 4a96f28 → our commit, noting that
  its e2e checks were not taken;
  drop "mouse" from "Still to port" (drag-to-copy stays); a note that mouse
  shipped ahead of stage order.
- `docs/superpowers/specs/2026-12-05-tui-port-design.md`, stage 5: note that
  click/wheel shipped early (this spec) and drag-to-copy remains.
- `docs/backports.md`: a row for rylos 4a96f28 (ported) and one for 3cb031a
  drag-to-copy (pending).

## Tests (at least)

- A click selects a list row, including a list longer than the pane that is
  scrolled: the list does not jump, and a double click copies that row.
- A click on a sidebar view refilters.
- A click on a details field moves the cursor.
- Double click copies; a click outside the window does not.
- A right or double click on empty space, the search box or a border copies
  nothing.
- `Up` and `Moved` after a copy leave the status as it was.
- The wheel moves the cursor in the pane under the pointer, and does nothing
  while help is open.
- A right click on a row selects it and copies.
- A double click on a sidebar view moves focus to the list.
- A third quick click starts a new pair. A key between two clicks stops a
  double click.
- Clicking the selected row with secrets revealed keeps them revealed.
- A click on a field when the details are wrapped and scrolled lands on the
  right field.
- `Down(Middle)` is ignored.
- A click closes help; a quick second click after it copies nothing.
- `mark_stale`, then a click: it reloads and selects nothing.
- The enable and disable sequences write the expected bytes.
- With help open and the db stale, a click closes help. A right press also
  closes help.
- Clicking the already-selected view does not refilter.
- A wheel over the search box, key bar or status line does nothing.
- If the reload fails, the click still acts.
- The help text does not promise copying when `clipboard` is off.
- Clicking a row that needs the master password suspends, resumes and
  selects the row.

## Manual acceptance

After each of these, clicking and scrolling in the shell or in pinentry
prints no `^[[<`. After a resume, clicks in the TUI work again.

- quit with Esc
- Ctrl+C
- Ctrl+L
- `kill -TERM`
- `kill -HUP`
- a forced panic
- a pinentry round trip on a protected entry

## Left to the builder

- `Cell` vs `RefCell`, and the shape of the hit map.
- Test names and helpers.
