# TUI mouse support

Status: proposed. Spec stage 5 ("Comfort") of
`docs/superpowers/specs/2026-12-05-tui-port-design.md`, mouse part only.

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
   the README say that Shift+drag (Option+drag in iTerm2) still selects text.
1. A click while the help popup is open closes it.

## Goals

- Click behaviour, per pane (left click):
  - **Search box**: focus `Search`. (rylos focuses its list here; this TUI
    has a `Search` focus, so the click goes there. Builder's call, flagged.)
  - **Views (sidebar)**: focus `Sidebar`, select the clicked view (same
    effect as moving to it with the arrows: refilter). A click below the last
    view only focuses.
  - **Items (list)**: focus `List`, select the clicked row (same effect as
    the arrows: `on_select`). A click below the last row only focuses.
  - **Details**: focus `Details`, put `field_cursor` on the clicked field
    (and reset `details_scroll`, as the arrows do). A click on the name line,
    the TOTP line or empty space only focuses.
  - Key bar, status line, borders' outside: ignored.
- Double click: two left clicks on the same cell within 400 ms (rylos's
  value). The first click acts as a single click; the second then runs
  `enter` in the now-focused pane: copy (List/Search/Details) or move focus
  to List (Sidebar). A third click starts a new pair.
- Right click: the single-click effect, then `enter`.
- Wheel up/down over Views, Items or Details: focus that pane and act as Up
  or Down there. Over anything else: ignored.
- Help popup open: any click closes it; the wheel does nothing.
- Mouse events count as input like keys: they clear the status line and
  trigger the stale-db reload, through the same path `handle_key` uses.
- Mouse capture is turned off on every way out: quit, error, panic (the
  panic hook), SIGTERM/SIGHUP, and while suspended for pinentry or unlock.
  It is turned back on by `resume`. A terminal left in mouse mode spews
  escape codes into the shell, so this is a must, not a nicety.

## Non-goals

- Drag-to-select-and-copy in notes (rylos 3cb031a). Separate change.
- Popups other than help (this TUI has none yet).
- Hover effects, clickable key bar, mouse config.

## Constraints

- `draw` takes `&App` and runs inside `term.draw`. The list's scroll offset
  is known only after ratatui renders it, and the details pane wraps and
  scrolls, so a field's screen rows are known only in `draw`.
- Secrets: hit data holds only rectangles and indices, never field text.
- Existing tests drive `run_with` and `App::handle_key` with fake events;
  mouse handling must be testable the same way (TestBackend frame, then a
  synthetic `MouseEvent`).

## Approaches

1. **Hit map written by `draw` (picked).** `App` gets a `hits: Cell<Hits>`
   (or `RefCell`), the same pattern as the existing `details_scroll` Cell.
   `draw` records each pane's `Rect`, the list's offset after rendering, the
   sidebar's (no scroll, so row = view index) and each detail field's first
   screen row and row count (from the `line_count` sums `details_top`
   already computes). `App::handle_mouse` hit-tests the last frame. This is
   what rylos does; the hits always match what the user sees.
1. **Recompute layout in the handler.** Factor the `Layout` split into a
   function and call it from `handle_mouse` with the terminal size. Pane
   rectangles are easy, but the list offset and wrapped detail rows would
   have to be recomputed too, duplicating `draw` and drifting from it.
1. **Translate clicks into key events in `mod.rs`.** Turn a click into
   Tab presses plus arrows. Cannot pick a row directly without the same
   geometry, so it still needs (1) underneath; only adds indirection.

## Design

- `mod.rs`: `ratatui::try_init` does not enable mouse capture; enable it
  after init (`execute!(stdout, EnableMouseCapture)`). Disable it in the
  `restore` closure, in `Real::suspend`, and in a panic hook wrapped around
  ratatui's (or by disabling before `ratatui::restore` in one place both
  paths use). Re-enable in `Real::resume`.
- `run_with`: pass `Event::Mouse(m)` to `app.handle_mouse(m, backend)`,
  which returns `anyhow::Result<Outcome>` like `handle_key`.
- `app.rs`: `Hits` struct and field; `handle_mouse`; the shared "status
  clear + stale reload" prologue split out of `handle_key` so both use it;
  `last_click: Option<(Instant, u16, u16)>` for double clicks.
- `draw.rs`: fill `hits` each frame; `draw_list` reads `state.offset()`
  after `render_stateful_widget`; `draw_details` records field rows relative
  to the scroll `top` (fields scrolled off screen get no rows).
- Help text and README: one line on the mouse and on Shift+drag.

## Docs to update

- `README.md` TUI section, the help popup (`draw_help`).
- `CHANGELOG.md` `[Unreleased]`.
- `docs/adr/0007-tui-port.md`: mapping row for rylos 4a96f28 → our commit,
  and drop "mouse" from "Still to port" (drag-to-copy stays).
- `docs/backports.md`: the rylos mouse item, if listed.

## Left to the builder

- `Cell` vs `RefCell` for `Hits`, and exact struct shape.
- How the panic hook disables capture (wrap ratatui's hook, or a shared
  restore fn).
- Test names and helpers; at least: click selects a list row, click on a
  sidebar view refilters, click on a details field moves the cursor, double
  click copies, wheel moves, click closes help, restore disables capture
  (if observable through the `restore` closure).
