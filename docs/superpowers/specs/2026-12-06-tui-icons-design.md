# TUI icons and emphasis

Date: 2026-12-06. Status: draft.

## Intent

`rbw tui` is hard to scan: the main screen is one colour of plain text. The
forms and generator popups already carry emoji icons (`icon()` in
`src/bin/rbw/tui/draw.rs`), the rest does not. The owner wants the whole TUI
easier to read: icons on every screen, Nerd Font glyphs for users who have
one, and bold where it helps the eye find things.

## Goals

- One icon map with three modes, used on every screen.
- A config key that picks the mode, emoji by default.
- Icons on the sidebar, the list rows, the details labels, the pane titles,
  the search bar and the status line.
- Bold and dim to separate what you look for from what explains it.
- Status messages say whether they report success or failure.

## Non-goals

- Detecting a Nerd Font. A terminal cannot report its font; the user opts in.
- Colour themes, or a user-editable icon map.
- An env var to pick the mode. The config key is the only switch.
- Changing layout, keys or behaviour.

## Anti-goals

- A mode that shows tofu (boxes) to users who did not ask for Nerd Font.
- Misaligned columns or truncation that cuts an emoji in half. Emoji take two
  cells; widths stay computed with `Span::width` as today.
- Emoji with a variation selector (VS16): terminals disagree on their width
  (the existing comment on `icon()`). Single-codepoint emoji only.
- A bad hand-edited value that breaks `Config::load` for every command.

## Settled decisions (from the interview)

1. New config key `tui_icons` = `emoji` (default) | `nerd` | `none`, set with
   `rbw config set` and reset with `rbw config unset`; any other value is an
   error.
1. One icon map with emoji, Nerd Font and none variants, used on every screen,
   the forms and the generator included.
1. Icons in the sidebar (All, Favorites, each kind, folders), on list rows (a
   kind icon plus favorite, reprompt and TOTP badges), on Details labels, in
   pane titles and on the search bar.
1. Status messages get an ok/err kind: ✅, or a red ❌ for errors.
1. Bold: item names in the list (the username/host after them dimmed),
   Details labels in bold accent colour, keys in the key bar and help popup in
   bold accent colour with plain descriptions, sidebar counts dimmed and
   right-aligned.
1. README and CHANGELOG updated; no ADR, nothing is backported.

## Approaches

- **A. Mode on `App`, one lookup function (picked).** `rbw::config` gets a
  `TuiIcons` enum; `tui::run` reads it once into `App`; `icon(name, mode)`
  returns the glyph for that mode. Plain data, testable with `TestBackend` per
  mode, no hidden state.
- **B. A process-wide `OnceLock` for the mode.** Fewer parameters, but tests
  that draw in different modes race each other, and the draw code gets hidden
  input.
- **C. A user-editable icon table in the config.** Flexible, but nobody asked
  for it, and it reopens the width and tofu problems for every user.

A is the only one that keeps tests deterministic without new machinery.

## Design

### Config

- `rbw::config::Config` gains `tui_icons: TuiIcons`, an enum `Emoji` (default),
  `Nerd`, `None`, serialized lowercase, `#[serde(default)]`.
  *My call:* deserialization is lenient like `password_generator`: an unknown
  value in the file falls back to `emoji` instead of failing the whole load
  (anti-goal above). `rbw config set tui_icons <bad>` still errors.
- `config_set` / `config_unset` in `src/bin/rbw/commands.rs` handle the key.
  *My call:* changing `tui_icons` does not stop the agent (the comment there
  is about keys changing with email or URL; icons never touch keys). If that
  makes the code branchier than one early return, stopping the agent is
  acceptable.
- `tui::run` loads the mode once at start; a missing or unreadable config
  means `emoji`.

### Icon map

`icon(name, mode) -> &'static str` replaces today's `icon(label)`. The
returned string includes its trailing separator space, so `none` returns
`""` and callers never add spacing of their own. Names cover the existing form
and generator labels plus:

| name | emoji | nerd (suggested, nf-fa) |
| -- | -- | -- |
| All items | 📦 | U+F1B2 cube |
| Favorites / favorite badge | ⭐ | U+F005 star |
| Login | 🔐 | U+F084 key |
| Card | 💳 | U+F09D credit_card |
| Identity | 🆔 | U+F2C2 id_card |
| Secure note | 📄 | U+F0F6 file_text_o |
| SSH key | 💻 | U+F120 terminal |
| folder | 📁 | U+F07B folder |
| No folder | 📂 | U+F07C folder_open |
| reprompt badge | 🔒 | U+F023 lock |
| TOTP badge / label | 🕑 | U+F017 clock_o |
| search | 🔍 | U+F002 search |
| ok status | ✅ | U+F00C check |
| error status | ❌ | U+F00D times |

Existing form labels keep their emoji; the builder picks nf-fa glyphs for
them. Nerd glyphs come from the Font Awesome range (U+F000–U+F2E0), which kept
its codepoints between Nerd Fonts v2 and v3 (the Material Design range moved).
Each must be one codepoint. Unknown names keep today's two-space fallback in
emoji and nerd mode, so form values stay aligned, and `""` in none mode.

### Main screen

- **Search bar:** the `> ` prompt becomes the search icon (in none mode it
  stays `> `).
- **Pane titles:** `Items (n)` gets the icon of the current sidebar view;
  `Details` gets the selected entry's kind icon. `Views` stays plain.
- **Sidebar:** each row is `icon label … count`, the count right-aligned and
  dimmed; the label is truncated first when the pane is narrow. Folders use
  the folder icon, `No folder` its own.
- **List rows:** `kind-icon Name badges  user-or-host`. Name bold; badges in
  the order favorite, reprompt, TOTP, only those that apply; the username or
  host dimmed. The old `★ ` mark goes. Truncation keeps working on the whole
  row's width; the name is cut before the badges if it has to be. The
  selected row's highlight style still wins over the per-span styles enough
  to stay readable (the dim span must not vanish on the cyan background).
- **Details:** each label is `icon label: ` in bold accent colour, the value
  plain. The TOTP line does the same.
- **Key bar:** a `Line` of spans, each key bold accent, its description dim.
  Same entries as today.
- **Status line:** `App::status` carries a kind, ok or err. Errors draw the
  error icon and red text; the rest draw the ok icon and plain text. The text
  still goes through `strip_unprintable`. Every current assignment picks its
  kind: an error is anything from a failed operation (`{e:#}`, "name is
  required", "no TOTP", "no web address", missing clipboard); confirmations
  ("synced", "copied …", "opened …") are ok. Builder sorts each of the ~25
  sites by that rule.

### Popups

- Form and generator: use `icon(name, mode)`; nothing else changes.
- Chooser: `Login` and `Secure note` rows take the kind icons from the map.
- Help popup: keys bold accent, descriptions plain.

## Constraints

- ratatui 0.30, no new dependencies.
- Draw code stays free of secret copies (existing "borrowed" comments).
- Existing `TestBackend` tests in `draw.rs` and `app.rs` that match on text
  (e.g. `★`, `Login (2)`, `> `) are updated, not deleted.
- MSRV 1.89.0.

## Tests

- Config: `tui_icons` round-trips, defaults to emoji, an unknown value in the
  file loads as emoji, `config set tui_icons bad` errors.
- Icon map: every name returns `""` in none mode; no emoji contains U+FE0F;
  every nerd glyph is one char.
- Draw (TestBackend): a list row in emoji mode shows kind icon, name and
  badges; in none mode no icon appears; an error status renders red with ❌;
  sidebar counts end at the pane's right edge.

## Docs

- README: `tui_icons` under *Configuration*; a sentence in *Terminal UI*.
- CHANGELOG: unreleased section.

## Left to the builder

- The exact nerd glyphs for the form labels, and verifying the suggested ones
  render in a Nerd Font.
- The shape of the status kind (enum or bool) and how call sites spell it.
- Where `TuiIcons` lives in `App` and how draw functions receive it.
