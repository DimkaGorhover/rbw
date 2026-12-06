# TUI icons and emphasis

Date: 2026-12-06. Status: approved.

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
- Status messages say whether they report success, a warning or a failure.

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
1. Status messages get a kind: ok ✅, warn ⚠ (yellow) for prompts, notices
   and partial success, err ❌ (red). (Widened from ok/err in spec review.)
1. Bold: item names in the list (the username/host after them dimmed),
   Details labels in bold accent colour, keys in the key bar and help popup in
   bold accent colour with plain descriptions, sidebar counts dimmed and
   right-aligned.
1. README and CHANGELOG updated; no ADR, nothing is backported.
1. `none` mode keeps plain-text markers: `*` for favorite, `> ` as the search
   prompt, `error: ` / `warning: ` prefixes on status. (Spec review.)
1. Setting or unsetting `tui_icons` does not stop the agent (does not lock
   the vault). (Spec review.)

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
  (anti-goal above), and so does a wrong-typed value (`3`, `null`).
  `rbw config set tui_icons <bad>` errors and leaves the file unchanged; it
  accepts the three values in lowercase only. The key is always written to
  the file, so `rbw config show` lists it. *Confirmed at the spec gate.*
  Lenient means a `deserialize_with` like `lenient_generator`, not a plain
  `#[serde(default)]` (which fails on `3` / `null`). On fallback `load_from`
  logs a warning, as it does for `lock_timeout == 0`; the next save of any
  key rewrites the bad value as `emoji` (accepted). Like `password_generator`
  (ADR 0007), older builds ignore the key, and their `rbw config set` drops
  it (accepted; one line in the README entry).
- Value parsing (`FromStr` on `TuiIcons`, lowercase only) and the unset
  default (`Default`) are pure, next to the stop-agent predicate; tests
  target those and `load_from` / `save_to` on a tempdir (as
  `test_save_generator_rereads_config` does). No test calls `config_set` /
  `config_unset`: they touch the real config file.
- `config_set` / `config_unset` in `src/bin/rbw/commands.rs` handle the key
  (unset resets to `emoji`) and return after `config.save()` without calling
  `stop_agent()` for this key: a running agent stays unlocked. The choice is
  a small pure predicate (key -> stops the agent) with a unit test: false for
  `tui_icons`, true for every other key.
- `tui::run` loads the mode once at start; a missing or unreadable config
  means `emoji`.

### Icon map

`icon(name, mode) -> &'static str` replaces today's `icon(label)`. The
returned string includes its trailing separator space; callers add none.

- Unknown names (fallback): blank, as wide as an icon plus its separator in
  that mode, so form values stay aligned: three spaces in emoji mode (emoji
  are two cells), two in nerd mode (PUA glyphs are one cell), `""` in none.
- The none-mode text markers of decision 7 are not icons: the callers that
  need them (search prompt, favorite badge, status) supply the text when the
  mode is `none`. `icon()` itself returns `""` for every name in none mode.

Names cover the existing form and generator labels plus:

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
| warn status | ⚠ (U+26A0, bare) | U+F071 warning |
| error status | ❌ | U+F00D times |
| Email | 📧 | U+F0E0 envelope |
| Phone | 📞 | U+F095 phone |
| Address / City / State / Postal code / Country | 🏠 | U+F015 home |
| Number / Security code / Brand / Expiry month / Expiry year / Cardholder name | 💳 | U+F09D credit_card |
| Public key / Private key / Fingerprint | 💻 | U+F120 terminal |
| Notes | 📝 | (same as form `Note`) |
| other fixed detail label (generic) | 🔹 | U+F111 circle |
| custom field (any vault-named field, and the fixed `Custom field`) | 🧩 | (same as form `Field type`) |

⚠ is used bare, without VS16: terminals then agree it is one cell (text
presentation), with the yellow colour carrying the emphasis. Only the status
line uses it, so its narrower width aligns with nothing.

Existing form labels keep their emoji; the builder picks nf-fa glyphs for
them. Nerd glyphs come from the Font Awesome range (U+F000–U+F2E0), which kept
its codepoints between Nerd Fonts v2 and v3 (the Material Design range moved).
Each must be one codepoint.

### Main screen

- **Search bar:** the `> ` prompt becomes the search icon; `> ` in none mode.
- **Pane titles:** `Items (n)` gets the icon of the current sidebar view;
  `Details` gets the selected entry's kind icon, and stays plain when nothing
  is selected. The `rbw` search pane, `Views` and the popup titles stay plain:
  decision 3's "pane titles" is read as the panes whose content changes
  (Items, Details). *Confirmed at the spec gate.* Sidebar and `Items` title
  icons are chosen from `sidebar::View`, never from the label string (a
  folder named "Login" gets the folder icon).
- **Sidebar:** each row is `icon label … count`, the count right-aligned and
  dimmed, without the parentheses of today's `label (n)`; the label is
  truncated first when the pane is narrow, the count is kept whole. Folders use
  the folder icon, `No folder` its own. The selected row is styled today with
  `ListItem::style(row_style(..))` (draw.rs ~196); the dim count span must not
  override the selected row's black-on-cyan foreground: on the selected row
  the count takes the row's style.
- **List rows:** `kind-icon Name badges  user-or-host`. Name bold; badges in
  the order favorite, reprompt, TOTP, only those that apply; the username or
  host dimmed. The old `★ ` mark is replaced by the favorite badge (`* ` in
  none mode; reprompt and TOTP badges have no none-mode text). Truncation
  keeps working on the whole row's width. Drop order: the username/host
  (with its two-space separator) is truncated with `…` first, and dropped
  whole when fewer than 2 cells of it would show (the `…` counts as a cell);
  then the name is truncated
  with `…`; the icon and badges stay. In the sidebar the label and count keep
  at least one space between them. An empty username counts as none, so the
  first URI's host shows instead (added in final review). On the selected row the dim span takes the highlight
  style, so it never vanishes on the cyan background.
- **Details:** each label is `icon label: ` in bold accent colour, the value
  plain. The TOTP line does the same. Labels come from `feed.rs`: fixed
  labels (`Label::Fixed`) look up the table above, with the generic icon for
  any fixed label not listed. A custom field's label is decrypted vault text
  (`Label::Encrypted`) and never goes through the name lookup (a field named
  "Length" must not get the generator's icon): it always gets the custom
  field icon. `feed::Field` today has only `label: String`, so it gains a
  marker telling a fixed label from a vault-named one (builder's choice of
  shape). `Name` and `Folder`, built outside `Label` in `feed::details`, are
  marked fixed (🔖, 📁). The pane's first line (the entry name in bold) stays
  as is.
- **Key bar:** a `Line` of spans, each key bold accent, its description plain
  (decision 5). Same entries as today. The whole bar is no longer dimmed.
- **Status line:** `App::status` carries a kind: ok, warn or err. ok draws the
  ok icon and plain text; warn the warn icon and yellow text; err the error
  icon and red text. In none mode warn and err are prefixed `warning: ` and
  `error: `. The text still goes through `strip_unprintable` and the
  `\n`/`\t` replacement first; the icon or prefix is added after, outside
  the vault-derived text.
  `FormAction::Status` (form.rs:12) and `GenAction::Status` (generator.rs:9)
  carry the kind too; app.rs passes it through. Classification of every
  current message:
  - ok: "synced", "copied …", "copied TOTP code", "opened …", "created".
  - warn: "discard? Esc again", "quit and discard? Ctrl+C again", "vault
    locked: new item discarded", "vault locked: secrets hidden", "folders:
    offline list", "created; sync failed: …", "created; reload failed: …",
    "created; <warning>", any status with a `created.warning` appended,
    "save failed, but {name} was created: …", "generator settings not
    saved: …" (the password is still applied), "generator settings not
    loaded: …" (the generator opens with defaults).
  - err: every `{e:#}` failure (`fail()`), "name is required", "no TOTP", "no
    web address", the missing-value messages of copy, `NO_CLIPBOARD`,
    "at least one character set is
    required", "vault locked: new item discarded: {e}", "save failed; {name}
    was not created …", "save failed and sync failed: …".
  - "no TOTP", "no web address" and the copy missing-value messages are err:
    the action the user asked for did not happen.
  - Any message the builder finds that is not listed: a failed action is
    err, a prompt or partial success is warn, a confirmation is ok.

"Dim" everywhere in this spec means `fg(DIM)` (DarkGray), as today's key bar
and footers. The "takes the row style" rule for dim spans on a selected row
covers both selected variants: focused (black on cyan) and unfocused
(`REVERSED`, where a DarkGray fg would become a DarkGray background).

### Truncation

Today's `truncate()` (draw.rs:21) can overrun by one cell when the last kept
char is two cells wide (it budgets 2 for every char, then adds `…`); ratatui
then drops the row's last grapheme, which in the new layouts would be a
count digit or a badge. It is fixed to budget each char's own width, so the
result never exceeds `width`. Floor: when even icon plus count (sidebar) or
icon plus badges (list) do not fit, the fixed parts are cut from the right
like any text, never panicking; at 1x1 and 30x8
(`test_draw_tiny_and_empty`) nothing panics.

### Popups

- Form and generator: use `icon(name, mode)`; nothing else changes.
- Chooser: `Login` and `Secure note` rows take the kind icons from the map.
- Help popup: unchanged; keys are already bold accent with plain
  descriptions (draw.rs ~651). Only the mode-dependent icons, if any, apply.
- Popup footers (`footer()`, chooser/form/generator key hints) stay dim:
  they are secondary to the popup's rows. *My call.*

## Constraints

- ratatui 0.30, no new dependencies.
- Draw code stays free of secret copies (existing "borrowed" comments).
- Existing tests that break are updated, not deleted. Known: the ~35
  `app.status` / `app.status.as_deref()` assertions in app.rs tests and the
  `GenAction::Status` assertion in generator.rs tests, `FormAction::Status`
  at form.rs:719, `app.status` at mod.rs:486 (they gain the kind), every
  `feed::Field { label, value }` literal in tests once `Field` gains its
  marker (draw.rs, feed.rs, app.rs), and draw.rs tests whose rendered rows
  gain icons.
- MSRV 1.89.0.

## Tests

- Config: `tui_icons` round-trips, defaults to emoji, an unknown value in the
  file loads as emoji, and so do `3` and `null`, with `email` surviving the
  load (as `test_bad_generator_key_loads`); a default `Config` serializes with
  `tui_icons` present; `"bad".parse::<TuiIcons>()` errors and `"Nerd"` too;
  `TuiIcons::default()` is emoji; the stop-agent predicate is false for
  `tui_icons` and true for every other key. The `tui::run` fallback to emoji
  on a missing config is checked where the mode is loaded (a helper taking
  `Result<Config>`).
- Icon map: the names live in one `const` table that both the lookup and the
  test iterate; every name returns `""` in none mode; the fallback width is 3 /
  2 / 0 cells per mode; no emoji contains U+FE0F; every nerd glyph is one char.
- Draw (TestBackend), asserting on buffer cell columns as
  `test_form_note_indent_and_rules` does, not on the joined `rows()` string
  (two-cell emoji break it):
  - a list row in emoji mode shows kind icon, bold name, badges, dim user;
  - in none mode a favorite row shows `* ` and no icon;
  - an err status renders red with ❌; a warn status yellow; none mode
    prefixes `error: `;
  - sidebar counts end at the pane's right edge;
  - Details: a fixed label shows its icon in bold accent, a custom field
    named "Length" shows the custom field icon;
  - search bar shows the search icon, `> ` in none mode;
  - `Items` title carries the view icon; `Details` the kind icon, plain when
    nothing is selected; a folder named `Login` gets the folder icon;
  - key bar keys are bold accent, descriptions not dim;
  - on the selected sidebar and list row, focused and unfocused, the count and
    the user/host take the row style;
  - chooser rows in emoji and none mode;
  - one nerd-mode draw (a list row);
  - truncation at 80x24 with a wide-char (CJK/emoji) folder name and a
    wide-char item name carrying all three badges: count digits and badges
    intact, row never wider than the pane; at 30x8 the panes are too narrow
    for the fixed parts (floor rule), so only the borders are checked;
  - `truncate()` unit test: never exceeds `width` with two-cell chars.
- Status classification: the app.rs tests that assert a status also assert
  its kind.

## Docs

- README: `tui_icons` under *Configuration* (values, default, that Nerd Font
  mode needs a Nerd Font, that it does not lock the vault); a sentence in
  *Terminal UI*.
- ADR 0007: one line in its record noting the icon modes and the
  `tui_icons` key (no new ADR, decision 6).
- CHANGELOG: unreleased section, through the `devkit:changelog-generator`
  skill (AGENTS.local.md).

## Left to the builder

- The exact nerd glyphs for the form labels, and verifying the suggested ones
  are in the Font Awesome range.
- The shape of the status kind and how call sites spell it.
- The shape of the fixed/vault-named marker on `feed::Field`.
- Where `TuiIcons` lives in `App` and how draw functions receive it.
