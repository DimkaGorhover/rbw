use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Clear, List, ListItem, ListState, Paragraph,
    Wrap,
};

use super::app::{App, Focus, Hits, Popup, StatusKind};
use super::feed::{FieldValue, Kind, ListEntry};
use super::icons;
use super::query::host;
use super::sidebar;
use rbw::config::{TuiIcons, TuiSort};

const ACCENT: Color = Color::Cyan;
const DIM: Color = Color::DarkGray;
pub(super) const MASK: &str = "••••••";

fn unicode_width(s: &str) -> usize {
    Span::raw(s).width()
}

// measured per char: drawing makes no copy of a revealed secret
fn char_width(c: char) -> usize {
    unicode_width(c.encode_utf8(&mut [0u8; 4]))
}

fn text_width(s: &str) -> usize {
    s.chars().map(char_width).sum()
}

// `s` without its first chars covering at least `cells` cells, and the
// cells dropped
fn skip_cells(s: &str, cells: usize) -> (&str, usize) {
    let mut dropped = 0;
    for (i, c) in s.char_indices() {
        if dropped >= cells {
            return (&s[i..], dropped);
        }
        dropped += char_width(c);
    }
    ("", dropped)
}

// `text` split at '\n' and broken at `width` cells (an empty line still
// takes one char), and the line and column of char `cursor`, kept on the
// line's last cell
fn char_wrap(
    text: &str,
    width: usize,
    cursor: Option<usize>,
) -> (Vec<&str>, Option<(usize, usize)>) {
    let width = width.max(1);
    let (mut lines, mut at, mut n) = (Vec::new(), None, 0);
    for seg in text.split('\n') {
        let (mut start, mut used) = (0, 0);
        for (i, c) in seg.char_indices() {
            let w = char_width(c);
            if used + w > width && i > start {
                lines.push(&seg[start..i]);
                (start, used) = (i, 0);
            }
            if cursor == Some(n) {
                at = Some((lines.len(), used.min(width - 1)));
            }
            used += w;
            n += 1;
        }
        if cursor == Some(n) {
            at = Some((lines.len(), used.min(width - 1)));
        }
        lines.push(&seg[start..]);
        // the '\n'
        n += 1;
    }
    (lines, at)
}

fn truncate(s: &str, width: usize) -> String {
    if unicode_width(s) <= width {
        return s.to_string();
    }
    if width == 0 {
        return String::new();
    }
    // measure each prefix slice: VS16 and ZWJ sequences change the width
    // (no per-char allocation; stops at the first prefix that overflows)
    let end = s
        .char_indices()
        .map(|(i, c)| i + c.len_utf8())
        .take_while(|&e| unicode_width(&s[..e]) < width)
        .last()
        .unwrap_or(0);
    format!("{}…", &s[..end])
}

/// The list offset that keeps `selected` inside the `height` visible rows
/// of `len`, starting from the previous offset `prev_off`.
fn list_window(
    selected: Option<usize>,
    prev_off: usize,
    height: usize,
    len: usize,
) -> usize {
    if height == 0 {
        return prev_off.min(len);
    }
    let mut off = prev_off;
    if let Some(sel) = selected {
        off = off.min(sel).max((sel + 1).saturating_sub(height));
    }
    off.min(len.saturating_sub(height))
}

fn pane(focused: bool, title: &str) -> Block<'_> {
    let border = if focused { ACCENT } else { DIM };
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(border))
        .title(Span::styled(format!(" {title} "), Style::new().bold()))
}

// the focused row of a popup: no background, which some themes make
// unreadable
fn focus_style(focused: bool) -> Style {
    if focused {
        Style::new().bold().underlined()
    } else {
        Style::new()
    }
}

fn marker(focused: bool) -> Span<'static> {
    if focused {
        Span::styled("▶ ", Style::new().fg(ACCENT).bold())
    } else {
        Span::raw("  ")
    }
}

// the form's groups, split by a rule: the item, its URIs, the folder, the
// note, the custom fields
fn group(label: &str) -> u8 {
    match label {
        "URI" | "Match" | "add URI" => 1,
        "Folder" => 2,
        "Note" => 3,
        "Field type" | "Field name" | "Field value" | "add field" => 4,
        _ => 0,
    }
}

fn row_style(selected: bool, focused: bool) -> Style {
    match (selected, focused) {
        (true, true) => Style::new().fg(Color::Black).bg(ACCENT),
        (true, false) => Style::new().add_modifier(Modifier::REVERSED),
        _ => Style::new(),
    }
}

pub fn draw(f: &mut ratatui::Frame, app: &App) {
    let [top, body, keys, status] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(0),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(f.area());
    let [side, list, details] = Layout::horizontal([
        Constraint::Percentage(20),
        Constraint::Min(12),
        Constraint::Percentage(40),
    ])
    .areas(body);

    *app.hits.borrow_mut() = Hits::default();
    let prompt = match icons::icon("search", app.icons) {
        "" => "> ",
        icon => icon,
    };
    let block = pane(app.focus == Focus::Search, "rbw");
    let inner = block.inner(top);
    let mut cur = app.query_cursor;
    super::edit::clamp(&app.query, &mut cur);
    let (mut prompt, mut query) = (prompt, app.query.as_str());
    let width = usize::from(inner.width);
    let col = unicode_width(prompt) + text_width(&query[..cur]);
    if width > 0 && col >= width {
        // scroll left until the cursor cell fits
        let (p, dropped) = skip_cells(prompt, col + 1 - width);
        let (q, _) =
            skip_cells(query, (col + 1 - width).saturating_sub(dropped));
        cur -= query.len() - q.len();
        (prompt, query) = (p, q);
    }
    let col = unicode_width(prompt) + text_width(&query[..cur]);
    let search_cursor = (col < width && inner.height > 0).then(|| Position {
        x: inner.x + u16::try_from(col).unwrap_or(u16::MAX),
        y: inner.y,
    });
    let search = Line::from(vec![
        Span::styled(prompt, Style::new().fg(ACCENT).bold()),
        Span::raw(query),
    ]);
    {
        let mut h = app.hits.borrow_mut();
        h.search = inner;
        h.search_area = top;
    }
    f.render_widget(Paragraph::new(search).block(block), top);
    draw_sidebar(f, side, app);
    draw_list(f, list, app);
    draw_details(f, details, app);
    f.render_widget(Paragraph::new(key_bar(app.clipboard, app.sort)), keys);
    if let Some((kind, s)) = &app.status {
        let s =
            crate::commands::strip_unprintable(s).replace(['\n', '\t'], " ");
        let (name, prefix, color) = match kind {
            StatusKind::Ok => ("ok", "", None),
            StatusKind::Warn => ("warn", "warning: ", Some(Color::Yellow)),
            StatusKind::Err => ("err", "error: ", Some(Color::Red)),
        };
        let icon = icons::icon(name, app.icons);
        // none mode has no glyph: a prefix says what the icon would have
        let lead = if icon.is_empty() { prefix } else { icon };
        let line = format!("{lead}{s}");
        let style = color.map_or_else(Style::new, |c| Style::new().fg(c));
        f.render_widget(Paragraph::new(line).style(style), status);
    }
    // the topmost popup's rows take the clicks, and it alone shows a cursor
    let mut cursor = None;
    let rows = match &app.popup {
        Some(Popup::Chooser { selected, .. }) => {
            Some(draw_chooser(f, f.area(), *selected, app.icons))
        }
        Some(Popup::Form {
            form, generator, ..
        }) => {
            let (rows, at) = draw_form(f, f.area(), form, app.icons);
            Some(generator.as_ref().map_or_else(
                || {
                    cursor = at;
                    rows
                },
                |g| draw_generator(f, f.area(), g, app.icons),
            ))
        }
        None => {
            cursor = search_cursor;
            None
        }
    };
    if let Some((area, rows)) = rows {
        let mut h = app.hits.borrow_mut();
        h.popup_area = area;
        h.popup = rows;
    }
    if app.help {
        draw_help(f, f.area(), app.clipboard);
    } else if let Some(at) = cursor {
        f.set_cursor_position(at);
    }
}

fn draw_sidebar(f: &mut ratatui::Frame, area: Rect, app: &App) {
    let focused = app.focus == Focus::Sidebar;
    let views = sidebar::views(&app.entries);
    let width = usize::from(area.width.saturating_sub(2));
    let items: Vec<ListItem> = views
        .iter()
        .map(|(v, label, n)| {
            let selected = *v == app.view;
            let icon = icons::view_icon(v, app.icons);
            let count = n.to_string();
            // the label gives way first; the count stays whole
            let fixed = unicode_width(icon) + 1 + count.len();
            let label = truncate(label, width.saturating_sub(fixed));
            let pad = width
                .saturating_sub(fixed - 1 + unicode_width(&label))
                .max(1);
            ListItem::new(Line::from(vec![
                Span::raw(icon),
                Span::raw(label),
                Span::raw(" ".repeat(pad)),
                Span::styled(count, dim_unless(selected)),
            ]))
            .style(row_style(selected, focused))
        })
        .collect();
    let block = pane(focused, "Views");
    {
        let mut h = app.hits.borrow_mut();
        h.sidebar = block.inner(area);
        h.sidebar_area = area;
    }
    let inner = block.inner(area);
    let off = app
        .sidebar_offset
        .get()
        .min(items.len().saturating_sub(usize::from(inner.height)));
    let mut state = ListState::default()
        .with_offset(off)
        .with_selected(views.iter().position(|(v, _, _)| *v == app.view));
    f.render_stateful_widget(List::new(items).block(block), area, &mut state);
    app.sidebar_offset.set(state.offset());
}

// on a selected row a dim span takes the row style: DarkGray would vanish
// on the highlight
fn dim_unless(selected: bool) -> Style {
    if selected {
        Style::new()
    } else {
        Style::new().fg(DIM)
    }
}

fn entry_line(
    e: &ListEntry,
    width: usize,
    mode: TuiIcons,
    selected: bool,
) -> Line<'static> {
    let icon = icons::kind_icon(e.kind, mode);
    let favorite = match icons::icon("Favorites", mode) {
        "" => "* ",
        icon => icon,
    };
    let badges: String = [
        (e.favorite, favorite),
        (e.reprompt, icons::icon("reprompt", mode)),
        (e.has_totp, icons::icon("TOTP", mode)),
    ]
    .iter()
    .filter(|b| b.0)
    .map(|b| b.1)
    .collect();
    // glyphs carry a trailing space; the user column brings its own two
    let badges = if badges.is_empty() {
        badges
    } else {
        format!(" {}", badges.trim_end())
    };
    // icon and badges stay; the user or host gives way first, then the name
    let room =
        width.saturating_sub(unicode_width(icon) + unicode_width(&badges));
    let sub = e
        .user
        .clone()
        .filter(|s| !s.is_empty())
        .or_else(|| e.uris.first().map(|u| host(u)))
        .and_then(|s| {
            let fit = room.saturating_sub(unicode_width(&e.name) + 2);
            // dropped whole when fewer than 2 cells of it would show
            (fit >= unicode_width(&s).min(2))
                .then(|| format!("  {}", truncate(&s, fit)))
        })
        .unwrap_or_default();
    let name = truncate(&e.name, room.saturating_sub(unicode_width(&sub)));
    Line::from(vec![
        Span::raw(icon),
        Span::styled(name, Style::new().bold()),
        Span::raw(badges),
        Span::styled(sub, dim_unless(selected)),
    ])
}

fn draw_list(f: &mut ratatui::Frame, area: Rect, app: &App) {
    let focused = app.focus == Focus::List;
    let title = format!(
        "{}Items ({}) · {}",
        icons::view_icon(&app.view, app.icons),
        app.visible.len(),
        sort_label(app.sort)
    );
    let block = pane(focused, &title);
    let inner = block.inner(area);
    {
        let mut h = app.hits.borrow_mut();
        h.list = inner;
        h.list_area = area;
    }
    if app.visible.is_empty() {
        let msg = if app.entries.is_empty() {
            "No items"
        } else {
            "No matches"
        };
        f.render_widget(
            Paragraph::new(msg).style(Style::new().fg(DIM)).block(block),
            area,
        );
        return;
    }
    let width = usize::from(area.width.saturating_sub(2));
    // build only the rows on screen; ratatui sees a window at offset 0
    let height = usize::from(inner.height);
    let off = list_window(
        Some(app.selected),
        app.list_offset.get(),
        height,
        app.visible.len(),
    );
    let items: Vec<ListItem> = app
        .visible
        .iter()
        .enumerate()
        .skip(off)
        .take(height)
        .map(|(j, &i)| {
            ListItem::new(entry_line(
                &app.entries[i],
                width,
                app.icons,
                j == app.selected,
            ))
        })
        .collect();
    let mut state = ListState::default()
        .with_selected(Some(app.selected.saturating_sub(off)));
    f.render_stateful_widget(
        List::new(items)
            .block(block)
            .highlight_style(row_style(true, focused)),
        area,
        &mut state,
    );
    app.list_offset.set(off);
}

fn draw_details(f: &mut ratatui::Frame, area: Rect, app: &App) {
    let focused = app.focus == Focus::Details;
    let entry = app
        .visible
        .get(app.selected)
        .and_then(|&i| app.entries.get(i));
    let title = entry.map_or_else(
        || "Details".to_string(),
        |e| format!("{}Details", icons::kind_icon(e.kind, app.icons)),
    );
    let block = pane(focused, &title);
    let inner = block.inner(area);
    {
        let mut h = app.hits.borrow_mut();
        h.details = inner;
        h.details_area = area;
    }
    let Some(entry) = entry else {
        f.render_widget(
            Paragraph::new("Nothing selected")
                .style(Style::new().fg(DIM))
                .block(block),
            area,
        );
        return;
    };
    let mut lines = vec![Line::from(Span::styled(
        entry.name.as_str(),
        Style::new().bold(),
    ))];
    // the cursor field's first and past-the-end line; the last field's
    // takes in the TOTP row
    let mut cursor = None;
    // each field's first and past-the-end line
    let mut spans = Vec::with_capacity(app.details.len());
    let mut secret = 0;
    for (i, field) in app.details.iter().enumerate() {
        // borrowed: drawing makes no copy of a revealed secret
        let text = match &field.value {
            FieldValue::Plain(s) => s.as_str(),
            FieldValue::Secret(_) => {
                let n = secret;
                secret += 1;
                app.revealed
                    .as_ref()
                    .and_then(|r| r.get(n))
                    .map_or(MASK, |s| s.as_str())
            }
        };
        let style = row_style(focused && i == app.field_cursor, true);
        let first = lines.len();
        let mut value = text.split('\n');
        // a custom field's name is vault text, never an icon name
        let icon = if field.custom {
            icons::icon("custom field", app.icons)
        } else {
            icons::lookup(&field.label, app.icons)
                .unwrap_or_else(|| icons::icon("field", app.icons))
        };
        lines.push(Line::from(vec![
            Span::styled(
                format!("{icon}{}: ", field.label),
                Style::new().fg(ACCENT).bold(),
            ),
            Span::styled(value.next().unwrap_or(""), style),
        ]));
        for rest in value {
            lines.push(Line::from(Span::styled(rest, style)));
        }
        spans.push((first, lines.len()));
        if i == app.field_cursor {
            cursor = Some((first, lines.len()));
        }
    }
    if entry.kind == Kind::Login && entry.has_totp {
        let code = match &app.totp {
            Some((code, remaining, at)) => format!(
                "{code} ({}s)",
                at.elapsed()
                    .map_or(0, |e| remaining.saturating_sub(e.as_secs()))
            ),
            None => MASK.to_string(),
        };
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}TOTP: ", icons::icon("TOTP", app.icons)),
                Style::new().fg(ACCENT).bold(),
            ),
            Span::raw(code),
        ]));
        if app.field_cursor + 1 == app.details.len() {
            cursor = cursor.map(|(first, _)| (first, lines.len()));
        }
    }
    let totals = row_totals(&lines, Some(area.width.saturating_sub(2)));
    let height = usize::from(area.height.saturating_sub(2));
    let top = details_top(app, &totals, cursor, height);
    app.hits.borrow_mut().fields = row_hits(&totals, &spans, top, inner);
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((top, 0))
            .block(block),
        area,
    );
}

// (first screen row, rows on screen, index into `spans`) of each span of
// lines (first line, past-the-end line) shown in `inner` scrolled by `top`;
// `totals` is from `row_totals`
fn row_hits(
    totals: &[usize],
    spans: &[(usize, usize)],
    top: u16,
    inner: Rect,
) -> Vec<(u16, u16, usize)> {
    let (top, height) = (usize::from(top), usize::from(inner.height));
    let mut hits = Vec::new();
    for (i, &(first, last)) in spans.iter().enumerate() {
        let start = totals[first].max(top);
        let end = totals[last].min(top + height);
        if end > start {
            // both are within `inner.height` of `top`, so fit a u16
            let at = u16::try_from(start - top).unwrap_or(u16::MAX);
            let n = u16::try_from(end - start).unwrap_or(u16::MAX);
            hits.push((inner.y + at, n, i));
        }
    }
    hits
}

// rows the first `i` of `lines` take, at `[i]`, once wrapped to `width`;
// without one, each line is a row
fn row_totals(lines: &[Line], width: Option<u16>) -> Vec<usize> {
    let mut totals = Vec::with_capacity(lines.len() + 1);
    totals.push(0);
    for (i, line) in lines.iter().enumerate() {
        let rows = width.map_or(1, |w| {
            Paragraph::new(line.clone())
                .wrap(Wrap { trim: false })
                .line_count(w)
        });
        totals.push(totals[i] + rows);
    }
    totals
}

// the first row to show: just enough to show the cursor field's end, or
// for a field taller than the pane its start plus `app.details_scroll`
fn details_top(
    app: &App,
    totals: &[usize],
    cursor: Option<(usize, usize)>,
    height: usize,
) -> u16 {
    let top = cursor.map_or(0, |(first, last)| {
        let (start, end) = (totals[first], totals[last]);
        let fit = end.saturating_sub(height);
        let scroll = usize::from(app.details_scroll.get())
            .min(fit.saturating_sub(start));
        app.details_scroll
            .set(u16::try_from(scroll).unwrap_or(u16::MAX));
        fit.min(start) + scroll
    });
    let top = top.min(totals[totals.len() - 1].saturating_sub(height));
    u16::try_from(top).unwrap_or(u16::MAX)
}

fn sort_label(mode: TuiSort) -> &'static str {
    match mode {
        TuiSort::Name => "A–Z",
        TuiSort::Usage => "Used",
        TuiSort::Modified => "Modified",
    }
}

fn sort_key(mode: TuiSort) -> &'static str {
    match mode {
        TuiSort::Name => "F3 A–Z",
        TuiSort::Usage => "F3 used",
        TuiSort::Modified => "F3 modified",
    }
}

fn key_bar(clipboard: bool, sort: TuiSort) -> Line<'static> {
    let mut keys = vec!["Tab focus", "↑↓ move"];
    if clipboard {
        keys.extend(["Enter copy", "^P pass", "^Y user", "^T totp"]);
    }
    keys.extend([
        "^R reveal",
        "^O open",
        "^N new",
        "^S sync",
        "^L lock",
        "F1 help",
        "Esc quit",
        sort_key(sort),
    ]);
    let mut spans = Vec::new();
    for (i, k) in keys.into_iter().enumerate() {
        if i > 0 {
            spans.push(Span::raw("  "));
        }
        let (key, desc) = k.split_once(' ').unwrap_or((k, ""));
        spans.push(Span::styled(key, Style::new().bold().fg(ACCENT)));
        spans.push(Span::raw(format!(" {desc}")));
    }
    Line::from(spans)
}

// a centred, cleared, bordered popup clipped to the frame (the status row
// stays visible); returns the area inside the border above a footer of
// `keys_h` rows, and the footer
fn popup(
    f: &mut ratatui::Frame,
    area: Rect,
    (w, h): (u16, u16),
    keys_h: u16,
    title: &str,
) -> [Rect; 2] {
    let area = Rect {
        height: area.height.saturating_sub(1),
        ..area
    };
    let (w, h) = (w.min(area.width), h.min(area.height));
    let rect = Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + (area.height - h) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, rect);
    let block = pane(true, title);
    let inner = block.inner(rect);
    f.render_widget(block, rect);
    Layout::vertical([Constraint::Min(0), Constraint::Length(keys_h)])
        .areas(inner)
}

fn footer(f: &mut ratatui::Frame, area: Rect, keys: &str) {
    f.render_widget(Paragraph::new(keys).style(Style::new().fg(DIM)), area);
}

// each draw_* popup returns its body and the screen rows of its choices
type PopupRows = (Rect, Vec<(u16, u16, usize)>);

fn draw_chooser(
    f: &mut ratatui::Frame,
    area: Rect,
    selected: usize,
    mode: TuiIcons,
) -> PopupRows {
    let [body, keys] = popup(f, area, (36, 6), 1, "New item");
    let items = [(Kind::Login, "Login"), (Kind::Note, "Secure note")].map(
        |(k, l)| ListItem::new(format!("{}{l}", icons::kind_icon(k, mode))),
    );
    let mut state = ListState::default().with_selected(Some(selected));
    f.render_stateful_widget(
        List::new(items)
            .highlight_symbol(marker(true))
            .highlight_spacing(ratatui::widgets::HighlightSpacing::Always)
            .highlight_style(focus_style(true)),
        body,
        &mut state,
    );
    footer(f, keys, "↑↓ move  Enter select  Esc close");
    let rows = (0..2u16)
        .filter(|&i| i < body.height)
        .map(|i| (body.y + i, 1, usize::from(i)))
        .collect();
    (body, rows)
}

// the first row to show so that the end of line `focus` is visible
fn scroll_to(totals: &[usize], focus: usize, body: Rect) -> u16 {
    let end = totals[(focus + 1).min(totals.len() - 1)];
    u16::try_from(end.saturating_sub(usize::from(body.height)))
        .unwrap_or(u16::MAX)
}

fn draw_form(
    f: &mut ratatui::Frame,
    area: Rect,
    form: &super::form::Form,
    mode: TuiIcons,
) -> (PopupRows, Option<Position>) {
    let title = match (form.is_edit(), form.kind()) {
        (false, crate::draft::DraftKind::Login) => "New login",
        (false, crate::draft::DraftKind::SecureNote) => "New secure note",
        (true, crate::draft::DraftKind::Login) => "Edit login",
        (true, crate::draft::DraftKind::SecureNote) => "Edit secure note",
    };
    let [body, keys] = popup(f, area, (72, 26), 2, title);
    let form_lines = form.lines();
    let mut lines = Vec::new();
    let mut focus = 0;
    // the cursor's line and column
    let mut cursor = None;
    let mut spans = Vec::new();
    let width = usize::from(body.width);
    let rule = Line::styled(
        "─".repeat(usize::from(body.width)),
        Style::new().fg(DIM),
    );
    for (i, line) in form_lines.iter().enumerate() {
        let label = line.label.as_str();
        if i > 0 {
            let prev = form_lines[i - 1].label.as_str();
            if group(prev) != group(label) {
                lines.push(rule.clone());
            } else if matches!(label, "URI" | "Field type") {
                // one URI or custom field from the next
                lines.push(Line::default());
            }
        }
        let style = focus_style(line.focused);
        let lead = marker(line.focused);
        let label = Span::styled(
            format!("{}{label}: ", icons::icon(label, mode)),
            Style::new().fg(ACCENT),
        );
        let prefix = lead.width() + label.width();
        // borrowed: drawing makes no copy of a revealed secret
        let (value, at) =
            char_wrap(&line.value, width.saturating_sub(prefix), line.cursor);
        let mut value = value.into_iter();
        // further lines start under the first, and always fit the body
        let indent = prefix.min(width.saturating_sub(1));
        let first = lines.len();
        lines.push(Line::from(vec![
            lead,
            label,
            Span::styled(value.next().unwrap_or(""), style),
        ]));
        for rest in value {
            lines.push(Line::from(vec![
                Span::raw(" ".repeat(indent)),
                Span::styled(rest, style),
            ]));
        }
        spans.push((first, lines.len()));
        if let Some((l, c)) = at {
            cursor =
                Some((first + l, c + if l == 0 { prefix } else { indent }));
        }
        if line.focused {
            focus = lines.len() - 1;
        }
    }
    // pre-broken: one line a row; show the focused row's end, or its
    // cursor line
    let height = usize::from(body.height);
    let top = (focus + 1).saturating_sub(height);
    let top = cursor.map_or(top, |(l, _)| top.min(l));
    let at = cursor.filter(|&(l, c)| l - top < height && c < width).map(
        |(l, c)| Position {
            // both fit the body, so a u16
            x: body.x + u16::try_from(c).unwrap_or(u16::MAX),
            y: body.y + u16::try_from(l - top).unwrap_or(u16::MAX),
        },
    );
    let top = u16::try_from(top).unwrap_or(u16::MAX);
    let rows = row_hits(&row_totals(&lines, None), &spans, top, body);
    f.render_widget(Paragraph::new(lines).scroll((top, 0)), body);
    footer(
        f,
        keys,
        "Tab ↑↓ move  ←→ change  ⏎ add/newline  Spc toggle\n^D del  ^G gen  ^R reveal  ^S save  Esc close",
    );
    ((body, rows), at)
}

fn draw_generator(
    f: &mut ratatui::Frame,
    area: Rect,
    g: &super::generator::Generator,
    mode: TuiIcons,
) -> PopupRows {
    let [body, keys] = popup(f, area, (48, 16), 2, "Generate password");
    let rows = g.rows();
    let mut lines: Vec<Line> = rows
        .iter()
        .map(|(label, value, focused)| {
            Line::from(vec![
                marker(*focused),
                Span::styled(
                    format!("{}{label}: ", icons::icon(label, mode)),
                    Style::new().fg(ACCENT),
                ),
                Span::styled(value.as_str(), focus_style(*focused)),
            ])
        })
        .collect();
    let focus = rows.iter().position(|r| r.2).unwrap_or(0);
    let hidden = super::form::stars(&g.preview);
    let stars = if g.reveal {
        g.preview.as_str()
    } else {
        hidden.as_str()
    };
    lines.push(Line::default());
    lines.push(Line::from(vec![
        Span::raw("  "),
        Span::styled(
            format!("{}Preview: ", icons::icon("Preview", mode)),
            Style::new().fg(ACCENT),
        ),
        Span::raw(stars),
    ]));
    let totals = row_totals(&lines, Some(body.width));
    let top = scroll_to(&totals, focus, body);
    let spans: Vec<_> = (0..rows.len()).map(|i| (i, i + 1)).collect();
    let hits = row_hits(&totals, &spans, top, body);
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((top, 0)),
        body,
    );
    footer(
        f,
        keys,
        "↑↓ move  ←→ change  Spc toggle  PgUp/PgDn ±10\n^G again  ^R reveal  Enter use  Esc back",
    );
    (body, hits)
}

fn draw_help(f: &mut ratatui::Frame, area: Rect, clipboard: bool) {
    let mut rows = vec![
        ("type", "filter the list"),
        ("←→ M-←→ ^A ^E", "move: char, word, line (M = Alt or Ctrl)"),
        ("⌫ M-⌫ ^W ^U", "delete back: char, word, line"),
        ("Del M-Del ^K", "delete forward: char, word, line"),
        ("↑ ↓ Home End", "move"),
        ("PgUp PgDn", "move a page; scroll the details"),
        ("Tab  ⇧Tab", "next, previous pane"),
    ];
    if clipboard {
        rows.extend([
            ("Enter", "copy the field (the password in the list)"),
            ("^P  ^Y  ^T", "copy password, username, totp code"),
        ]);
    }
    rows.push((
        "mouse",
        if clipboard {
            "click: pick; double click: copy; wheel: move"
        } else {
            "click: pick; wheel: move"
        },
    ));
    rows.push(("", "Shift+drag selects text"));
    rows.extend([
        ("^R", "show or hide secrets"),
        ("^O", "open the web address"),
        ("^N", "new item"),
        ("F2", "edit the selected item (login, secure note)"),
        ("F3", "sort: name, usage, last modified"),
        ("^S", "sync"),
        ("^L", "lock and quit"),
        ("F1", "close this help"),
        ("Esc", "clear the filter, then quit"),
        ("^C", "quit; asks first only for an unsaved form"),
    ]);
    let lines: Vec<Line> = rows
        .iter()
        .map(|(k, v)| {
            Line::from(vec![
                Span::styled(
                    format!("{k:>14}  "),
                    Style::new().fg(ACCENT).bold(),
                ),
                Span::raw(*v),
            ])
        })
        .collect();
    let h = u16::try_from(lines.len() + 2).unwrap_or(u16::MAX);
    let w = area.width.min(64);
    let popup = Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + area.height.saturating_sub(h) / 2,
        width: w,
        height: h.min(area.height),
    };
    f.render_widget(Clear, popup);
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(pane(true, "Help")),
        popup,
    );
}

#[cfg(test)]
mod tests {
    use super::super::app::test_support::{app_with, login};
    use super::super::feed::Field;
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::buffer::Cell;
    use ratatui::Terminal;
    use zeroize::Zeroizing;

    #[test]
    fn row_totals_match_paragraph() {
        let lines = vec![
            Line::from(""),
            Line::from("a"),
            Line::from("x".repeat(100)),
            Line::from("one two three four five"),
            Line::from("日本語日本語"),
            Line::from("\u{1f469}\u{200d}\u{1f469}\u{200d}\u{1f467} \u{1f44d}\u{1f3fd} x"),
            Line::from(vec![
                Span::styled("styled ", Style::new().bold()),
                Span::raw("spans that wrap around"),
            ]),
        ];
        for w in [0, 1, 2, 7, 40] {
            let totals = row_totals(&lines, Some(w));
            assert_eq!(totals.len(), lines.len() + 1);
            assert_eq!(totals[0], 0);
            for i in 1..=lines.len() {
                let want = Paragraph::new(lines[..i].to_vec())
                    .wrap(Wrap { trim: false })
                    .line_count(w);
                assert_eq!(totals[i], want, "width {w}, {i} lines");
            }
        }
        assert_eq!(
            row_totals(&lines, None),
            (0..=lines.len()).collect::<Vec<_>>()
        );
    }

    fn render(app: &App, w: u16, h: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| draw(f, app)).unwrap();
        t.backend()
            .buffer()
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect()
    }

    fn rows(app: &App) -> Vec<String> {
        let mut t = Terminal::new(TestBackend::new(100, 30)).unwrap();
        t.draw(|f| draw(f, app)).unwrap();
        let buf = t.backend().buffer();
        buf.content()
            .chunks(100)
            .map(|r| r.iter().map(ratatui::buffer::Cell::symbol).collect())
            .collect()
    }

    fn frame(app: &App, w: u16, h: u16) {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| draw(f, app)).unwrap();
    }

    #[test]
    fn test_hits_record_inner_rects() {
        let app =
            app_with(vec![login("a", "a"), login("b", "b"), login("c", "c")]);
        frame(&app, 100, 30);
        let h = app.hits.borrow();
        assert_eq!(h.search.height, 1);
        for r in [h.sidebar, h.list, h.details] {
            assert!(r.x > 0 && r.y > 0);
        }
        assert_eq!(h.list.y, h.details.y);
    }

    #[test]
    fn list_window_follows_selection_down() {
        assert_eq!(list_window(Some(50), 0, 10, 1000), 41);
    }

    #[test]
    fn list_window_keeps_offset_when_visible() {
        assert_eq!(list_window(Some(45), 41, 10, 1000), 41);
    }

    #[test]
    fn list_window_after_shrink() {
        assert_eq!(list_window(Some(9), 0, 5, 1000), 5);
    }

    #[test]
    fn list_window_short_list() {
        assert_eq!(list_window(Some(2), 7, 10, 3), 0);
    }

    #[test]
    fn list_window_zero_height() {
        assert_eq!(list_window(Some(5), 0, 0, 10), 0);
    }

    #[test]
    fn draws_only_visible_rows() {
        let mut app = app_with(
            (0..1000)
                .map(|i| login(&format!("i{i}"), &format!("n{i}")))
                .collect(),
        );
        app.selected = 500;
        let mut t = Terminal::new(TestBackend::new(100, 17)).unwrap();
        t.draw(|f| draw(f, &app)).unwrap();
        let h = usize::from(app.hits.borrow().list.height);
        assert_eq!(h, 10);
        let off = app.list_offset.get();
        assert_eq!(off, 491);
        let buf = t.backend().buffer();
        let list = app.hits.borrow().list;
        let row = |y: u16| -> String {
            (list.x..list.x + list.width)
                .map(|x| buf[(x, y)].symbol().to_string())
                .collect()
        };
        for k in 0..h {
            let y = list.y + u16::try_from(k).unwrap();
            assert!(row(y).contains(&format!("n{}", off + k)), "{}", row(y));
        }
        let bg = |k: u16| buf[(list.x, list.y + k)].modifier;
        assert_ne!(bg(9), bg(0));
        assert_eq!(bg(0), bg(8));
    }

    #[test]
    fn test_list_offset_kept() {
        let mut app = app_with(
            (0..40)
                .map(|i| login(&format!("i{i}"), &format!("n{i}")))
                .collect(),
        );
        app.selected = 35;
        frame(&app, 100, 30);
        let off = app.list_offset.get();
        assert!(off > 0);
        app.selected = off + 1;
        frame(&app, 100, 30);
        assert_eq!(app.list_offset.get(), off);
        app.selected = 39;
        frame(&app, 100, 30);
        frame(&app, 100, 60);
        assert_eq!(app.list_offset.get(), 0);
    }

    #[test]
    fn test_field_rows_wrapped_and_scrolled() {
        let mut app = app_with(vec![login("a", "github")]);
        app.details = (0..30)
            .map(|i| Field {
                label: format!("L{i}"),
                custom: false,
                value: FieldValue::Plain(if i == 25 {
                    "x".repeat(300)
                } else {
                    format!("v{i}")
                }),
            })
            .collect();
        app.focus = Focus::Details;
        app.field_cursor = 27;
        frame(&app, 100, 30);
        let rows = rows(&app);
        let h = app.hits.borrow();
        assert!(h.fields[0].2 > 0);
        assert!(h.fields.len() < 30);
        let mut next = h.details.y;
        for &(y, n, i) in &h.fields {
            assert!(y >= next && y + n <= h.details.y + h.details.height);
            next = y + n;
            let want = format!("{}:", app.details[i].label);
            assert!(rows[usize::from(y)].contains(&want), "{want}");
            if i == 25 {
                assert!(n > 1);
            }
        }
        assert!(h.fields.iter().any(|f| f.2 == 27));
    }

    fn totp_app(values: impl IntoIterator<Item = String>) -> App {
        let mut app = app_with(vec![ListEntry {
            has_totp: true,
            ..login("a", "a")
        }]);
        app.details = values
            .into_iter()
            .enumerate()
            .map(|(i, v)| Field {
                label: format!("f{i}"),
                custom: false,
                value: FieldValue::Plain(v),
            })
            .collect();
        app.focus = Focus::Details;
        app
    }

    #[test]
    fn totp_row_shows_at_the_last_field() {
        let mut app = totp_app((0..30).map(|i| format!("v{i}")));
        app.field_cursor = 29;
        assert!(render(&app, 100, 24).contains("TOTP: "));
        app.field_cursor = 28;
        let shown = render(&app, 100, 24);
        assert!(shown.contains("f28: ") && !shown.contains("TOTP: "));
    }

    #[test]
    fn totp_row_shows_below_a_tall_field() {
        let app = totp_app([vec!["x"; 60].join("\n")]);
        app.details_scroll.set(1000);
        assert!(render(&app, 100, 24).contains("TOTP: "));
    }

    #[test]
    fn test_empty_list_records_rect() {
        let app = app_with(vec![]);
        frame(&app, 100, 30);
        let h = app.hits.borrow();
        assert!(h.list.width > 0 && h.list.height > 0);
        assert_eq!(h.fields.len(), 0);
    }

    #[test]
    fn test_draw_masks_secrets() {
        let mut app = app_with(vec![login("a", "github")]);
        let first = app
            .details
            .iter()
            .position(|f| matches!(f.value, FieldValue::Secret(_)))
            .unwrap();
        assert!(app.details[..first]
            .iter()
            .any(|f| matches!(f.value, FieldValue::Plain(_))));
        let shown = render(&app, 100, 30);
        assert!(!shown.contains("a-password"));
        assert!(shown.contains(MASK));
        let labels: Vec<_> = app
            .details
            .iter()
            .filter(|f| matches!(f.value, FieldValue::Secret(_)))
            .map(|f| f.label.clone())
            .collect();
        app.revealed = Some(
            (0..labels.len())
                .map(|n| Zeroizing::new(format!("distinct-value-{n}")))
                .collect(),
        );
        let rows = rows(&app);
        for (n, label) in labels.iter().enumerate() {
            let want = format!("{label}: distinct-value-{n}");
            assert!(rows.iter().any(|r| r.contains(&want)), "{want}");
        }
    }

    #[test]
    fn test_draw_status_is_neutralised() {
        let mut app = app_with(vec![login("a", "github")]);
        app.status = Some((StatusKind::Err, "bad\x1b[2Jline\nnext".into()));
        let shown = render(&app, 100, 30);
        assert!(!shown.contains('\x1b') && shown.contains("line next"));
        assert_eq!(status_row(&app)[0].symbol(), "❌");
    }

    fn status_row(app: &App) -> Vec<ratatui::buffer::Cell> {
        let mut t = Terminal::new(TestBackend::new(100, 30)).unwrap();
        t.draw(|f| draw(f, app)).unwrap();
        t.backend().buffer().content()[29 * 100..].to_vec()
    }

    fn status_text(app: &App) -> String {
        status_row(app)
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect()
    }

    #[test]
    fn test_status_err_red() {
        let mut app = app_with(vec![login("a", "github")]);
        app.status = Some((StatusKind::Err, "boom".into()));
        let r = status_row(&app);
        assert_eq!(r[0].symbol(), "❌");
        assert_eq!(r[3].symbol(), "b");
        assert_eq!(r[3].fg, Color::Red);
    }

    #[test]
    fn test_status_warn_yellow() {
        let mut app = app_with(vec![login("a", "github")]);
        app.status = Some((StatusKind::Warn, "careful".into()));
        let r = status_row(&app);
        assert_eq!(r[0].symbol(), "⚠");
        assert_eq!(r[2].symbol(), "c");
        assert_eq!(r[2].fg, Color::Yellow);
    }

    #[test]
    fn test_status_ok_icon() {
        let mut app = app_with(vec![login("a", "github")]);
        app.status = Some((StatusKind::Ok, "done".into()));
        let r = status_row(&app);
        assert_eq!(r[0].symbol(), "✅");
        assert_eq!(r[3].symbol(), "d");
        assert_eq!(r[3].fg, Color::Reset);
    }

    #[test]
    fn test_status_none_mode_prefix() {
        let mut app = app_with(vec![login("a", "github")]);
        app.icons = TuiIcons::None;
        for (kind, want) in [
            (StatusKind::Err, "error: boom"),
            (StatusKind::Warn, "warning: boom"),
            (StatusKind::Ok, "boom"),
        ] {
            app.status = Some((kind, "boom".into()));
            assert!(status_text(&app).starts_with(want), "{want}");
        }
    }

    #[test]
    fn test_draw_tiny_and_empty() {
        let app = app_with(vec![]);
        assert!(render(&app, 30, 8).contains("No items"));
        let mut app = app_with(vec![login("a", "github")]);
        app.query = zeroize::Zeroizing::new("zzz".into());
        app.visible.clear();
        assert!(render(&app, 30, 8).contains("No matches"));
        app.help = true;
        render(&app, 30, 8);
        render(&app, 1, 1);
        let app = app_with(vec![badged("a", "github", "me")]);
        render(&app, 30, 8);
        render(&app, 1, 1);
    }

    fn screen(app: &App, w: u16, h: u16) -> ratatui::buffer::Buffer {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| draw(f, app)).unwrap();
        t.backend().buffer().clone()
    }

    // the cells of row `y` a reader sees: (column, cell), without the
    // cells a wide char covers
    fn seen(buf: &ratatui::buffer::Buffer, y: u16) -> Vec<(u16, Cell)> {
        let mut out = Vec::new();
        let mut x = 0;
        while x < buf.area.width {
            let c = buf[(x, y)].clone();
            let w = unicode_width(c.symbol()).max(1);
            out.push((x, c));
            x += u16::try_from(w).unwrap();
        }
        out
    }

    fn row_text(buf: &ratatui::buffer::Buffer, y: u16) -> String {
        seen(buf, y).iter().map(|(_, c)| c.symbol()).collect()
    }

    // the (column, row) where `s` starts, and the cells from there
    fn find(buf: &ratatui::buffer::Buffer, s: &str) -> (u16, u16, Vec<Cell>) {
        for y in 0..buf.area.height {
            let cells = seen(buf, y);
            for i in 0..cells.len() {
                let rest: String =
                    cells[i..].iter().map(|(_, c)| c.symbol()).collect();
                if rest.starts_with(s) {
                    let n = s.chars().count();
                    let got = cells[i..i + n].iter().map(|c| c.1.clone());
                    return (cells[i].0, y, got.collect());
                }
            }
        }
        panic!("{s:?} not on screen")
    }

    fn badged(id: &str, name: &str, user: &str) -> ListEntry {
        ListEntry {
            user: Some(user.to_string()),
            favorite: true,
            reprompt: true,
            has_totp: true,
            ..login(id, name)
        }
    }

    #[test]
    fn test_list_row_icons_and_styles() {
        let mut zed = login("z", "Zed");
        zed.user = Some("zu".into());
        let app = app_with(vec![badged("g", "GitHub", "me"), zed]);
        let buf = screen(&app, 100, 30);
        find(&buf, "🔐 GitHub ⭐ 🔒 🕑  me");
        let (_, _, name) = find(&buf, "GitHub ⭐");
        assert!(name[0].modifier.contains(Modifier::BOLD));
        // Zed is not selected
        let (_, _, user) = find(&buf, "zu");
        assert_eq!(user[0].fg, DIM);
    }

    #[test]
    fn test_list_row_empty_user_falls_back_to_host() {
        let mut e = login("g", "GitHub");
        e.user = Some(String::new());
        e.uris = vec!["https://www.example.com/x".into()];
        let app = app_with(vec![e]);
        let buf = screen(&app, 100, 30);
        find(&buf, "GitHub  example.com");
    }

    #[test]
    fn test_list_row_none_mode() {
        let mut bank = login("b", "Bank");
        bank.user = Some("me".into());
        bank.reprompt = true;
        let mut github = login("g", "GitHub");
        github.user = Some("me".into());
        github.favorite = true;
        let mut app = app_with(vec![bank, github]);
        app.icons = TuiIcons::None;
        let buf = screen(&app, 100, 30);
        find(&buf, "GitHub *  me");
        find(&buf, "Bank  me");
        assert!(buf.content().iter().all(|c| unicode_width(c.symbol()) < 2));
    }

    #[test]
    fn test_list_row_nerd_mode() {
        let mut app = app_with(vec![login("g", "GitHub")]);
        app.icons = TuiIcons::Nerd;
        let buf = screen(&app, 100, 30);
        let list = app.hits.borrow().list;
        assert_eq!(buf[(list.x, list.y)].symbol(), "\u{f084}");
    }

    #[test]
    fn test_selected_rows_keep_row_style() {
        let mut app = app_with(vec![login("a", "Alpha")]);
        for (focus, pane) in [(Focus::List, 0), (Focus::Sidebar, 1)] {
            for focused in [true, false] {
                app.focus = if focused { focus } else { Focus::Search };
                let buf = screen(&app, 100, 30);
                let cell = if pane == 0 {
                    find(&buf, "a-user").2[0].clone()
                } else {
                    let side = app.hits.borrow().sidebar;
                    // All items, its count in the last column
                    buf[(side.x + side.width - 1, side.y)].clone()
                };
                if pane == 1 {
                    assert_eq!(cell.symbol(), "1");
                }
                if focused {
                    assert_eq!((cell.fg, cell.bg), (Color::Black, ACCENT));
                } else {
                    assert_eq!(cell.fg, Color::Reset, "{pane}");
                    assert!(cell.modifier.contains(Modifier::REVERSED));
                }
            }
        }
    }

    #[test]
    fn test_sidebar_counts_right_aligned() {
        let mut a = login("a", "a");
        a.folder = Some("Login".into());
        let app = app_with(vec![a, login("b", "b")]);
        let buf = screen(&app, 100, 30);
        let side = app.hits.borrow().sidebar;
        let views = sidebar::views(&app.entries);
        let last = side.x + side.width - 1;
        for (i, (_, _, n)) in views.iter().enumerate() {
            let y = side.y + u16::try_from(i).unwrap();
            let text = row_text(&buf, y);
            assert!(!text.contains('('), "{text}");
            let n = n.to_string();
            let digits: String = (0..u16::try_from(n.len()).unwrap())
                .map(|d| buf[(last - d, y)].symbol().to_string())
                .rev()
                .collect();
            assert_eq!(digits, n, "{text}");
            if i > 0 {
                assert_eq!(buf[(last, y)].fg, DIM);
            }
        }
        find(&buf, "📁 Login");
    }

    fn borders_intact(app: &App, buf: &ratatui::buffer::Buffer) {
        let h = app.hits.borrow();
        for r in [h.sidebar_area, h.list_area, h.details_area] {
            if r.width == 0 {
                continue;
            }
            let x = r.x + r.width - 1;
            for y in r.y..r.y + r.height {
                let s = buf[(x, y)].symbol();
                assert!(["│", "╮", "╯"].contains(&s), "{x},{y}: {s:?}");
            }
        }
    }

    #[test]
    fn test_narrow_wide_names() {
        let folder = "日本語のフォルダ名";
        let mut es: Vec<ListEntry> = (0..11)
            .map(|i| login(&format!("i{i}"), &format!("n{i}")))
            .collect();
        es.push(badged("w", "日本語の長いアイテム名", "someone"));
        for e in &mut es {
            e.folder = Some(folder.into());
        }
        let mut app = app_with(es);
        app.selected = 11;
        let buf = screen(&app, 80, 24);
        let side = app.hits.borrow().sidebar;
        let last = side.x + side.width - 1;
        let (_, y, _) = find(&buf, "📁 日本");
        let count = format!(
            "{}{}",
            buf[(last - 1, y)].symbol(),
            buf[(last, y)].symbol()
        );
        assert_eq!(count, "12");
        let (_, y, _) = find(&buf, "⭐ 🔒 🕑");
        let text = row_text(&buf, y);
        assert!(text.contains("日本語"), "{text}");
        let list = app.hits.borrow().list;
        let row: String = seen(&buf, y)
            .iter()
            .filter(|(x, _)| (list.x..list.x + list.width).contains(x))
            .map(|(_, c)| c.symbol())
            .collect();
        let row = row.trim_end();
        assert!(!row.contains("so") || row.ends_with('…'), "{row}");
        borders_intact(&app, &buf);
        let buf = screen(&app, 30, 8);
        borders_intact(&app, &buf);
    }

    #[test]
    fn test_titles() {
        let mut app = app_with(vec![login("a", "a")]);
        let buf = screen(&app, 100, 30);
        let list = app.hits.borrow().list_area;
        assert!(row_text(&buf, list.y).contains("📦 Items (1)"));
        find(&buf, "🔐 Details");
        let search = app.hits.borrow().search;
        assert_eq!(buf[(search.x, search.y)].symbol(), "🔍");
        app.view = sidebar::View::Folder(Some("Login".into()));
        let buf = screen(&app, 100, 30);
        find(&buf, "📁 Items");
        app.icons = TuiIcons::None;
        let buf = screen(&app, 100, 30);
        assert_eq!(buf[(search.x, search.y)].symbol(), ">");
        let app = app_with(vec![]);
        let buf = screen(&app, 100, 30);
        let d = app.hits.borrow().details_area;
        assert!(row_text(&buf, d.y).contains("╭ Details "));
    }

    #[test]
    fn test_sort_title_and_key_bar() {
        use rbw::config::TuiSort;
        let mut app =
            app_with(vec![login("a", "a"), login("b", "b"), login("c", "c")]);
        for (mode, title, item) in [
            (TuiSort::Name, "A–Z", "A–Z"),
            (TuiSort::Usage, "Used", "used"),
            (TuiSort::Modified, "Modified", "modified"),
        ] {
            app.sort = mode;
            let buf = screen(&app, 160, 20);
            let list = app.hits.borrow().list_area;
            let shown = row_text(&buf, list.y);
            assert!(
                shown.contains(&format!("Items (3) · {title}")),
                "{shown}"
            );
            let keys = row_text(&buf, list.y + list.height);
            assert!(keys.contains(&format!("F3 {item}")), "{keys}");
            let buf = screen(&app, 120, 20);
            let keys = row_text(&buf, list.y + list.height);
            assert!(keys.contains("F1 help"), "{keys}");
        }
    }

    #[test]
    fn test_help_lists_f3() {
        let mut app = app_with(vec![]);
        app.help = true;
        let shown = render(&app, 100, 40);
        assert!(shown.contains("F3") && shown.contains("sort: name, usage"));
    }

    #[test]
    fn test_details_labels() {
        let mut app = app_with(vec![ListEntry {
            has_totp: true,
            ..login("a", "a")
        }]);
        let field = |label: &str, custom: bool| Field {
            label: label.to_string(),
            value: FieldValue::Plain("v".into()),
            custom,
        };
        app.details = vec![
            field("Username", false),
            field("Length", true),
            field("Fingerprint", false),
            field("Title", false),
            field("Custom field", false),
        ];
        let buf = screen(&app, 100, 30);
        for want in [
            "👤 Username: ",
            "🧩 Length: ",
            "💻 Fingerprint: ",
            "🔹 Title: ",
            "🧩 Custom field: ",
            "🕑 TOTP: ",
        ] {
            let (_, _, cells) = find(&buf, want);
            for c in &cells {
                assert!(c.modifier.contains(Modifier::BOLD), "{want}");
                assert_eq!(c.fg, ACCENT, "{want}");
            }
        }
    }

    #[test]
    fn test_key_bar_styles() {
        let app = app_with(vec![login("a", "github")]);
        let buf = screen(&app, 160, 20);
        let (_, _, cells) = find(&buf, "^S sync");
        for c in &cells[..2] {
            assert!(c.modifier.contains(Modifier::BOLD));
            assert_eq!(c.fg, ACCENT);
        }
        for c in &cells[3..] {
            assert_ne!(c.fg, DIM);
        }
    }

    #[test]
    fn test_draw_key_bar_without_clipboard() {
        let mut app = app_with(vec![login("a", "github")]);
        assert!(render(&app, 160, 20).contains("^P pass"));
        app.clipboard = false;
        let shown = render(&app, 160, 20);
        assert!(!shown.contains("^P pass") && !shown.contains("^T totp"));
        assert!(shown.contains("^R reveal"));
    }

    #[test]
    fn test_help_mouse_rows() {
        let mut app = app_with(vec![login("a", "github")]);
        app.help = true;
        for clipboard in [true, false] {
            app.clipboard = clipboard;
            for (w, h) in [(100, 30), (80, 24)] {
                let shown = render(&app, w, h);
                assert!(shown.contains("click"));
                assert!(shown.contains("Shift+drag"));
                assert_eq!(shown.contains("double click"), clipboard);
                // Last help row; two spaces tell it from the key bar.
                assert!(shown.contains("^C  quit"), "{w}x{h} {clipboard}");
            }
        }
    }

    use super::super::app::Popup;
    use super::super::form::Form;
    use super::super::generator::Generator;
    use crate::draft::DraftKind;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    fn key(app: &mut App, code: KeyCode) {
        let Some(Popup::Form { form, .. }) = &mut app.popup else {
            panic!("no form");
        };
        form.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
    }

    fn type_str(app: &mut App, s: &str) {
        for c in s.chars() {
            key(app, KeyCode::Char(c));
        }
    }

    fn open_form(app: &mut App) {
        app.popup = Some(Popup::Form {
            form: Box::new(Form::new(DraftKind::Login, vec![])),
            generator: None,
            edit: None,
        });
    }

    #[test]
    fn test_chooser_draws_choices() {
        let mut app = app_with(vec![]);
        app.popup = Some(Popup::Chooser {
            selected: 0,
            folders: vec![],
            warning: None,
        });
        let shown = render(&app, 80, 20);
        assert!(shown.contains("Login") && shown.contains("Secure note"));
        let mut t = Terminal::new(TestBackend::new(80, 20)).unwrap();
        t.draw(|f| draw(f, &app)).unwrap();
        let has = |t: &Terminal<TestBackend>, s: &str| {
            t.backend()
                .buffer()
                .content()
                .iter()
                .any(|c| c.symbol() == s)
        };
        assert!(has(&t, "🔐") && has(&t, "📄"));
        app.icons = TuiIcons::None;
        t.draw(|f| draw(f, &app)).unwrap();
        assert!(!has(&t, "🔐") && !has(&t, "📄"));
        let shown = render(&app, 80, 20);
        assert!(shown.contains("Login") && shown.contains("Secure note"));
        render(&app, 10, 4);
    }

    #[test]
    fn test_truncate_wide_chars() {
        assert_eq!(truncate("abc", 0), "");
        assert_eq!(truncate("abcdef", 4), "abc…");
        assert_eq!(truncate("日本語", 4), "日…");
        for w in 0..12 {
            for s in [
                "日本語のフォルダ名",
                "📁📁📁📁📁📁",
                "abc日本",
                "❤\u{FE0F}❤\u{FE0F}❤\u{FE0F}",
                "👩\u{200D}💻👩\u{200D}💻",
            ] {
                assert!(unicode_width(&truncate(s, w)) <= w, "{s} {w}");
            }
        }
    }

    #[test]
    fn test_form_draws_masked_password() {
        let mut app = app_with(vec![]);
        open_form(&mut app);
        key(&mut app, KeyCode::Tab);
        key(&mut app, KeyCode::Tab);
        type_str(&mut app, "hunter2");
        let shown = render(&app, 80, 24);
        assert!(shown.contains("Password: *******"));
        assert!(!shown.contains("Password: ********"));
        assert!(!shown.contains("hunter2"));
        for hint in
            ["Tab ↑↓ move", "←→ change", "⏎ add/newline", "Spc toggle"]
        {
            assert!(shown.contains(hint), "{hint}");
        }
    }

    #[test]
    fn test_form_note_indent_and_rules() {
        let mut app = app_with(vec![]);
        app.popup = Some(Popup::Form {
            form: Box::new(Form::new(DraftKind::SecureNote, vec![])),
            generator: None,
            edit: None,
        });
        // Name, Folder, Note
        key(&mut app, KeyCode::Tab);
        key(&mut app, KeyCode::Tab);
        type_str(&mut app, "one");
        key(&mut app, KeyCode::Enter);
        type_str(&mut app, "two");
        let mut t = Terminal::new(TestBackend::new(100, 30)).unwrap();
        t.draw(|f| draw(f, &app)).unwrap();
        let cells = t.backend().buffer().content().to_vec();
        // the screen column a text starts at
        let col = |s: &str| {
            cells
                .chunks(100)
                .find_map(|r| {
                    (0..r.len()).find(|&c| {
                        r[c..]
                            .iter()
                            .map(ratatui::buffer::Cell::symbol)
                            .collect::<String>()
                            .starts_with(s)
                    })
                })
                .unwrap_or_else(|| panic!("{s}"))
        };
        assert_eq!(col("one"), col("two"));
        let rows = rows(&app);
        let rule = format!("│{}│", "─".repeat(70));
        let rules = rows.iter().filter(|r| r.contains(&rule)).count();
        // Name | Folder | Note | add field
        assert_eq!(rules, 3);
    }

    #[test]
    fn test_form_draws_control_chars_neutralised() {
        let mut app = app_with(vec![]);
        open_form(&mut app);
        type_str(&mut app, "a\x1b[31mb\u{202e}c");
        let shown = render(&app, 80, 24);
        assert!(!shown.contains('\x1b') && !shown.contains('\u{202e}'));
        let Some(Popup::Form { form, .. }) = &app.popup else {
            panic!()
        };
        assert_eq!(*form.draft().name, "a\x1b[31mb\u{202e}c");
    }

    #[test]
    fn test_form_small_terminal_shows_focus() {
        let mut app = app_with(vec![]);
        open_form(&mut app);
        let to_add = |app: &mut App| loop {
            key(app, KeyCode::Tab);
            let Some(Popup::Form { form, .. }) = &app.popup else {
                panic!()
            };
            if form.lines()[form.focused_line()].label == "add field" {
                break;
            }
        };
        for _ in 0..6 {
            to_add(&mut app);
            key(&mut app, KeyCode::Enter);
        }
        to_add(&mut app);
        key(&mut app, KeyCode::BackTab);
        type_str(&mut app, "LASTVALUE");
        assert!(render(&app, 30, 10).contains("LASTVALUE"));
        render(&app, 10, 4);
        render(&app, 1, 1);
    }

    #[test]
    fn test_generator_draws_rows_and_masked_preview() {
        let mut app = app_with(vec![]);
        let g = Generator::new(rbw::pwgen::Options::default());
        let preview = g.preview.to_string();
        app.popup = Some(Popup::Form {
            form: Box::new(Form::new(DraftKind::Login, vec![])),
            generator: Some(g),
            edit: None,
        });
        let shown = render(&app, 100, 30);
        assert!(shown.contains("Length") && shown.contains("Symbols"));
        let stars = "*".repeat(preview.chars().count());
        assert!(shown.contains(&stars) && !shown.contains(&preview));
        let Some(Popup::Form {
            generator: Some(g), ..
        }) = &mut app.popup
        else {
            panic!()
        };
        g.reveal = true;
        assert!(render(&app, 100, 30).contains(&preview));
        for hint in ["↑↓ move", "Spc toggle", "PgUp/PgDn"] {
            assert!(render(&app, 100, 30).contains(hint), "{hint}");
        }
        render(&app, 12, 5);
    }

    #[test]
    fn generator_shows_the_longest_password() {
        let mut app = app_with(vec![]);
        let mut g = Generator::new(rbw::pwgen::Options::default());
        g.preview = "§".repeat(128).into();
        g.reveal = true;
        app.popup = Some(Popup::Form {
            form: Box::new(Form::new(DraftKind::Login, vec![])),
            generator: Some(g),
            edit: None,
        });
        assert_eq!(render(&app, 100, 30).matches('§').count(), 128);
    }

    fn edit_popup(app: &mut App, kind: DraftKind) {
        let z = |s: &str| zeroize::Zeroizing::new(s.to_string());
        let d = crate::draft::Draft {
            kind,
            name: z("site"),
            username: z("u"),
            password: z("p"),
            totp: z(""),
            notes: z("secretnote"),
            uris: vec![],
            fields: vec![crate::draft::DraftField {
                ty: rbw::api::FieldType::Text,
                name: z("fname"),
                value: z("fieldsecret"),
                origin: Some(0),
            }],
            folder_id: None,
        };
        app.popup = Some(Popup::Form {
            form: Box::new(Form::edit(&d, vec![])),
            generator: None,
            edit: None,
        });
    }

    #[test]
    fn test_edit_form_title() {
        let mut app = app_with(vec![]);
        edit_popup(&mut app, DraftKind::Login);
        assert!(render(&app, 100, 30).contains("Edit login"));
        edit_popup(&mut app, DraftKind::SecureNote);
        assert!(render(&app, 100, 30).contains("Edit secure note"));
        open_form(&mut app);
        let shown = render(&app, 100, 30);
        assert!(shown.contains("New login") && !shown.contains("Edit login"));
    }

    #[test]
    fn test_edit_form_masks_note() {
        let mut app = app_with(vec![]);
        edit_popup(&mut app, DraftKind::Login);
        let shown = render(&app, 100, 40);
        assert!(
            !shown.contains("secretnote") && !shown.contains("fieldsecret")
        );
        let Some(Popup::Form { form, .. }) = &mut app.popup else {
            panic!()
        };
        form.handle_key(KeyEvent::new(
            KeyCode::Char('r'),
            KeyModifiers::CONTROL,
        ));
        let shown = render(&app, 100, 40);
        assert!(
            shown.contains("secretnote") && shown.contains("fieldsecret")
        );
    }

    #[test]
    fn test_help_lists_f2() {
        let mut app = app_with(vec![]);
        app.help = true;
        let shown = render(&app, 100, 40);
        assert!(
            shown.contains("F2") && shown.contains("edit the selected item")
        );
    }

    #[test]
    fn test_help_lists_ctrl_n() {
        let mut app = app_with(vec![]);
        app.help = true;
        let shown = render(&app, 100, 30);
        assert!(shown.contains("^N") && shown.contains("new item"));
        assert!(shown.contains("unsaved"));
        // the taller help covers the key bar
        app.help = false;
        assert!(render(&app, 160, 20).contains("^N new"));
    }

    #[test]
    fn test_key_bar_and_help_editing_text() {
        let mut app = app_with(vec![]);
        assert!(render(&app, 160, 20).contains("^Y user"));
        app.help = true;
        let shown = render(&app, 80, 24);
        for r in [
            "move: char, word, line",
            "delete back: char, word, line",
            "delete forward: char, word, line",
        ] {
            assert_eq!(shown.matches(r).count(), 1, "{r}");
        }
        assert!(shown.contains("quit; asks first only for an unsaved form"));
    }

    fn term(app: &App, w: u16, h: u16) -> Terminal<TestBackend> {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| draw(f, app)).unwrap();
        t
    }

    fn cursor(t: &mut Terminal<TestBackend>) -> Option<(u16, u16)> {
        t.backend().cursor_visible().then(|| {
            let p = t.get_cursor_position().unwrap();
            (p.x, p.y)
        })
    }

    fn key_event(app: &mut App, k: KeyEvent) {
        let Some(Popup::Form { form, .. }) = &mut app.popup else {
            panic!("no form");
        };
        form.handle_key(k);
    }

    fn focus_label(app: &mut App, label: &str) {
        for _ in 0..100 {
            let Some(Popup::Form { form, .. }) = &app.popup else {
                panic!()
            };
            if form.lines()[form.focused_line()].label == label {
                return;
            }
            key(app, KeyCode::Tab);
        }
        panic!("{label}");
    }

    fn focused(app: &App) -> super::super::form::FormLine {
        let Some(Popup::Form { form, .. }) = &app.popup else {
            panic!()
        };
        form.lines().swap_remove(form.focused_line())
    }

    // the first screen row of the focused form row, and its row count
    fn focused_rows(app: &App) -> (u16, u16) {
        let Some(Popup::Form { form, .. }) = &app.popup else {
            panic!()
        };
        let i = form.focused_line();
        let h = app.hits.borrow();
        let r = h.popup.iter().find(|r| r.2 == i).unwrap();
        (r.0, r.1)
    }

    fn search_query(app: &mut App, q: &str, cur: usize) {
        app.query = Zeroizing::new(q.to_string());
        app.query_cursor = cur;
    }

    fn prompt_width(app: &App) -> u16 {
        let p = match icons::icon("search", app.icons) {
            "" => "> ",
            icon => icon,
        };
        u16::try_from(unicode_width(p)).unwrap()
    }

    #[test]
    fn search_cursor_position() {
        let mut app = app_with(vec![]);
        search_query(&mut app, "abc", 1);
        let mut t = term(&app, 80, 20);
        let s = app.hits.borrow().search;
        assert_eq!(cursor(&mut t), Some((s.x + prompt_width(&app) + 1, s.y)));
    }

    #[test]
    fn search_cursor_after_wide_chars() {
        let mut app = app_with(vec![]);
        search_query(&mut app, "日本", "日本".len());
        let mut t = term(&app, 80, 20);
        let s = app.hits.borrow().search;
        assert_eq!(cursor(&mut t), Some((s.x + prompt_width(&app) + 4, s.y)));
    }

    #[test]
    fn search_cursor_scrolls_long_query() {
        let mut app = app_with(vec![]);
        let query = format!("{}Z", "x".repeat(99));
        search_query(&mut app, &query, query.len());
        let mut t = term(&app, 40, 20);
        let s = app.hits.borrow().search;
        let (x, y) = cursor(&mut t).unwrap();
        assert!(x < s.x + s.width && x >= s.x && y == s.y);
        assert_eq!(t.backend().buffer()[(x - 1, y)].symbol(), "Z");

        let query = "日".repeat(40);
        search_query(&mut app, &query, query.len());
        let mut t = term(&app, 40, 20);
        let (x, y) = cursor(&mut t).unwrap();
        assert!(x < s.x + s.width && x >= s.x && y == s.y);
        assert_eq!(t.backend().buffer()[(x - 2, y)].symbol(), "日");
        assert!(row_text(t.backend().buffer(), y).contains(&"日".repeat(5)));

        let backend = super::super::app::test_support::FakeBackend::default();
        app.handle_key(
            KeyEvent::new(KeyCode::Char('a'), KeyModifiers::CONTROL),
            &backend,
        )
        .unwrap();
        assert_eq!(app.query_cursor, 0);
        let mut t = term(&app, 40, 20);
        let pw = prompt_width(&app);
        assert_eq!(cursor(&mut t), Some((s.x + pw, s.y)));
        let row = row_text(t.backend().buffer(), s.y);
        let prompt = match icons::icon("search", app.icons) {
            "" => "> ",
            icon => icon,
        };
        assert!(row.contains(prompt.trim_end()), "{row}");
    }

    #[test]
    fn search_tiny_no_cursor() {
        let mut app = app_with(vec![]);
        search_query(&mut app, "abc", 3);
        let t = term(&app, 1, 1);
        assert!(!t.backend().cursor_visible());
    }

    #[test]
    fn no_cursor_with_help_or_popup() {
        let mut app = app_with(vec![]);
        search_query(&mut app, "abc", 3);
        assert!(term(&app, 80, 24).backend().cursor_visible());
        app.help = true;
        assert!(!term(&app, 80, 24).backend().cursor_visible());
        app.help = false;
        app.popup = Some(Popup::Chooser {
            selected: 0,
            folders: vec![],
            warning: None,
        });
        assert!(!term(&app, 80, 24).backend().cursor_visible());
        open_form(&mut app);
        type_str(&mut app, "abc");
        assert!(term(&app, 80, 24).backend().cursor_visible());
        app.help = true;
        assert!(!term(&app, 80, 24).backend().cursor_visible());
        app.help = false;
        let Some(Popup::Form { generator, .. }) = &mut app.popup else {
            panic!()
        };
        *generator = Some(Generator::new(rbw::pwgen::Options::default()));
        assert!(!term(&app, 80, 24).backend().cursor_visible());
    }

    #[test]
    fn form_cursor_on_row() {
        let mut app = app_with(vec![]);
        app.icons = TuiIcons::None;
        open_form(&mut app);
        type_str(&mut app, "abc");
        key(&mut app, KeyCode::Left);
        key(&mut app, KeyCode::Left);
        let mut t = term(&app, 100, 30);
        let body = app.hits.borrow().popup_area;
        let (y, _) = focused_rows(&app);
        assert_eq!(cursor(&mut t), Some((body.x + 2 + 6 + 1, y)));
    }

    #[test]
    fn form_cursor_masked_row() {
        let mut app = app_with(vec![]);
        app.icons = TuiIcons::None;
        open_form(&mut app);
        focus_label(&mut app, "Password");
        type_str(&mut app, "secret");
        for _ in 0..3 {
            key(&mut app, KeyCode::Left);
        }
        let mut t = term(&app, 100, 30);
        let body = app.hits.borrow().popup_area;
        let (y, _) = focused_rows(&app);
        let (x, cy) = cursor(&mut t).unwrap();
        assert_eq!(cy, y);
        let buf = t.backend().buffer();
        let star = (body.x..body.x + body.width)
            .find(|&c| buf[(c, y)].symbol() == "*")
            .unwrap();
        // the 4th star
        assert_eq!(x, star + 3);
        assert_eq!(buf[(x, y)].symbol(), "*");
        assert_eq!(x, body.x + 2 + 10 + 3);
    }

    #[test]
    fn form_cursor_after_unprintable() {
        let mut app = app_with(vec![]);
        app.icons = TuiIcons::None;
        open_form(&mut app);
        type_str(&mut app, "a\u{1b}b");
        let mut t = term(&app, 100, 30);
        let body = app.hits.borrow().popup_area;
        let (y, _) = focused_rows(&app);
        assert_eq!(cursor(&mut t), Some((body.x + 2 + 6 + 3, y)));
    }

    #[test]
    fn form_wrapped_uri_cursor() {
        let mut app = app_with(vec![]);
        app.icons = TuiIcons::None;
        open_form(&mut app);
        focus_label(&mut app, "add URI");
        key(&mut app, KeyCode::Enter);
        focus_label(&mut app, "URI");
        type_str(&mut app, &"u".repeat(100));
        for _ in 0..30 {
            key(&mut app, KeyCode::Left);
        }
        assert_eq!(focused(&app).cursor, Some(70));
        let mut t = term(&app, 100, 30);
        let body = app.hits.borrow().popup_area;
        // marker and "URI: "
        let indent = 2 + 5;
        let wrap = body.width - indent;
        let (y, n) = focused_rows(&app);
        assert_eq!(n, 2);
        assert_eq!(
            cursor(&mut t),
            Some((body.x + indent + 70 - wrap, y + 1))
        );
        // a value that exactly fills two lines: the end clamps to the last
        // cell
        let mut t = term(&app, 100, 30);
        for _ in 0..30 {
            key(&mut app, KeyCode::Right);
        }
        type_str(&mut app, &"u".repeat(usize::from(2 * wrap) - 100));
        t.draw(|f| draw(f, &app)).unwrap();
        let (y, n) = focused_rows(&app);
        assert_eq!(n, 2);
        assert_eq!(cursor(&mut t), Some((body.x + body.width - 1, y + 1)));
    }

    #[test]
    fn form_note_cursor_scrolls() {
        let mut app = app_with(vec![]);
        app.icons = TuiIcons::None;
        open_form(&mut app);
        focus_label(&mut app, "Note");
        for i in 0..30 {
            if i > 0 {
                key(&mut app, KeyCode::Enter);
            }
            type_str(&mut app, &format!("line{i}"));
        }
        let mut t = term(&app, 100, 30);
        let body = app.hits.borrow().popup_area;
        assert_eq!(
            cursor(&mut t),
            Some((body.x + 2 + 6 + 6, body.y + body.height - 1))
        );
        for _ in 0..200 {
            if focused(&app).cursor == Some(0) {
                break;
            }
            key_event(
                &mut app,
                KeyEvent::new(KeyCode::Left, KeyModifiers::ALT),
            );
        }
        assert_eq!(focused(&app).cursor, Some(0));
        t.draw(|f| draw(f, &app)).unwrap();
        assert_eq!(cursor(&mut t), Some((body.x + 2 + 6, body.y)));
    }

    #[test]
    fn tiny_form_no_panic_no_cursor() {
        let mut app = app_with(vec![]);
        open_form(&mut app);
        type_str(&mut app, "日本abc");
        let mut t = term(&app, 10, 8);
        let body = app.hits.borrow().popup_area;
        if let Some((x, y)) = cursor(&mut t) {
            assert!(body.contains(ratatui::layout::Position { x, y }));
        }
        for _ in 0..5 {
            key(&mut app, KeyCode::Backspace);
        }
        assert_eq!(*focused(&app).value, "");
        let t = term(&app, 10, 8);
        assert!(!t.backend().cursor_visible());
    }
}
