use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Clear, List, ListItem, ListState, Paragraph,
    Wrap,
};

use super::app::{App, Focus, Hits, Popup, StatusKind};
use super::feed::{FieldValue, Kind, ListEntry};
use super::icons;
use super::sidebar;
use rbw::config::TuiIcons;

const ACCENT: Color = Color::Cyan;
const DIM: Color = Color::DarkGray;
pub(super) const MASK: &str = "••••••";

fn unicode_width(s: &str) -> usize {
    Span::raw(s).width()
}

fn truncate(s: &str, width: usize) -> String {
    if unicode_width(s) <= width {
        return s.to_string();
    }
    if width == 0 {
        return String::new();
    }
    let mut out = String::new();
    for c in s.chars() {
        // measure the candidate: VS16 and ZWJ sequences change the width
        if unicode_width(&format!("{out}{c}")) + 1 > width {
            break;
        }
        out.push(c);
    }
    out.push('…');
    out
}

fn host(uri: &str) -> String {
    url::Url::parse(uri)
        .ok()
        .and_then(|u| {
            u.host_str()
                .map(|h| h.trim_start_matches("www.").to_string())
        })
        .unwrap_or_else(|| uri.to_string())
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
    let search = Line::from(vec![
        Span::styled(prompt, Style::new().fg(ACCENT).bold()),
        Span::raw(app.query.as_str()),
    ]);
    let block = pane(app.focus == Focus::Search, "rbw");
    {
        let mut h = app.hits.borrow_mut();
        h.search = block.inner(top);
        h.search_area = top;
    }
    f.render_widget(Paragraph::new(search).block(block), top);
    draw_sidebar(f, side, app);
    draw_list(f, list, app);
    draw_details(f, details, app);
    f.render_widget(Paragraph::new(key_bar(app.clipboard)), keys);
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
    // the topmost popup's rows take the clicks
    let rows =
        match &app.popup {
            Some(Popup::Chooser { selected, .. }) => {
                Some(draw_chooser(f, f.area(), *selected, app.icons))
            }
            Some(Popup::Form { form, generator }) => {
                let rows = draw_form(f, f.area(), form, app.icons);
                Some(generator.as_ref().map_or(rows, |g| {
                    draw_generator(f, f.area(), g, app.icons)
                }))
            }
            None => None,
        };
    if let Some((area, rows)) = rows {
        let mut h = app.hits.borrow_mut();
        h.popup_area = area;
        h.popup = rows;
    }
    if app.help {
        draw_help(f, f.area(), app.clipboard);
    }
}

fn draw_sidebar(f: &mut ratatui::Frame, area: Rect, app: &App) {
    let focused = app.focus == Focus::Sidebar;
    // shortcut: recomputed per frame (one pass per view), cache on App if
    // vaults grow large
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
    f.render_widget(List::new(items).block(block), area);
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
        "{}Items ({})",
        icons::view_icon(&app.view, app.icons),
        app.visible.len()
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
    let items: Vec<ListItem> = app
        .visible
        .iter()
        .enumerate()
        .map(|(j, &i)| {
            let selected = j == app.selected;
            ListItem::new(entry_line(
                &app.entries[i],
                width,
                app.icons,
                selected,
            ))
        })
        .collect();
    // ratatui never back-fills an offset, so clamp it to the rows that fit
    let off = app
        .list_offset
        .get()
        .min(items.len().saturating_sub(usize::from(inner.height)));
    let mut state = ListState::default()
        .with_offset(off)
        .with_selected(Some(app.selected));
    f.render_stateful_widget(
        List::new(items)
            .block(block)
            .highlight_style(row_style(true, focused)),
        area,
        &mut state,
    );
    app.list_offset.set(state.offset());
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
    // the cursor field's first and past-the-end line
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
                remaining.saturating_sub(at.elapsed().as_secs())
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
    }
    let top = details_top(app, &lines, cursor, area);
    app.hits.borrow_mut().fields = row_hits(&lines, &spans, top, inner);
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((top, 0))
            .block(block),
        area,
    );
}

// (first screen row, rows on screen, index into `spans`) of each span of
// `lines` (first line, past-the-end line) shown in `inner` scrolled by `top`
fn row_hits(
    lines: &[Line],
    spans: &[(usize, usize)],
    top: u16,
    inner: Rect,
) -> Vec<(u16, u16, usize)> {
    let (top, height) = (usize::from(top), usize::from(inner.height));
    let mut hits = Vec::new();
    for (i, &(first, last)) in spans.iter().enumerate() {
        let start = line_rows(&lines[..first], inner.width).max(top);
        let end = line_rows(&lines[..last], inner.width).min(top + height);
        if end > start {
            // both are within `inner.height` of `top`, so fit a u16
            let at = u16::try_from(start - top).unwrap_or(u16::MAX);
            let n = u16::try_from(end - start).unwrap_or(u16::MAX);
            hits.push((inner.y + at, n, i));
        }
    }
    hits
}

// the rows `lines` take once wrapped to `width`
fn line_rows(lines: &[Line], width: u16) -> usize {
    Paragraph::new(lines.to_vec())
        .wrap(Wrap { trim: false })
        .line_count(width)
}

// the first row to show: just enough to show the cursor field's end, or
// for a field taller than the pane its start plus `app.details_scroll`
fn details_top(
    app: &App,
    lines: &[Line],
    cursor: Option<(usize, usize)>,
    area: Rect,
) -> u16 {
    let width = area.width.saturating_sub(2);
    let height = usize::from(area.height.saturating_sub(2));
    let rows = |lines: &[Line]| line_rows(lines, width);
    let top = cursor.map_or(0, |(first, last)| {
        let (start, end) = (rows(&lines[..first]), rows(&lines[..last]));
        let fit = end.saturating_sub(height);
        let scroll = usize::from(app.details_scroll.get())
            .min(fit.saturating_sub(start));
        app.details_scroll
            .set(u16::try_from(scroll).unwrap_or(u16::MAX));
        fit.min(start) + scroll
    });
    let top = top.min(rows(lines).saturating_sub(height));
    u16::try_from(top).unwrap_or(u16::MAX)
}

fn key_bar(clipboard: bool) -> Line<'static> {
    let mut keys = vec!["Tab focus", "↑↓ move"];
    if clipboard {
        keys.extend(["Enter copy", "^P pass", "^U user", "^T totp"]);
    }
    keys.extend([
        "^R reveal",
        "^O open",
        "^N new",
        "^S sync",
        "^L lock",
        "F1 help",
        "Esc quit",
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
fn scroll_to(lines: &[Line], focus: usize, body: Rect) -> u16 {
    let end = Paragraph::new(lines[..=focus.min(lines.len() - 1)].to_vec())
        .wrap(Wrap { trim: false })
        .line_count(body.width);
    u16::try_from(end.saturating_sub(usize::from(body.height)))
        .unwrap_or(u16::MAX)
}

fn draw_form(
    f: &mut ratatui::Frame,
    area: Rect,
    form: &super::form::Form,
    mode: TuiIcons,
) -> PopupRows {
    let title = match form.kind() {
        crate::draft::DraftKind::Login => "New login",
        crate::draft::DraftKind::SecureNote => "New secure note",
    };
    let [body, keys] = popup(f, area, (72, 26), 2, title);
    let form_lines = form.lines();
    let mut lines = Vec::new();
    let mut focus = 0;
    let mut spans = Vec::new();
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
        let mut value = line.value.split('\n');
        // borrowed: drawing makes no copy of a revealed secret
        let head = Line::from(vec![
            marker(line.focused),
            Span::styled(
                format!("{}{label}: ", icons::icon(label, mode)),
                Style::new().fg(ACCENT),
            ),
            Span::styled(value.next().unwrap_or(""), style),
        ]);
        // a note's further lines start under its first
        let indent = " ".repeat(head.width() - head.spans[2].width());
        let first = lines.len();
        lines.push(head);
        for rest in value {
            lines.push(Line::from(vec![
                Span::raw(indent.clone()),
                Span::styled(rest, style),
            ]));
        }
        spans.push((first, lines.len()));
        if line.focused {
            focus = lines.len() - 1;
        }
    }
    let top = scroll_to(&lines, focus, body);
    let rows = row_hits(&lines, &spans, top, body);
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((top, 0)),
        body,
    );
    footer(
        f,
        keys,
        "Tab ↑↓ move  ←→ change  ⏎ add/newline  Spc toggle\n^D del  ^G gen  ^R reveal  ^S save  Esc close",
    );
    (body, rows)
}

fn draw_generator(
    f: &mut ratatui::Frame,
    area: Rect,
    g: &super::generator::Generator,
    mode: TuiIcons,
) -> PopupRows {
    let [body, keys] = popup(f, area, (48, 14), 2, "Generate password");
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
    let top = scroll_to(&lines, focus, body);
    let spans: Vec<_> = (0..rows.len()).map(|i| (i, i + 1)).collect();
    let hits = row_hits(&lines, &spans, top, body);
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
        ("↑ ↓ Home End", "move"),
        ("PgUp PgDn", "move a page; scroll the details"),
        ("Tab  ⇧Tab", "next, previous pane"),
    ];
    if clipboard {
        rows.extend([
            ("Enter", "copy the field (the password in the list)"),
            ("^P  ^U  ^T", "copy password, username, totp code"),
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
        ("^S", "sync"),
        ("^L", "lock and quit"),
        ("F1", "close this help"),
        ("Esc", "clear the filter, then quit"),
        ("^C", "quit; asks first only for an unsaved new item"),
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
        app.query = "zzz".into();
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
        });
    }

    #[test]
    fn test_chooser_draws_choices() {
        let mut app = app_with(vec![]);
        app.popup = Some(Popup::Chooser {
            selected: 0,
            folders: vec![],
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
}
