use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Clear, List, ListItem, ListState, Paragraph,
    Wrap,
};

use super::app::{App, Focus, Hits};
use super::feed::{FieldValue, Kind, ListEntry};
use super::sidebar;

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
    let mut out = String::new();
    for c in s.chars() {
        if unicode_width(&out) + 2 > width {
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
    let search = Line::from(vec![
        Span::styled("> ", Style::new().fg(ACCENT).bold()),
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
    f.render_widget(
        Paragraph::new(key_bar(app.clipboard)).style(Style::new().fg(DIM)),
        keys,
    );
    if let Some(s) = &app.status {
        let s =
            crate::commands::strip_unprintable(s).replace(['\n', '\t'], " ");
        f.render_widget(Paragraph::new(s), status);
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
            let line = format!("{label} ({n})");
            ListItem::new(truncate(&line, width))
                .style(row_style(*v == app.view, focused))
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

fn entry_line(e: &ListEntry, width: usize) -> String {
    let mark = if e.favorite { "★ " } else { "" };
    let sub = e
        .user
        .clone()
        .or_else(|| e.uris.first().map(|u| host(u)))
        .map(|s| format!("  {s}"))
        .unwrap_or_default();
    truncate(&format!("{mark}{}{sub}", e.name), width)
}

fn draw_list(f: &mut ratatui::Frame, area: Rect, app: &App) {
    let focused = app.focus == Focus::List;
    let title = format!("Items ({})", app.visible.len());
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
        .map(|&i| ListItem::new(entry_line(&app.entries[i], width)))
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
    let block = pane(focused, "Details");
    let inner = block.inner(area);
    {
        let mut h = app.hits.borrow_mut();
        h.details = inner;
        h.details_area = area;
    }
    let Some(entry) = app
        .visible
        .get(app.selected)
        .and_then(|&i| app.entries.get(i))
    else {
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
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", field.label),
                Style::new().fg(ACCENT),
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
            Span::styled("TOTP: ", Style::new().fg(ACCENT)),
            Span::raw(code),
        ]));
    }
    let top = details_top(app, &lines, cursor, area);
    {
        let (top, height) = (usize::from(top), usize::from(inner.height));
        let mut h = app.hits.borrow_mut();
        for (i, (first, last)) in spans.into_iter().enumerate() {
            let start = line_rows(&lines[..first], inner.width).max(top);
            let end =
                line_rows(&lines[..last], inner.width).min(top + height);
            if end > start {
                // both are within `inner.height` of `top`, so fit a u16
                let at = u16::try_from(start - top).unwrap_or(u16::MAX);
                let n = u16::try_from(end - start).unwrap_or(u16::MAX);
                h.fields.push((inner.y + at, n, i));
            }
        }
    }
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((top, 0))
            .block(block),
        area,
    );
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

fn key_bar(clipboard: bool) -> String {
    let mut keys = vec!["Tab focus", "↑↓ move"];
    if clipboard {
        keys.extend(["Enter copy", "^P pass", "^U user", "^T totp"]);
    }
    keys.extend([
        "^R reveal",
        "^O open",
        "^S sync",
        "^L lock",
        "F1 help",
        "Esc quit",
    ]);
    keys.join("  ")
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
        ("^S", "sync"),
        ("^L", "lock and quit"),
        ("F1", "close this help"),
        ("Esc", "clear the filter, then quit"),
        ("^C", "quit"),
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
        app.status = Some("bad\x1b[2Jline\nnext".into());
        let shown = render(&app, 100, 30);
        assert!(!shown.contains('\x1b') && shown.contains("line next"));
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
}
