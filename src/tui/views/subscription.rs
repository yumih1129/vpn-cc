use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph};
use ratatui::Frame;

use crate::tui::app::{App, SubscriptionField};
use crate::config::ProxyMode;
use crate::tui::editor;
use crate::store::lock_store;
use crate::subscription::userinfo;
use crate::tui::cursor;
use crate::tui::layout::display_width;
use crate::tui::widgets::{tail_fit, truncate_width};

pub fn render(frame: &mut Frame, area: Rect, app: &mut App) {
    let entries = {
        let store = lock_store(&app.store);
        store.settings().subscriptions.len()
    };
    let editing_new = app.subscription_editing && app.subscription_edit_index.is_none();
    let row_count = entries + usize::from(editing_new);
    let body_width = area.width.saturating_sub(3) as usize;
    let has_rows = entries > 0 || editing_new;
    let show_header = body_width >= 60 && has_rows;
    let want = 4u16 + u16::from(show_header) + row_count.max(1) as u16;
    let compact = area.height < 24;
    let probe_height = 7u16;
    let refresh_height = if compact { 3 } else { 4 };
    let avail = area.height.saturating_sub(4 + 3 + probe_height + refresh_height);
    let subscription_height = want.min(avail).max(5);
    let chunks = Layout::vertical([
        Constraint::Length(subscription_height),
        Constraint::Length(4),
        Constraint::Min(3),
        Constraint::Length(probe_height),
        Constraint::Length(refresh_height),
    ])
    .split(area);
    subscription_block(frame, chunks[0], app);
    mode_block(frame, chunks[1], app);
    rules_block(frame, chunks[2], app);
    node_probe_block(frame, chunks[3], app);
    subscription_refresh_block(frame, chunks[4], app);
}

fn format_updated_at(value: Option<&str>) -> String {
    let Some(raw) = value else {
        return "—".to_string();
    };
    let text: String = raw.replace('T', " ").chars().take(16).collect();
    if text.trim().is_empty() {
        "—".to_string()
    } else {
        text
    }
}

fn format_next_refresh_at(value: Option<&str>) -> String {
    let Some(raw) = value else {
        return "—".to_string();
    };
    chrono::DateTime::parse_from_rfc3339(raw.trim())
        .map(|value| {
            value
                .with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|_| raw.to_string())
}

fn block_style(focused: bool, app: &App) -> Style {
    let theme = app.theme;
    Style::default().fg(if focused { theme.accent } else { theme.border })
}

fn pad(text: &str, width: usize) -> String {
    let shown = truncate_width(text, width);
    let used = display_width(&shown);
    format!("{shown}{}", " ".repeat(width.saturating_sub(used)))
}

fn fill_selection(
    line: Line<'static>,
    width: usize,
    theme: crate::tui::theme::Theme,
) -> Line<'static> {
    let used: usize = line
        .spans
        .iter()
        .map(|span| display_width(&span.content))
        .sum();
    let rest = width.saturating_sub(used);
    let mut spans = line.spans;
    if rest > 0 {
        spans.push(Span::styled(
            " ".repeat(rest),
            Style::default().bg(theme.highlight_bg),
        ));
    }
    Line::from(spans).style(Style::default().bg(theme.highlight_bg))
}

fn subscription_block(frame: &mut Frame, area: Rect, app: &App) {
    let theme = app.theme;
    let focused = app.subscription_focus == SubscriptionField::Subscription;
    let block = Block::bordered()
        .title(" 订阅列表 ")
        .border_style(block_style(focused, app))
        .style(Style::default().bg(theme.surface));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height < 2 || inner.width <= 2 {
        return;
    }
    let (summary, entries, current_url) = {
        let store = lock_store(&app.store);
        let settings = store.settings();
        (
            store.summary(),
            settings.subscriptions.clone(),
            settings.subscription_url.clone(),
        )
    };
    let label = "当前订阅：";
    let label_style = if focused {
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(theme.muted)
    };
    let value_width = (inner.width as usize).saturating_sub(1 + display_width(label));
    let (origin_value, origin_style) =
        match summary.origin.clone().filter(|origin| !origin.is_empty()) {
            Some(origin) => (
                truncate_width(&origin, value_width),
                Style::default().fg(theme.fg),
            ),
            None => (
                truncate_width("尚未配置订阅", value_width),
                Style::default().fg(theme.muted),
            ),
        };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::raw(" "),
            Span::styled(label, label_style),
            Span::styled(origin_value, origin_style),
        ])),
        Rect {
            x: inner.x,
            y: inner.y,
            width: inner.width,
            height: 1,
        },
    );
    let editing_existing = app
        .subscription_editing
        .then_some(app.subscription_edit_index)
        .flatten();
    let editing_new = app.subscription_editing && app.subscription_edit_index.is_none();
    let body_width = inner.width.saturating_sub(1);
    let width = body_width as usize;
    let show_header = width >= 60 && (!entries.is_empty() || app.subscription_editing);
    let show_traffic = width >= 68;
    let time_width = 16usize;
    let traffic_width = 10usize;
    let expire_width = 10usize;
    let gap = if show_header { 2 } else { 1 };
    let leading = 1usize;
    let addr_width = if show_traffic {
        width.saturating_sub(
            leading + gap * 3 + traffic_width + expire_width + time_width,
        )
    } else {
        width.saturating_sub(leading + gap + time_width)
    };
    let header_y = inner.y + 2;
    if show_header && inner.height > 2 {
        let mut header_spans = vec![
            Span::raw(" ".repeat(leading)),
            Span::styled(pad("订阅地址", addr_width), Style::default().fg(theme.muted)),
            Span::raw(" ".repeat(gap)),
        ];
        if show_traffic {
            header_spans.push(Span::styled(
                pad("剩余流量", traffic_width),
                Style::default().fg(theme.muted),
            ));
            header_spans.push(Span::raw(" ".repeat(gap)));
            header_spans.push(Span::styled(
                pad("到期时间", expire_width),
                Style::default().fg(theme.muted),
            ));
            header_spans.push(Span::raw(" ".repeat(gap)));
        }
        header_spans.push(Span::styled(
            pad("更新时间", time_width),
            Style::default().fg(theme.muted),
        ));
        let header = Line::from(header_spans);
        frame.render_widget(
            Paragraph::new(header),
            Rect {
                x: inner.x,
                y: header_y,
                width: body_width,
                height: 1,
            },
        );
    }
    let list_y = header_y + u16::from(show_header);
    let reserved = 2u16 + u16::from(show_header);
    let list_height = inner.height.saturating_sub(reserved);
    if list_height == 0 {
        return;
    }
    let glyph = cursor::glyph(app.cursor_glyph_fallback);
    let edit_line = |input: &str| -> Line<'static> {
        let shown = tail_fit(
            &format!("{input}{glyph}"),
            width.saturating_sub(1).max(1),
        );
        Line::from(vec![
            Span::styled("›", Style::default().fg(theme.accent)),
            Span::styled(shown, Style::default().fg(theme.accent)),
        ])
    };
    let mut items: Vec<(Option<usize>, Line)> = Vec::new();
    let mut edit_pos: Option<usize> = None;
    for (index, entry) in entries.iter().enumerate() {
        if editing_existing == Some(index) {
            edit_pos = Some(items.len());
            items.push((None, edit_line(&app.subscription_input)));
            continue;
        }
        let selected = focused && app.subscription_selected == index;
        let is_current = entry.url == current_url;
        let caret_style = if selected {
            Style::default().fg(theme.accent)
        } else {
            Style::default().fg(theme.muted)
        };
        let name_style = if selected {
            Style::default().fg(theme.fg).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.fg)
        };
        let updated = format_updated_at(entry.updated_at.as_deref());
        let time_style = if updated == "—" {
            Style::default().fg(theme.muted)
        } else {
            Style::default().fg(theme.fg)
        };
        let marker_style = if is_current {
            Style::default().fg(theme.accent)
        } else {
            Style::default().fg(theme.muted)
        };
        let mut spans = vec![
            Span::styled(if selected { "›" } else { " " }, caret_style),
            Span::styled(if is_current { "● " } else { "○ " }, marker_style),
            Span::styled(
                pad(&entry.url, addr_width.saturating_sub(2)),
                name_style,
            ),
        ];
        if show_traffic {
            let remaining = userinfo::format_remaining(entry.traffic.as_ref());
            let expire = userinfo::format_expire(entry.traffic.as_ref());
            let remaining_style = if remaining == "—" {
                Style::default().fg(theme.muted)
            } else {
                Style::default().fg(theme.fg)
            };
            let expire_style = if expire == "—" {
                Style::default().fg(theme.muted)
            } else if entry
                .traffic
                .as_ref()
                .is_some_and(|traffic| traffic.is_expired())
            {
                Style::default().fg(theme.warn)
            } else {
                Style::default().fg(theme.fg)
            };
            spans.push(Span::raw(" ".repeat(gap)));
            spans.push(Span::styled(
                pad(&remaining, traffic_width),
                remaining_style,
            ));
            spans.push(Span::raw(" ".repeat(gap)));
            spans.push(Span::styled(pad(&expire, expire_width), expire_style));
        }
        spans.push(Span::raw(" ".repeat(gap)));
        spans.push(Span::styled(pad(&updated, time_width), time_style));
        let line = Line::from(spans);
        let line = if selected {
            fill_selection(line, inner.width as usize, theme)
        } else {
            line
        };
        items.push((Some(index), line));
    }
    if editing_new {
        edit_pos = Some(items.len());
        items.push((None, edit_line(&app.subscription_input)));
    }
    if items.is_empty() {
        items.push((
            None,
            Line::from(Span::styled(
                pad("  — 暂无订阅，按 a 添加订阅", width),
                Style::default().fg(theme.muted),
            )),
        ));
    }
    let visible = list_height as usize;
    let selected_pos = items
        .iter()
        .position(|(row, _)| *row == Some(app.subscription_selected));
    let target_pos = edit_pos.or(if focused { selected_pos } else { None });
    let offset = match target_pos {
        Some(pos) if pos >= visible => pos + 1 - visible,
        _ => 0,
    };
    let lines: Vec<Line> = items
        .iter()
        .skip(offset)
        .take(visible)
        .map(|(_, line)| line.clone())
        .collect();
    let list_rect = Rect {
        x: inner.x,
        y: list_y,
        width: inner.width,
        height: list_height,
    };
    frame.render_widget(Paragraph::new(lines), list_rect);
    if let Some(pos) = edit_pos {
        if !app.cursor_glyph_fallback && pos >= offset && pos - offset < visible {
            let shown = tail_fit(
                &format!("{}{}", app.subscription_input, glyph),
                width.saturating_sub(1).max(1),
            );
            let cursor_x = list_rect.x
                + (1usize + display_width(&shown).saturating_sub(display_width(glyph))) as u16;
            let cursor_y = list_rect.y + (pos - offset) as u16;
            frame.set_cursor_position(Position::new(
                cursor_x.min(list_rect.x + list_rect.width.saturating_sub(1)),
                cursor_y,
            ));
        }
    }
}

fn mode_block(frame: &mut Frame, area: Rect, app: &App) {
    let theme = app.theme;
    let focused = app.subscription_focus == SubscriptionField::Mode;
    let block = Block::bordered()
        .title(" 代理模式 ")
        .border_style(block_style(focused, app))
        .style(Style::default().bg(theme.surface));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 {
        return;
    }
    let mode = {
        let store = lock_store(&app.store);
        store.settings().proxy_mode
    };
    let rows = Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).split(inner);
    let options = [
        (ProxyMode::Global, "忽略分流规则，代理流量全部走所选出口"),
        (ProxyMode::Rule, "按分流规则匹配，未命中流量走所选出口"),
    ];
    for (index, (value, meaning)) in options.into_iter().enumerate() {
        let row = rows[index];
        if row.height == 0 {
            continue;
        }
        let label = value.label();
        let (chip_text, chip_style) = if mode == value {
            (
                format!(" ● {label} "),
                Style::default()
                    .fg(theme.ink)
                    .bg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            (
                format!(" ○ {label} "),
                Style::default().fg(theme.muted),
            )
        };
        let reserved = 2 + display_width(&chip_text);
        let meaning = truncate_width(meaning, (row.width as usize).saturating_sub(reserved));
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::raw(" "),
                Span::styled(chip_text, chip_style),
                Span::raw(" "),
                Span::styled(meaning, Style::default().fg(theme.muted)),
            ])),
            row,
        );
    }
}

const RULES_EDIT_HINT_FULL: &str =
    "Ctrl+S 保存 Enter 换行 ↑↓←→ 移动 Del 删除 Ctrl+D 删行 Ctrl+Home/End 首末行 Esc 退出";
const RULES_EDIT_HINT_COMPACT: &str =
    "Ctrl+S 保存 Ctrl+D 删行 ←→↑↓ 移动 Ctrl+Home/End 首末行 Esc 退出";

fn edit_hint(width: usize) -> &'static str {
    if display_width(RULES_EDIT_HINT_FULL) <= width {
        RULES_EDIT_HINT_FULL
    } else {
        RULES_EDIT_HINT_COMPACT
    }
}

fn rules_block(frame: &mut Frame, area: Rect, app: &mut App) {
    let theme = app.theme;
    let rules_focused = app.subscription_focus == SubscriptionField::Rules;
    let test_focused = app.subscription_focus == SubscriptionField::RuleTest;
    let focused = rules_focused || test_focused;
    let title = if app.rules_editing {
        " 分流规则（编辑中） "
    } else {
        " 分流规则 "
    };
    let block = Block::bordered()
        .title(title)
        .border_style(block_style(focused, app))
        .style(Style::default().bg(theme.surface));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 || inner.width == 0 {
        return;
    }
    let test_height = if app.rules_editing {
        0
    } else {
        4.min(inner.height.saturating_sub(3))
    };
    let rule_height = inner.height.saturating_sub(test_height);
    let rule_rect = Rect {
        x: inner.x + 1,
        y: inner.y,
        width: inner.width.saturating_sub(2),
        height: rule_height,
    };
    let test_rect = Rect {
        x: inner.x,
        y: inner.y + rule_height,
        width: inner.width,
        height: test_height,
    };
    render_rules_editor(frame, rule_rect, app, rules_focused);
    if test_height > 0 {
        render_rule_test(frame, test_rect, app, test_focused);
    }
}

fn render_rules_editor(frame: &mut Frame, area: Rect, app: &mut App, focused: bool) {
    let theme = app.theme;
    if area.height == 0 || area.width == 0 {
        return;
    }
    let title_style = Style::default()
        .fg(if focused { theme.accent } else { theme.fg })
        .add_modifier(Modifier::BOLD);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled("规则列表", title_style))),
        Rect {
            x: area.x,
            y: area.y,
            width: area.width,
            height: 1,
        },
    );
    if area.height == 1 {
        return;
    }
    let content_height = area.height.saturating_sub(2);
    let content_rect = Rect {
        x: area.x,
        y: area.y + 1,
        width: area.width,
        height: content_height,
    };
    let hint_rect = Rect {
        x: area.x,
        y: area.y + area.height - 1,
        width: area.width,
        height: 1,
    };
    let capacity = content_height as usize;
    let text_lines: Vec<&str> = editor::split_lines(&app.rules_text);
    let (cursor_line, cursor_col) = editor::cursor_line_col(&app.rules_text, app.rules_cursor);
    let glyph = cursor::glyph(app.cursor_glyph_fallback);
    let lines: Vec<Line> = text_lines
        .iter()
        .enumerate()
        .map(|(index, text)| {
            if !app.rules_editing || index != cursor_line {
                return Line::from(Span::styled(
                    text.to_string(),
                    Style::default().fg(theme.fg),
                ));
            }
            let chars: Vec<char> = text.chars().collect();
            let split = cursor_col.min(chars.len());
            let before: String = chars[..split].iter().collect();
            let after: String = chars[split..].iter().collect();
            Line::from(vec![
                Span::styled(before, Style::default().fg(theme.fg)),
                Span::styled(glyph, Style::default().fg(theme.accent)),
                Span::styled(after, Style::default().fg(theme.fg)),
            ])
        })
        .collect();
    let scroll = if app.rules_editing && capacity > 0 {
        let mut scroll = app.rules_scroll.min(lines.len().saturating_sub(capacity));
        if cursor_line < scroll {
            scroll = cursor_line;
        } else if cursor_line >= scroll + capacity {
            scroll = cursor_line + 1 - capacity;
        }
        app.rules_scroll = scroll;
        scroll
    } else {
        app.rules_scroll = 0;
        0
    };
    if capacity > 0 {
        let visible: Vec<Line> = lines.into_iter().skip(scroll).take(capacity).collect();
        frame.render_widget(Paragraph::new(visible), content_rect);
        if app.rules_editing && !app.cursor_glyph_fallback {
            let row_index = cursor_line.saturating_sub(scroll);
            if cursor_line >= scroll && row_index < capacity {
                let text = text_lines.get(cursor_line).copied().unwrap_or_default();
                let before: String = text.chars().take(cursor_col).collect();
                let x = (content_rect.x + display_width(&before) as u16)
                    .min(content_rect.x + content_rect.width.saturating_sub(1));
                frame.set_cursor_position(Position::new(
                    x,
                    content_rect.y + row_index as u16,
                ));
            }
        }
    }
    let hint = if app.rules_editing {
        edit_hint(hint_rect.width as usize)
    } else if focused {
        "Enter 编辑规则 x 重置默认规则"
    } else {
        "分流规则仅在规则模式下生效"
    };
    frame.render_widget(
        Paragraph::new(hint).style(Style::default().fg(if focused {
            theme.accent
        } else {
            theme.muted
        })),
        hint_rect,
    );
}

fn render_rule_test(frame: &mut Frame, area: Rect, app: &App, focused: bool) {
    let theme = app.theme;
    let show_blank = area.height >= 4;
    let start_y = area.y + u16::from(show_blank);
    let available = area.height.saturating_sub(u16::from(show_blank));
    let content = Rect {
        x: area.x + 1,
        y: start_y,
        width: area.width.saturating_sub(2),
        height: available,
    };
    if content.width == 0 || content.height == 0 {
        return;
    }
    let cells = |row: Rect| {
        let columns = Layout::horizontal([Constraint::Ratio(1, 2), Constraint::Ratio(1, 2)])
            .spacing(1)
            .split(row);
        (columns[0], columns[1])
    };
    if available >= 1 {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "分流测试",
                Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
            ))),
            Rect {
                x: content.x,
                y: start_y,
                width: content.width,
                height: 1,
            },
        );
    }
    if available >= 2 {
        let row = Rect {
            x: content.x,
            y: start_y + 1,
            width: content.width,
            height: 1,
        };
        let (left_cell, right_cell) = cells(row);
        let editing = app.rule_test_editing;
        let active = focused || editing;
        let label = "测试地址：";
        let label_width = display_width(label);
        let glyph = cursor::glyph(app.cursor_glyph_fallback);
        let value_width = (left_cell.width as usize)
            .saturating_sub(label_width)
            .max(1);
        let (shown, value_style) = if editing {
            (
                tail_fit(
                    &format!("{}{}", app.rule_test_target, glyph),
                    value_width,
                ),
                Style::default().fg(theme.accent),
            )
        } else if app.rule_test_target.trim().is_empty() {
            (
                truncate_width("--", value_width),
                Style::default().fg(theme.muted),
            )
        } else {
            (
                truncate_width(app.rule_test_target.trim(), value_width),
                Style::default().fg(theme.fg),
            )
        };
        let label_style = if active {
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.muted)
        };
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(label, label_style),
                Span::styled(shown.clone(), value_style),
            ])),
            left_cell,
        );
        if active {
            frame.render_widget(
                Paragraph::new(Span::styled(
                    "›",
                    Style::default()
                        .fg(theme.accent)
                        .add_modifier(Modifier::BOLD),
                )),
                Rect {
                    x: area.x,
                    y: row.y,
                    width: 1,
                    height: 1,
                },
            );
        }
        if editing && !app.cursor_glyph_fallback {
            let text_width = display_width(&shown).saturating_sub(display_width(glyph));
            let cursor_x = left_cell.x + label_width as u16 + text_width as u16;
            frame.set_cursor_position(Position::new(
                cursor_x.min(left_cell.x + left_cell.width.saturating_sub(1)),
                row.y,
            ));
        }
        let mode_label = "出口模式：";
        let mode_label_width = display_width(mode_label);
        let mode_width = (right_cell.width as usize)
            .saturating_sub(mode_label_width)
            .max(1);
        let mode_text = app.rule_test_mode.as_deref().unwrap_or("--");
        let mode_style = match app.rule_test_mode.as_deref() {
            Some("PROXY") => Style::default().fg(theme.accent),
            Some("DIRECT") => Style::default().fg(theme.muted),
            Some("REJECT") => Style::default().fg(theme.danger),
            _ => Style::default().fg(theme.muted),
        };
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(mode_label, Style::default().fg(theme.muted)),
                Span::styled(truncate_width(mode_text, mode_width), mode_style),
            ])),
            right_cell,
        );
    }
    if available >= 3 {
        let row = Rect {
            x: content.x,
            y: start_y + 2,
            width: content.width,
            height: 1,
        };
        let (left_cell, right_cell) = cells(row);
        let label = "命中规则：";
        let label_width = display_width(label);
        let value_width = (left_cell.width as usize)
            .saturating_sub(label_width)
            .max(1);
        let (value, value_style) = if app.rule_test_pending && !app.rule_test_editing {
            (
                "测试中…".to_string(),
                Style::default().fg(theme.accent),
            )
        } else if let Some(error) = app.rule_test_error.as_deref() {
            (
                truncate_width(&format!("错误：{error}"), value_width),
                Style::default().fg(theme.danger),
            )
        } else if let Some(result) = app.rule_test_result.as_deref() {
            if result == "--" {
                (
                    "--".to_string(),
                    Style::default().fg(theme.muted),
                )
            } else {
                (
                    truncate_width(result, value_width),
                    Style::default().fg(theme.fg),
                )
            }
        } else {
            (
                "--".to_string(),
                Style::default().fg(theme.muted),
            )
        };
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(label, Style::default().fg(theme.muted)),
                Span::styled(value, value_style),
            ])),
            left_cell,
        );
        let chain_label = "代理链路：";
        let chain_label_width = display_width(chain_label);
        let chain_width = (right_cell.width as usize)
            .saturating_sub(chain_label_width)
            .max(1);
        let chain_text = if app.rule_test_pending && !app.rule_test_editing {
            "--".to_string()
        } else if app.rule_test_error.is_some() || app.rule_test_chain.is_empty() {
            "--".to_string()
        } else {
            truncate_width(&app.rule_test_chain.join(" → "), chain_width)
        };
        let chain_style = if chain_text == "--" {
            Style::default().fg(theme.muted)
        } else {
            Style::default().fg(theme.fg)
        };
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(chain_label, Style::default().fg(theme.muted)),
                Span::styled(chain_text, chain_style),
            ])),
            right_cell,
        );
    }
}

fn node_probe_block(frame: &mut Frame, area: Rect, app: &App) {
    let theme = app.theme;
    let focused = app.subscription_focus == SubscriptionField::Probe;
    let block = Block::bordered()
        .title(" 节点探测 ")
        .border_style(block_style(focused, app))
        .style(Style::default().bg(theme.surface));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 || inner.width < 4 {
        return;
    }
    let (current, next_delay, health_url, samples, concurrency, timeout_ms) = {
        let store = lock_store(&app.store);
        let settings = store.settings();
        (
            settings.refresh_minutes,
            store.delay_next_test_at(),
            settings.health_check_url.clone(),
            settings.probe_samples,
            settings.probe_concurrency,
            settings.probe_timeout_ms,
        )
    };
    let progress = app.core.delay_test_progress();
    let content_x = inner.x.saturating_add(1);
    let content_width = inner.width.saturating_sub(2);
    let caret_style = Style::default()
        .fg(theme.accent)
        .add_modifier(Modifier::BOLD);
    let selected_label_style = Style::default()
        .fg(theme.accent)
        .add_modifier(Modifier::BOLD);
    let label_style = |index: usize| {
        if focused && app.probe_field == index {
            selected_label_style
        } else {
            Style::default().fg(theme.muted)
        }
    };
    let draw_caret = |frame: &mut Frame, row_y: u16| {
        if focused && inner.x == 0 {
            return;
        }
        if focused {
            frame.render_widget(
                Paragraph::new(Span::styled("›", caret_style)),
                Rect {
                    x: inner.x,
                    y: row_y,
                    width: 1,
                    height: 1,
                },
            );
        }
    };
    let row_rect = |offset: u16| -> Option<Rect> {
        if offset >= inner.height || content_width == 0 {
            return None;
        }
        Some(Rect {
            x: content_x,
            y: inner.y + offset,
            width: content_width,
            height: 1,
        })
    };
    if let Some(rect) = row_rect(0) {
        if focused && app.probe_field == 0 {
            draw_caret(frame, rect.y);
        }
        let mut spans: Vec<Span> = vec![Span::styled("探测周期：", label_style(0))];
        for (index, value) in crate::store::REFRESH_MINUTE_OPTIONS.iter().enumerate() {
            if index > 0 {
                spans.push(Span::raw(" "));
            }
            let label = if *value == 60 {
                "1 小时".to_string()
            } else {
                format!("{value} 分钟")
            };
            spans.push(chip_span(theme, current == *value, &label));
        }
        frame.render_widget(Paragraph::new(Line::from(spans)), rect);
    }
    if let Some(rect) = row_rect(1) {
        let status_span = if progress.testing {
            Span::styled(
                format!(
                    "正在探测：{}/{}（可用 {}，失败 {}）",
                    progress.completed, progress.total, progress.alive, progress.failed
                ),
                Style::default().fg(theme.accent),
            )
        } else {
            Span::styled(
                format!(
                    "上次探测完成：{}",
                    format_next_refresh_at(progress.finished_at.as_deref())
                ),
                Style::default().fg(theme.muted),
            )
        };
        let next_line = Span::styled(
            format!(
                "下次探测时间：{}",
                format_next_refresh_at(next_delay.as_deref())
            ),
            Style::default().fg(theme.muted),
        );
        frame.render_widget(
            Paragraph::new(Line::from(vec![next_line, Span::raw("  "), status_span])),
            rect,
        );
    }
    if let Some(rect) = row_rect(3) {
        if focused && app.probe_field == 1 {
            draw_caret(frame, rect.y);
        }
        let label = "探测地址：";
        let glyph = cursor::glyph(app.cursor_glyph_fallback);
        let health_editing = app.health_check_editing;
        let value_width = (rect.width as usize).saturating_sub(display_width(label));
        let (value, value_style) = if health_editing {
            (
                tail_fit(&format!("{}{}", app.health_check_input, glyph), value_width),
                Style::default().fg(theme.accent),
            )
        } else {
            (
                truncate_width(&health_url, value_width),
                Style::default().fg(theme.fg),
            )
        };
        if health_editing && !app.cursor_glyph_fallback && rect.width > 0 {
            let offset = display_width(label) + app.health_check_input.chars().count();
            let limit = (rect.width as usize).saturating_sub(1);
            let cursor_x = rect.x + offset.min(limit) as u16;
            frame.set_cursor_position(Position::new(cursor_x, rect.y));
        }
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(label, label_style(1)),
                Span::styled(value, value_style),
            ])),
            rect,
        );
    }
    if let Some(rect) = row_rect(4) {
        if focused && (2..=4).contains(&app.probe_field) {
            draw_caret(frame, rect.y);
        }
        let columns = Layout::horizontal([Constraint::Ratio(1, 3); 3]).split(rect);
        let editing_index = if app.probe_editing {
            Some(app.probe_field)
        } else {
            None
        };
        let fields = [
            ("采样次数：", samples.to_string(), 2usize),
            ("并发数：", concurrency.to_string(), 3usize),
            ("单次超时（毫秒）：", timeout_ms.to_string(), 4usize),
        ];
        for (index, (label, value, field_index)) in fields.iter().enumerate() {
            let cell = columns[index];
            if cell.width == 0 {
                continue;
            }
            let editing = editing_index == Some(*field_index);
            let reserved = display_width(label);
            let glyph = cursor::glyph(app.cursor_glyph_fallback);
            let (shown, value_style) = if editing {
                let width = (cell.width as usize).saturating_sub(reserved);
                (
                    tail_fit(&format!("{}{}", app.probe_input, glyph), width),
                    Style::default().fg(theme.accent),
                )
            } else {
                (
                    truncate_width(value, (cell.width as usize).saturating_sub(reserved)),
                    Style::default().fg(theme.fg),
                )
            };
            if editing && !app.cursor_glyph_fallback && cell.width > 0 {
                let offset = reserved + app.probe_input.chars().count();
                let limit = (cell.width as usize).saturating_sub(1);
                let cursor_x = cell.x + offset.min(limit) as u16;
                frame.set_cursor_position(Position::new(cursor_x, cell.y));
            }
            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled(*label, label_style(*field_index)),
                    Span::styled(shown, value_style),
                ])),
                cell,
            );
        }
    }
}

fn chip_span(
    theme: crate::tui::theme::Theme,
    selected: bool,
    content: &str,
) -> Span<'static> {
    if selected {
        Span::styled(
            format!(" ● {content} "),
            Style::default()
                .fg(theme.ink)
                .bg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            format!(" ○ {content} "),
            Style::default().fg(theme.muted),
        )
    }
}

fn subscription_refresh_block(frame: &mut Frame, area: Rect, app: &App) {
    let theme = app.theme;
    let focused = app.subscription_focus == SubscriptionField::SubscriptionRefresh;
    let block = Block::bordered()
        .title(" 订阅更新 ")
        .border_style(block_style(focused, app))
        .style(Style::default().bg(theme.surface));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 {
        return;
    }
    let (current, next_refresh, last_completed) = {
        let store = lock_store(&app.store);
        (
            store.settings().subscription_refresh_hours,
            store.subscription_next_refresh_at(),
            store.subscription_last_completed_at(),
        )
    };
    let compact = inner.width < 47;
    let label_style = if focused {
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(theme.muted)
    };
    let caret_style = Style::default()
        .fg(theme.accent)
        .add_modifier(Modifier::BOLD);
    let mut spans: Vec<Span> = vec![Span::styled("更新周期：", label_style)];
    for (index, (value, label)) in [
        (0u32, "关闭"),
        (6, "6 小时"),
        (12, "12 小时"),
        (24, "24 小时"),
        (crate::store::SUBSCRIPTION_REFRESH_DAILY_AT, "每天 03:00"),
    ]
    .into_iter()
    .enumerate()
    {
        if index > 0 {
            spans.push(Span::raw(" "));
        }
        let selected = current == value;
        if compact {
            let text = if selected {
                format!(" ●{label} ")
            } else {
                format!(" ○{label} ")
            };
            let style = if selected {
                Style::default()
                    .fg(theme.ink)
                    .bg(theme.accent)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme.muted)
            };
            spans.push(Span::styled(text, style));
        } else {
            spans.push(chip_span(theme, selected, label));
        }
    }
    let progress = crate::subscription_progress::read(&crate::paths::runtime_dir());
    let status_span = if progress.refreshing {
        Span::styled(
            format!(
                "正在刷新：{}/{}（成功 {}，失败 {}）",
                progress.completed, progress.total, progress.succeeded, progress.failed
            ),
            Style::default().fg(theme.accent),
        )
    } else {
        Span::styled(
            format!(
                "上次更新完成：{}",
                format_next_refresh_at(last_completed.as_deref())
            ),
            Style::default().fg(theme.muted),
        )
    };
    if focused && inner.x > 0 {
        frame.render_widget(
            Paragraph::new(Span::styled("›", caret_style)),
            Rect {
                x: inner.x,
                y: inner.y,
                width: 1,
                height: 1,
            },
        );
    }
    let content = Rect {
        x: inner.x.saturating_add(1),
        y: inner.y,
        width: inner.width.saturating_sub(2),
        height: inner.height,
    };
    let next_line = Span::styled(
        format!(
            "下次刷新时间：{}",
            format_next_refresh_at(next_refresh.as_deref())
        ),
        Style::default().fg(theme.muted),
    );
    let mut lines = vec![Line::from(spans)];
    if inner.height > 1 {
        lines.push(Line::from(vec![next_line, Span::raw("  "), status_span]));
    }
    frame.render_widget(Paragraph::new(lines), content);
}
