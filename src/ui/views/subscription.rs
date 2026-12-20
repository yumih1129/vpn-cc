use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Padding, Paragraph};
use ratatui::Frame;

use crate::app::{App, SubscriptionField};
use crate::config::ProxyMode;
use crate::store::lock_store;
use crate::ui::layout::display_width;
use crate::ui::widgets::{tail_fit, truncate_width};

pub fn render(frame: &mut Frame, area: Rect, app: &mut App) {
    let chunks = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(4),
        Constraint::Min(4),
        Constraint::Length(3),
    ])
    .split(area);
    subscription_block(frame, chunks[0], app);
    mode_block(frame, chunks[1], app);
    rules_block(frame, chunks[2], app);
    refresh_block(frame, chunks[3], app);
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

fn block_style(focused: bool, app: &App) -> Style {
    let theme = app.theme;
    Style::default().fg(if focused { theme.accent } else { theme.border })
}

fn subscription_block(frame: &mut Frame, area: Rect, app: &App) {
    let theme = app.theme;
    let focused = app.subscription_focus == SubscriptionField::Subscription;
    let block = Block::bordered()
        .title(" 订阅地址 ")
        .border_style(block_style(focused, app))
        .style(Style::default().bg(theme.surface));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 {
        return;
    }
    let row = Rect {
        x: inner.x + 1,
        width: inner.width.saturating_sub(2),
        height: 1,
        ..inner
    };
    if row.width == 0 {
        return;
    }
    let summary = {
        let store = lock_store(&app.store);
        store.summary()
    };
    let updated = format_updated_at(summary.updated_at.as_deref());
    let right_width = display_width("更新时间：") + display_width(&updated);
    let columns = Layout::horizontal([
        Constraint::Min(0),
        Constraint::Length(right_width as u16),
    ])
    .spacing(1)
    .split(row);
    let editing = app.subscription_editing;
    let field_width = (columns[0].width as usize).saturating_sub(display_width("地址："));
    let (value, value_style) = if editing {
        let tail = tail_fit(&app.subscription_input, field_width.saturating_sub(1));
        (
            format!("{tail}▏"),
            Style::default().fg(theme.accent),
        )
    } else {
        match summary.origin.clone().filter(|origin| !origin.is_empty()) {
            Some(origin) => (
                truncate_width(&origin, field_width),
                Style::default().fg(theme.fg),
            ),
            None => ("尚未配置订阅".to_string(), Style::default().fg(theme.muted)),
        }
    };
    if editing && columns[0].width > 0 {
        let offset = display_width("地址：") + display_width(&value).saturating_sub(1);
        let limit = columns[0].width.saturating_sub(1) as usize;
        let cursor_x = columns[0].x + offset.min(limit) as u16;
        frame.set_cursor_position(Position::new(cursor_x, columns[0].y));
    }
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("地址：", Style::default().fg(theme.muted)),
            Span::styled(value, value_style),
        ])),
        columns[0],
    );
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("更新时间：", Style::default().fg(theme.muted)),
            Span::styled(updated, Style::default().fg(theme.fg)),
        ])),
        columns[1],
    );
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
        (ProxyMode::Global, "全部流量经由所选出口节点转发"),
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

fn rules_block(frame: &mut Frame, area: Rect, app: &App) {
    let theme = app.theme;
    let focused = app.subscription_focus == SubscriptionField::Rules;
    let title = if app.rules_editing {
        " 分流规则（编辑中） "
    } else {
        " 分流规则 "
    };
    let block = Block::bordered()
        .title(title)
        .padding(Padding::horizontal(1))
        .border_style(block_style(focused, app))
        .style(Style::default().bg(theme.surface));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 {
        return;
    }
    let rows = Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).split(inner);
    let capacity = rows[0].height as usize;
    let text_lines: Vec<&str> = app.rules_text.lines().collect();
    let lines: Vec<Line> = if app.rules_editing {
        let mut lines: Vec<Line> = text_lines
            .iter()
            .map(|text| {
                Line::from(Span::styled(
                    text.to_string(),
                    Style::default().fg(theme.fg),
                ))
            })
            .collect();
        match lines.last_mut() {
            Some(last) => last.spans.push(Span::styled("▏", Style::default().fg(theme.accent))),
            None => lines.push(Line::from(Span::styled(
                "▏",
                Style::default().fg(theme.accent),
            ))),
        }
        lines
    } else {
        text_lines
            .iter()
            .map(|text| {
                Line::from(Span::styled(
                    text.to_string(),
                    Style::default().fg(theme.fg),
                ))
            })
            .collect()
    };
    let visible: Vec<Line> = if app.rules_editing {
        let skip = lines.len().saturating_sub(capacity);
        lines.into_iter().skip(skip).take(capacity).collect()
    } else {
        lines.into_iter().take(capacity).collect()
    };
    frame.render_widget(Paragraph::new(visible), rows[0]);
    let hint = if app.rules_editing {
        "Ctrl+S 保存 Enter 换行 Esc 退出编辑"
    } else if focused {
        "Enter 编辑规则 x 恢复默认规则"
    } else {
        "分流规则仅在规则代理下生效"
    };
    frame.render_widget(
        Paragraph::new(hint).style(Style::default().fg(if focused {
            theme.accent
        } else {
            theme.muted
        })),
        rows[1],
    );
}

fn refresh_block(frame: &mut Frame, area: Rect, app: &App) {
    let theme = app.theme;
    let focused = app.subscription_focus == SubscriptionField::Refresh;
    let block = Block::bordered()
        .title(" 刷新周期 ")
        .border_style(block_style(focused, app))
        .style(Style::default().bg(theme.surface));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 {
        return;
    }
    let current = {
        let store = lock_store(&app.store);
        store.settings().refresh_minutes
    };
    let row = Rect { height: 1, ..inner };
    let mut spans: Vec<Span> = vec![Span::raw(" ")];
    for (index, (value, label)) in [
        (15u32, "15 分钟"),
        (30, "30 分钟"),
        (60, "1 小时"),
    ]
    .into_iter()
    .enumerate()
    {
        if index > 0 {
            spans.push(Span::raw("  "));
        }
        spans.push(if current == value {
            Span::styled(
                format!(" ● {label} "),
                Style::default()
                    .fg(theme.ink)
                    .bg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            Span::styled(format!(" ○ {label} "), Style::default().fg(theme.muted))
        });
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), row);
}
