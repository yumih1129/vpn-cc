use std::collections::VecDeque;

use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph};
use ratatui::Frame;

use crate::app::App;
use crate::store::lock_store;
use crate::ui::widgets;

pub fn render(frame: &mut Frame, area: Rect, app: &mut App) {
    let chunks = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(4),
        Constraint::Length(6),
        Constraint::Min(3),
    ])
    .split(area);
    metrics(frame, chunks[0], app);
    chart(frame, chunks[1], app);
    node_block(frame, chunks[2], app);
    logs(frame, chunks[3], app);
}

fn metrics(frame: &mut Frame, area: Rect, app: &App) {
    let theme = app.theme;
    let columns = Layout::horizontal([Constraint::Ratio(1, 4); 4]).split(area);
    let alive = app.nodes.iter().filter(|node| node.alive == Some(true)).count();
    let items: [(&str, String, ratatui::style::Color); 3] = [
        (
            "下载总量",
            widgets::format_bytes(app.conn_summary.download_total),
            theme.accent,
        ),
        (
            "上传总量",
            widgets::format_bytes(app.conn_summary.upload_total),
            theme.upload,
        ),
        (
            "活动连接",
            app.conn_summary.count.to_string(),
            theme.warn,
        ),
    ];
    let value_span = |text: String, color: ratatui::style::Color| {
        Span::styled(
            text,
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        )
    };
    let mut cells: Vec<(&str, Vec<Span>)> = items
        .iter()
        .map(|(label, value, color)| (*label, vec![value_span(value.clone(), *color)]))
        .collect();
    cells.push((
        "可用节点",
        vec![
            value_span(alive.to_string(), theme.success),
            Span::styled(" / ", Style::default().fg(theme.muted)),
            Span::styled(app.nodes.len().to_string(), Style::default().fg(theme.fg)),
        ],
    ));
    for (index, (label, values)) in cells.into_iter().enumerate() {
        let block = Block::bordered()
            .border_style(Style::default().fg(theme.border))
            .style(Style::default().bg(theme.surface));
        let inner = block.inner(columns[index]);
        frame.render_widget(block, columns[index]);
        if inner.height == 0 || inner.width == 0 {
            continue;
        }
        let label_span = Span::styled(format!(" {label}"), Style::default().fg(theme.muted));
        let value_width: usize = values.iter().map(|span| span.width()).sum();
        let fill = (inner.width as usize).saturating_sub(label_span.width() + value_width + 1);
        let mut spans = vec![label_span, Span::raw(" ".repeat(fill))];
        spans.extend(values);
        spans.push(Span::raw(" "));
        frame.render_widget(Paragraph::new(Line::from(spans)), inner);
    }
}

fn chart(frame: &mut Frame, area: Rect, app: &App) {
    let theme = app.theme;
    let columns =
        Layout::horizontal([Constraint::Ratio(1, 2), Constraint::Ratio(1, 2)]).split(area);
    rate_box(
        frame,
        columns[0],
        app,
        "下行速率",
        &app.traffic_down,
        app.current_down,
        theme.accent,
    );
    rate_box(
        frame,
        columns[1],
        app,
        "上行速率",
        &app.traffic_up,
        app.current_up,
        theme.upload,
    );
}

fn rate_box(
    frame: &mut Frame,
    area: Rect,
    app: &App,
    title: &str,
    samples: &VecDeque<u64>,
    current: u64,
    color: ratatui::style::Color,
) {
    let theme = app.theme;
    let block = Block::bordered()
        .title(format!(" {title} "))
        .border_style(Style::default().fg(theme.border))
        .style(Style::default().bg(theme.surface));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height < 2 || inner.width == 0 {
        return;
    }
    let value_span = Span::styled(
        format!("{} ", widgets::format_speed(current)),
        Style::default().fg(color).add_modifier(Modifier::BOLD),
    );
    let value_width = value_span.width();
    let row = Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).split(inner)[1];
    let columns = Layout::horizontal([
        Constraint::Min(0),
        Constraint::Length(value_width as u16),
    ])
    .split(row);
    let chart_width = (columns[0].width as usize).saturating_sub(2);
    let bars = widgets::sparkline::render(samples, chart_width);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            format!(" {bars}"),
            Style::default().fg(color),
        ))),
        columns[0],
    );
    frame.render_widget(Paragraph::new(Line::from(value_span)), columns[1]);
}

fn node_block(frame: &mut Frame, area: Rect, app: &App) {
    let theme = app.theme;
    let (kind, origin) = {
        let store = lock_store(&app.store);
        (store.settings().core_type, store.summary().origin)
    };
    let version = if app.status.version.is_empty() {
        "—".to_string()
    } else {
        app.status.version.clone()
    };
    let pid = app
        .status
        .pid
        .map(|pid| pid.to_string())
        .unwrap_or_else(|| "—".to_string());
    let selected = app.nodes.iter().find(|node| node.selected);
    let (node_name, delay_text) = match selected {
        Some(node) => {
            let delay = match (node.delay, node.alive) {
                (Some(delay), Some(true)) => format!("{delay} ms"),
                (_, Some(false)) => "超时".to_string(),
                _ => "未测速".to_string(),
            };
            (node.name.clone(), delay)
        }
        None => ("尚未选择".to_string(), "—".to_string()),
    };
    let origin = origin.unwrap_or_else(|| "尚未配置".to_string());
    let rows = Layout::vertical([Constraint::Length(3), Constraint::Length(3)]).split(area);
    let first = [
        widgets::info_grid::InfoCell::new("核心类型", kind.label()),
        widgets::info_grid::InfoCell::new("核心版本", version),
        widgets::info_grid::InfoCell::new("进程号", pid),
    ];
    widgets::info_grid::row(frame, rows[0], theme, &first);
    let second = [
        widgets::info_grid::InfoCell::new("订阅来源", origin),
        widgets::info_grid::InfoCell::new("当前节点", node_name),
        widgets::info_grid::InfoCell::new("转发延迟", delay_text),
    ];
    widgets::info_grid::row(frame, rows[1], theme, &second);
}

fn logs(frame: &mut Frame, area: Rect, app: &App) {
    let theme = app.theme;
    let block = Block::bordered()
        .title(" 运行日志 ")
        .border_style(Style::default().fg(theme.border))
        .style(Style::default().bg(theme.surface));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 {
        return;
    }
    let capacity = inner.height as usize;
    let base_limit = (inner.width as usize).saturating_sub(10);
    let lines: Vec<Line> = app
        .logs
        .iter()
        .take(capacity)
        .map(|entry| {
            let color = match entry.level.as_str() {
                "error" => theme.danger,
                "warn" => theme.warn,
                _ => theme.fg,
            };
            let mut spans = vec![Span::styled(
                format!("{} ", widgets::format_time(&entry.timestamp)),
                Style::default().fg(theme.faint),
            )];
            let tag_width = 8 + 1;
            let (label, tag_color) = match entry.chain.as_deref() {
                Some("DIRECT") => ("[DIRECT]", theme.success),
                Some("PROXY") => ("[PROXY]", theme.danger),
                _ => ("", theme.muted),
            };
            let reserved = if label.is_empty() {
                0
            } else {
                spans.push(Span::styled(
                    format!("{label:<8} "),
                    Style::default().fg(tag_color),
                ));
                tag_width
            };
            spans.push(Span::styled(
                widgets::truncate_width(&entry.message, base_limit.saturating_sub(reserved)),
                Style::default().fg(color),
            ));
            Line::from(spans)
        })
        .collect();
    if lines.is_empty() {
        frame.render_widget(
            Paragraph::new("暂无运行日志").style(Style::default().fg(theme.muted)),
            inner,
        );
        return;
    }
    frame.render_widget(Paragraph::new(lines), inner);
}
