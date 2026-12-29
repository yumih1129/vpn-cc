use ratatui::layout::{Alignment, Constraint, Layout, Position, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols::Marker;
use ratatui::text::{Line, Span};
use ratatui::widgets::canvas::{Canvas, Line as CanvasLine, Points};
use ratatui::widgets::{Block, Cell, Paragraph, Row, Table};
use ratatui::Frame;

use crate::app::App;
use crate::core::{DelayHistorySnapshot, DelayRange};
use crate::ui::cursor;
use crate::ui::layout::display_width;
use crate::ui::theme::Theme;
use crate::ui::widgets::{self, table};

const TABLE_WIDTHS: [Constraint; 6] = [
    Constraint::Percentage(29),
    Constraint::Percentage(8),
    Constraint::Percentage(29),
    Constraint::Percentage(12),
    Constraint::Percentage(10),
    Constraint::Percentage(12),
];
const OTHER_FILTERS_WIDTH: usize = 15 + 14 + 12 + 3;

fn node_column_width(area_width: u16, has_selection: bool) -> u16 {
    let table_inner = area_width.saturating_sub(2);
    let selection_width = if has_selection { 1 } else { 0 };
    let columns_area = table_inner.saturating_sub(selection_width);
    let widths = Layout::horizontal(TABLE_WIDTHS)
        .spacing(1)
        .split(Rect::new(0, 0, columns_area, 1));
    widths[0].width
}

pub fn render(frame: &mut Frame, area: Rect, app: &mut App) {
    let theme = app.theme;
    let trend_height = if area.height >= 28 { 13 } else { 11 };
    let chunks = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(3),
        Constraint::Length(1),
        Constraint::Length(trend_height),
    ])
    .split(area);
    let filtered = app.filtered_nodes();
    condition_box(frame, chunks[0], app, !filtered.is_empty());

    let rows: Vec<Row> = filtered
        .iter()
        .map(|index| {
            let node = &app.nodes[*index];
            let delay = match (node.delay, node.alive) {
                (Some(delay), Some(true)) => format!("{delay} ms"),
                (_, Some(false)) => "超时".to_string(),
                _ => "—".to_string(),
            };
            let status = if node.default {
                "默认"
            } else if node.backup {
                "备用"
            } else if node.alive == Some(true) {
                "可用"
            } else if node.alive == Some(false) {
                "不可用"
            } else {
                "未测速"
            };
            let marker = if node.selected { "● " } else { "○ " };
            let marker_style = if node.selected {
                Style::default().fg(theme.accent)
            } else {
                Style::default().fg(theme.muted)
            };
            let style = if node.selected {
                Style::default().fg(theme.success)
            } else if node.backup {
                Style::default().fg(theme.warn)
            } else {
                Style::default().fg(theme.fg)
            };
            Row::new(vec![
                Cell::from(Line::from(vec![
                    Span::styled(marker, marker_style),
                    Span::raw(widgets::truncate_width(&node.name, 28)),
                ])),
                Cell::from(node.kind.clone()),
                Cell::from(widgets::truncate_width(
                    &format!("{}:{}", node.server, node.port),
                    30,
                )),
                Cell::from(if node.tls {
                    format!("{}/TLS", node.network)
                } else {
                    node.network.clone()
                }),
                Cell::from(delay),
                Cell::from(status.to_string()),
            ])
            .style(style)
        })
        .collect();

    let progress = app.core.delay_test_progress();
    let title = if app.failover.both_unavailable {
        " 节点列表 · 默认与备用节点均不可用 ".to_string()
    } else if app.failover.switch_failed {
        " 节点列表 · 节点切换失败 ".to_string()
    } else if app.failover.migration_failed {
        " 节点列表 · 连接迁移失败 ".to_string()
    } else if app.failover.notice.is_some() {
        " 节点列表 · 节点检测提示 ".to_string()
    } else if progress.testing {
        format!(
            " 节点列表 · 测速中 {}/{}（可用 {}） ",
            progress.completed, progress.total, progress.alive
        )
    } else {
        " 节点列表 ".to_string()
    };
    let table = Table::new(rows, TABLE_WIDTHS)
        .header(table::header(&["节点", "协议", "服务器", "传输 / TLS", "延迟", "状态"]))
        .block(
            Block::bordered()
                .title(title)
                .border_style(Style::default().fg(if app.failover.has_alert() {
                    theme.danger
                } else {
                    theme.border
                }))
                .style(Style::default().bg(theme.surface)),
        )
        .row_highlight_style(
            Style::default()
                .bg(theme.highlight_bg)
                .fg(theme.fg)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("›");

    let selected = if filtered.is_empty() {
        None
    } else {
        Some(app.node_selected.min(filtered.len() - 1))
    };
    app.node_table.select(selected);
    frame.render_stateful_widget(table, chunks[1], &mut app.node_table);
    latency_trend(frame, chunks[3], app);
}

fn condition_box(frame: &mut Frame, area: Rect, app: &App, has_selection: bool) {
    let theme = app.theme;
    let block = Block::bordered()
        .title(" 搜索条件 ")
        .border_style(Style::default().fg(theme.border))
        .style(Style::default().bg(theme.surface));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 || inner.width <= 2 {
        return;
    }
    let inner = Rect {
        x: inner.x + 1,
        width: inner.width - 2,
        ..inner
    };
    let alive = app.nodes.iter().filter(|node| node.alive == Some(true)).count();
    let total = app.nodes.len();
    let detail = format!("可用 {alive} 个 · 共 {total} 个");
    let compact = format!("{alive} / {total}");
    let node_width = node_column_width(area.width, has_selection);
    let filters_width = node_width as usize + OTHER_FILTERS_WIDTH;
    let detail_visible = inner.width as usize >= filters_width + 1 + display_width(&detail);
    let right_width = if detail_visible {
        display_width(&detail)
    } else {
        display_width(&compact)
    } as u16;
    let body = Layout::horizontal([
        Constraint::Min(0),
        Constraint::Length(right_width),
    ])
    .spacing(1)
    .split(inner);
    let columns = Layout::horizontal([
        Constraint::Length(node_width),
        Constraint::Length(15),
        Constraint::Length(12),
        Constraint::Length(14),
    ])
    .spacing(1)
    .split(body[0]);

    let focused = app.search_active;
    let keyword = app.node_search.trim();
    let (search_value, search_style) = if !keyword.is_empty() {
        (
            format!(
                "{}{}",
                keyword,
                if focused {
                    cursor::glyph(app.cursor_glyph_fallback)
                } else {
                    ""
                }
            ),
            Style::default().fg(if focused { theme.accent } else { theme.fg }),
        )
    } else if focused {
        (
            "Enter 确认".to_string(),
            Style::default().fg(theme.accent),
        )
    } else {
        ("/ 搜索".to_string(), Style::default().fg(theme.muted))
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("节点：", Style::default().fg(theme.muted)),
            Span::styled(search_value, search_style),
        ])),
        columns[0],
    );
    if focused && !app.cursor_glyph_fallback && columns[0].width > 0 {
        let offset = display_width("节点：") + display_width(keyword);
        let limit = columns[0].width.saturating_sub(1) as usize;
        let cursor_x = columns[0].x + offset.min(limit) as u16;
        frame.set_cursor_position(Position::new(cursor_x, columns[0].y));
    }
    let protocol_label = if app.protocol_filter == "all" {
        "全部".to_string()
    } else {
        app.protocol_filter.clone()
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("协议：", Style::default().fg(theme.muted)),
            Span::styled(protocol_label, Style::default().fg(theme.fg)),
        ])),
        columns[1],
    );
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("状态：", Style::default().fg(theme.muted)),
            Span::styled(app.status_filter.label(), Style::default().fg(theme.fg)),
        ])),
        columns[2],
    );
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("排序：", Style::default().fg(theme.muted)),
            Span::styled(app.sort.label(), Style::default().fg(theme.fg)),
        ])),
        columns[3],
    );
    let right_spans = if detail_visible {
        vec![
            Span::styled("可用 ", Style::default().fg(theme.muted)),
            Span::styled(
                alive.to_string(),
                Style::default()
                    .fg(theme.success)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" 个 · 共 ", Style::default().fg(theme.muted)),
            Span::styled(total.to_string(), Style::default().fg(theme.fg)),
            Span::styled(" 个", Style::default().fg(theme.muted)),
        ]
    } else {
        vec![
            Span::styled(
                alive.to_string(),
                Style::default()
                    .fg(theme.success)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" / ", Style::default().fg(theme.muted)),
            Span::styled(total.to_string(), Style::default().fg(theme.fg)),
        ]
    };
    frame.render_widget(
        Paragraph::new(Line::from(right_spans)).alignment(Alignment::Right),
        body[1],
    );
}

fn latency_trend(frame: &mut Frame, area: Rect, app: &App) {
    let theme = app.theme;
    let block = Block::bordered()
        .title(" 延迟趋势 ")
        .border_style(Style::default().fg(theme.border))
        .style(Style::default().bg(theme.surface));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height < 5 || inner.width == 0 {
        return;
    }
    let wide = inner.width >= 84;
    let stats_height = if wide { 1 } else { 2 };
    let chunks = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(stats_height),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(2),
    ])
    .split(inner);
    let node_name = app
        .current_node()
        .map(|node| node.name)
        .unwrap_or_else(|| "—".to_string());
    let snapshot = app
        .node_delay_history
        .as_ref()
        .filter(|history| history.name == node_name);
    let metrics = history_metric_items(snapshot, theme);

    if wide {
        let header = Layout::horizontal([
            Constraint::Percentage(36),
            Constraint::Percentage(26),
            Constraint::Percentage(38),
        ])
        .spacing(1)
        .split(chunks[0]);
        render_field(
            frame,
            header[0],
            "节点名称：",
            node_name,
            Style::default()
                .fg(theme.fg)
                .add_modifier(Modifier::BOLD),
            theme,
        );
        render_metric_field(frame, header[1], &metrics[0], theme);
        render_field_spans(
            frame,
            header[2],
            "时间范围：",
            range_spans(app.node_delay_range, theme),
            theme,
        );
        let stats = Layout::horizontal([
            Constraint::Percentage(36),
            Constraint::Percentage(26),
            Constraint::Percentage(38),
        ])
        .spacing(1)
        .split(chunks[1]);
        for (index, metric) in metrics.iter().enumerate().skip(1) {
            render_metric_field(frame, stats[index - 1], metric, theme);
        }
    } else {
        let header = Layout::horizontal([
            Constraint::Percentage(42),
            Constraint::Percentage(58),
        ])
        .spacing(1)
        .split(chunks[0]);
        render_field(
            frame,
            header[0],
            "节点名称：",
            node_name,
            Style::default()
                .fg(theme.fg)
                .add_modifier(Modifier::BOLD),
            theme,
        );
        render_field_spans(
            frame,
            header[1],
            "时间范围：",
            range_spans(app.node_delay_range, theme),
            theme,
        );
        render_history_metrics(frame, chunks[1], &metrics, theme);
    }

    render_history_chart_header(frame, chunks[3], theme);
    render_history_chart(
        frame,
        chunks[4],
        snapshot,
        app.node_delay_range,
        theme,
    );
}

fn render_field(
    frame: &mut Frame,
    area: Rect,
    label: &str,
    value: String,
    value_style: Style,
    theme: Theme,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let label_span = Span::styled(label, Style::default().fg(theme.muted));
    let label_width = display_width(label);
    let available = (area.width as usize).saturating_sub(label_width + 1);
    if available == 0 {
        frame.render_widget(Paragraph::new(Line::from(label_span)), area);
        return;
    }
    let value = widgets::truncate_width(&value, available);
    let value_width = display_width(&value);
    let gap = (area.width as usize)
        .saturating_sub(label_width + value_width)
        .max(1);
    let line = Line::from(vec![
        label_span,
        Span::raw(" ".repeat(gap)),
        Span::styled(value, value_style),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

fn render_field_spans(
    frame: &mut Frame,
    area: Rect,
    label: &str,
    mut value: Vec<Span<'static>>,
    theme: Theme,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let label_span = Span::styled(label.to_string(), Style::default().fg(theme.muted));
    let label_width = display_width(label);
    let value_width: usize = value.iter().map(|span| span.width()).sum();
    let gap = (area.width as usize)
        .saturating_sub(label_width + value_width)
        .max(1);
    let mut spans = vec![label_span, Span::raw(" ".repeat(gap))];
    spans.append(&mut value);
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn range_spans(range: DelayRange, theme: Theme) -> Vec<Span<'static>> {
    let mut spans = Vec::new();
    for (index, item) in DelayRange::ALL.iter().enumerate() {
        if index > 0 {
            spans.push(Span::raw(" "));
        }
        let selected = *item == range;
        let text = if selected {
            format!("[{}]", item.code())
        } else {
            item.code().to_string()
        };
        let style = if selected {
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.muted)
        };
        spans.push(Span::styled(text, style));
    }
    spans
}

fn history_metric_items(
    snapshot: Option<&DelayHistorySnapshot>,
    theme: Theme,
) -> [(&'static str, String, Color); 4] {
    let current = match snapshot {
        Some(history) => match history.points.last() {
            Some(point) if !point.alive => "超时".to_string(),
            Some(point) => point
                .delay
                .map(|delay| format!("{delay} ms"))
                .unwrap_or_else(|| "—".to_string()),
            None => "—".to_string(),
        },
        None => "—".to_string(),
    };
    let average = snapshot
        .and_then(|history| history.average)
        .map(|delay| format!("{delay} ms"))
        .unwrap_or_else(|| "—".to_string());
    let p95 = snapshot
        .and_then(|history| history.p95)
        .map(|delay| format!("{delay} ms"))
        .unwrap_or_else(|| "—".to_string());
    let success = snapshot
        .and_then(|history| history.success_rate)
        .map(|rate| format!("{rate:.1}%"))
        .unwrap_or_else(|| "—".to_string());
    [
        ("当前延迟：", current, theme.fg),
        ("平均延迟：", average, theme.fg),
        ("P95：", p95, theme.fg),
        ("成功率：", success, theme.success),
    ]
}

fn render_metric_field(
    frame: &mut Frame,
    area: Rect,
    metric: &(&'static str, String, Color),
    theme: Theme,
) {
    render_field(
        frame,
        area,
        metric.0,
        metric.1.clone(),
        Style::default()
            .fg(metric.2)
            .add_modifier(Modifier::BOLD),
        theme,
    );
}

fn render_history_metrics(
    frame: &mut Frame,
    area: Rect,
    metrics: &[(&'static str, String, Color); 4],
    theme: Theme,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let rows = Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).split(area);
    for row in 0..2 {
        let columns = Layout::horizontal([Constraint::Ratio(1, 2); 2])
            .spacing(1)
            .split(rows[row]);
        for column in 0..2 {
            let index = row * 2 + column;
            let Some(metric) = metrics.get(index) else {
                continue;
            };
            render_metric_field(frame, columns[column], metric, theme);
        }
    }
}

fn render_history_chart_header(frame: &mut Frame, area: Rect, theme: Theme) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let legend_width = display_width("— 延迟  × 失败").min(area.width as usize) as u16;
    let columns = Layout::horizontal([
        Constraint::Min(0),
        Constraint::Length(legend_width),
    ])
    .spacing(1)
    .split(area);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            "趋势图",
            Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
        ))),
        columns[0],
    );
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("— 延迟", Style::default().fg(theme.success)),
            Span::raw("  "),
            Span::styled("× 失败", Style::default().fg(theme.danger)),
        ])),
        columns[1],
    );
}

fn render_history_chart(
    frame: &mut Frame,
    area: Rect,
    snapshot: Option<&DelayHistorySnapshot>,
    range: DelayRange,
    theme: Theme,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let Some(snapshot) = snapshot.filter(|history| !history.points.is_empty()) else {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "暂无历史数据，完成一次测速后自动记录",
                Style::default().fg(theme.muted),
            )))
            .alignment(Alignment::Center),
            area,
        );
        return;
    };
    let now = chrono::Local::now().timestamp();
    let start = now.saturating_sub(range.seconds());
    let mut segments: Vec<Vec<(f64, f64)>> = Vec::new();
    let mut current: Vec<(f64, f64)> = Vec::new();
    let mut failures: Vec<(f64, f64)> = Vec::new();
    let mut max_delay = 10u32;
    for point in &snapshot.points {
        if point.alive {
            if let Some(delay) = point.delay.filter(|delay| *delay > 0) {
                max_delay = max_delay.max(delay);
                current.push((point.at as f64, delay as f64));
                continue;
            }
        }
        if !current.is_empty() {
            segments.push(std::mem::take(&mut current));
        }
        failures.push((point.at as f64, 0.0));
    }
    if !current.is_empty() {
        segments.push(current);
    }
    if area.height < 2 {
        return;
    }
    let y_max = ((max_delay as f64) * 1.2).ceil().max(10.0);
    let y_top_label = format!("{}ms", y_max.round() as u32);
    let y_bottom_label = "0ms".to_string();
    let y_label_width = (display_width(&y_top_label)
        .max(display_width(&y_bottom_label))
        .max(4)
        + 1) as u16;
    let rows = Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).split(area);
    let plot_row = rows[0];
    let labels_row = rows[1];
    let columns = Layout::horizontal([
        Constraint::Length(y_label_width),
        Constraint::Min(1),
    ])
    .split(plot_row);
    let y_area = columns[0];
    let canvas_area = columns[1];
    if plot_row.height > 1 {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                y_top_label,
                Style::default().fg(theme.muted),
            )))
            .alignment(Alignment::Right),
            Rect {
                x: y_area.x,
                y: y_area.y,
                width: y_area.width,
                height: 1,
            },
        );
    }
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            y_bottom_label,
            Style::default().fg(theme.muted),
        )))
        .alignment(Alignment::Right),
        Rect {
            x: y_area.x,
            y: y_area.y + plot_row.height.saturating_sub(1),
            width: y_area.width,
            height: 1,
        },
    );
    let success_color = theme.success;
    let canvas = Canvas::default()
        .x_bounds([start as f64, now as f64])
        .y_bounds([0.0, y_max])
        .marker(Marker::Braille)
        .paint(|ctx| {
            for segment in &segments {
                ctx.draw(&Points {
                    coords: segment.as_slice(),
                    color: success_color,
                });
                for pair in segment.windows(2) {
                    ctx.draw(&CanvasLine {
                        x1: pair[0].0,
                        y1: pair[0].1,
                        x2: pair[1].0,
                        y2: pair[1].1,
                        color: success_color,
                    });
                }
            }
        });
    frame.render_widget(canvas, canvas_area);
    if canvas_area.width > 0 && canvas_area.height > 0 && !failures.is_empty() {
        let span = (now.saturating_sub(start)).max(1) as f64;
        let max_x = canvas_area.width.saturating_sub(1) as f64;
        let failure_y = canvas_area.y + canvas_area.height.saturating_sub(1);
        for (at, _) in &failures {
            let ratio = ((*at - start as f64) / span).clamp(0.0, 1.0);
            let x = canvas_area.x + (ratio * max_x).round() as u16;
            frame.buffer_mut().set_string(
                x,
                failure_y,
                "×",
                Style::default().fg(theme.danger),
            );
        }
    }
    let start_label = format_history_axis(start, range);
    let end_label = format_history_axis(now, range);
    let end_label = if end_label == start_label {
        String::new()
    } else {
        end_label
    };
    let label_columns = Layout::horizontal([
        Constraint::Length(y_label_width),
        Constraint::Min(1),
    ])
    .split(labels_row);
    let x_columns = Layout::horizontal([
        Constraint::Ratio(1, 2),
        Constraint::Ratio(1, 2),
    ])
    .split(label_columns[1]);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            start_label,
            Style::default().fg(theme.muted),
        ))),
        x_columns[0],
    );
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            end_label,
            Style::default().fg(theme.muted),
        )))
        .alignment(Alignment::Right),
        x_columns[1],
    );
}

fn format_history_axis(at: i64, range: DelayRange) -> String {
    let Some(stamp) = chrono::DateTime::from_timestamp(at, 0) else {
        return String::new();
    };
    let local = stamp.with_timezone(&chrono::Local);
    let pattern = if matches!(range, DelayRange::Hours6 | DelayRange::Hours24) {
        "%m-%d %H:%M"
    } else {
        "%H:%M"
    };
    local.format(pattern).to_string()
}
