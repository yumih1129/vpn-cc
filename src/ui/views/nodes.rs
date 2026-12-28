use ratatui::layout::{Alignment, Constraint, Layout, Position, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Cell, Paragraph, Row, Table};
use ratatui::Frame;

use crate::app::App;
use crate::ui::cursor;
use crate::ui::layout::display_width;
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
    let chunks = Layout::vertical([Constraint::Length(3), Constraint::Min(3)]).split(area);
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
            let status = if node.default && node.selected {
                "默认 当前"
            } else if node.backup && node.selected {
                "备用 当前"
            } else if node.default {
                "默认"
            } else if node.backup {
                "备用"
            } else if node.selected {
                "当前"
            } else if node.alive == Some(true) {
                "可用"
            } else if node.alive == Some(false) {
                "不可用"
            } else {
                "未测速"
            };
            let style = if node.selected {
                Style::default().fg(theme.success)
            } else if node.backup {
                Style::default().fg(theme.warn)
            } else {
                Style::default().fg(theme.fg)
            };
            Row::new(vec![
                Cell::from(widgets::truncate_width(&node.name, 30)),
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
                Cell::from(status),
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
