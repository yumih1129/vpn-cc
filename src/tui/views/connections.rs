use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::widgets::{Block, Cell, Padding, Row, Table};
use ratatui::Frame;

use crate::tui::app::App;
use crate::config::ProxyMode;
use crate::tui::widgets::{self, table};

const COLUMNS: [Constraint; 8] = [
    Constraint::Percentage(22),
    Constraint::Percentage(13),
    Constraint::Percentage(6),
    Constraint::Percentage(24),
    Constraint::Percentage(17),
    Constraint::Percentage(6),
    Constraint::Percentage(6),
    Constraint::Percentage(6),
];

pub fn render(frame: &mut Frame, area: Rect, app: &mut App) {
    let theme = app.theme;
    let chunks = Layout::vertical([Constraint::Length(3), Constraint::Min(3)]).split(area);
    let summary = [
        widgets::info_grid::InfoCell::new("活动连接", app.conns.connections.len().to_string())
            .value_color(theme.active_connections),
        widgets::info_grid::InfoCell::new(
            "累计下载",
            widgets::format_bytes(app.conns.download_total),
        )
        .value_color(theme.accent),
        widgets::info_grid::InfoCell::new(
            "累计上传",
            widgets::format_bytes(app.conns.upload_total),
        )
        .value_color(theme.upload),
    ];
    widgets::info_grid::row(frame, chunks[0], theme, &summary);
    let widths = column_widths(area.width);
    let rows: Vec<Row> = app
        .conns
        .connections
        .iter()
        .map(|row| {
            let chain_text = if row.chains.is_empty() {
                "—".to_string()
            } else {
                row.chains
                    .iter()
                    .map(|chain| proxy_node_label(chain))
                    .collect::<Vec<_>>()
                    .join(" → ")
            };
            let (rule_text, rule_style) = if app.status.proxy_mode == ProxyMode::Global {
                (
                    "全局代理".to_string(),
                    Style::default().fg(theme.muted),
                )
            } else if let Some(rule) = row
                .rule
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                (rule.to_string(), Style::default().fg(theme.fg))
            } else {
                ("--".to_string(), Style::default().fg(theme.muted))
            };
            Row::new(vec![
                Cell::from(widgets::truncate_width(
                    &format!("{}:{}", row.host, row.port),
                    widths[0] as usize,
                )),
                Cell::from(widgets::truncate_width(&row.process, widths[1] as usize)),
                Cell::from(row.network.clone()),
                Cell::from(widgets::truncate_width(&rule_text, widths[3] as usize))
                    .style(rule_style),
                Cell::from(widgets::truncate_width(
                    &chain_text,
                    widths[4] as usize,
                )),
                Cell::from(if app.conns.bytes_known {
                    widgets::format_bytes(row.download)
                } else {
                    "—".to_string()
                }),
                Cell::from(if app.conns.bytes_known {
                    widgets::format_bytes(row.upload)
                } else {
                    "—".to_string()
                }),
                Cell::from(widgets::format_time(&row.start)),
            ])
            .style(Style::default().fg(theme.fg))
        })
        .collect();
    let table = Table::new(rows, COLUMNS)
        .header(table::header(&[
            "目标地址",
            "进程",
            "网络",
            "命中规则",
            "代理节点",
            "下载",
            "上传",
            "开始时间",
        ]))
        .block(
            Block::bordered()
                .title(" 连接列表 ")
                .padding(Padding::horizontal(1))
                .border_style(Style::default().fg(theme.border))
                .style(Style::default().bg(theme.surface)),
        );
    let table = table.row_highlight_style(
        Style::default()
            .bg(theme.highlight_bg)
            .fg(theme.fg)
            .add_modifier(Modifier::BOLD),
    );
    let selected = if app.conns.connections.is_empty() {
        None
    } else {
        Some(app.conn_selected.min(app.conns.connections.len() - 1))
    };
    app.conn_table.select(selected);
    frame.render_stateful_widget(table, chunks[1], &mut app.conn_table);
}

fn proxy_node_label(chain: &str) -> String {
    match chain.trim().to_ascii_uppercase().as_str() {
        "DIRECT" | "PASS" | "COMPATIBLE" => "直连".to_string(),
        "REJECT" | "REJECT-DROP" | "REJECT-TINYGIF" => "拒绝".to_string(),
        _ => chain.trim().to_string(),
    }
}

fn column_widths(area_width: u16) -> Vec<u16> {
    let width = area_width.saturating_sub(4);
    Layout::horizontal(COLUMNS)
        .spacing(1)
        .split(Rect::new(0, 0, width, 1))
        .iter()
        .map(|rect| rect.width)
        .collect()
}
