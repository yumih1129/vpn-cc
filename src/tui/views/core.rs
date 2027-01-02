use std::path::Path;

use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Padding, Paragraph};
use ratatui::Frame;

use crate::tui::app::{App, CdnRow, CoreField, InstallTarget, MirrorProbeState, UpdateState};
use crate::core::asset::AssetStatus;
use crate::core::CoreKind;
use crate::paths;
use crate::store::lock_store;
use crate::tui::cursor;
use crate::tui::layout::display_width;
use crate::tui::widgets::{info_grid, tail_fit, truncate_width};

pub fn render(frame: &mut Frame, area: Rect, app: &mut App) {
    let (lan_share, port) = lan_config(app);
    let entries = lan_entries(app, lan_share, port);
    let lan_want = 5 + entries.len().max(1) as u16;
    let storage_compact = area.height < 38;
    let storage_height = if storage_compact { 3 } else { 4 };
    let capture_height: u16 = 4;
    let base_height = 11 + capture_height + storage_height;
    let lan_room = area.height.saturating_sub(base_height + 3 + 5);
    let lan_height = if lan_room >= 3 {
        lan_want.min(lan_room)
    } else {
        0
    };
    let cdn_want = 6 + app.mirrors().len() as u16;
    let avail = area.height.saturating_sub(base_height + lan_height + 5);
    let cdn_height = cdn_want.min(avail).max(3);
    let mut constraints = vec![
        Constraint::Length(4),
        Constraint::Length(3),
        Constraint::Length(4),
        Constraint::Length(capture_height),
        Constraint::Length(storage_height),
        Constraint::Length(cdn_height),
        Constraint::Min(5),
    ];
    if lan_height > 0 {
        constraints.push(Constraint::Length(lan_height));
    }
    let chunks = Layout::vertical(constraints).split(area);
    info_block(frame, chunks[0], app);
    runtime_block(frame, chunks[1], app);
    platform_block(frame, chunks[2], app);
    capture_block(frame, chunks[3], app);
    storage_block(frame, chunks[4], app, storage_compact);
    cdn_block(frame, chunks[5], app);
    core_list_block(frame, chunks[6], app);
    if lan_height > 0 && chunks.len() > 7 {
        lan_block(frame, chunks[7], app);
    }
}

fn block_style(focused: bool, app: &App) -> Style {
    let theme = app.theme;
    Style::default().fg(if focused { theme.accent } else { theme.border })
}

fn display_path(path: &Path) -> String {
    let root = paths::layout_root();
    match path.strip_prefix(&root) {
        Ok(relative) if !relative.as_os_str().is_empty() => relative.display().to_string(),
        _ => path.display().to_string(),
    }
}

fn fit(text: String, limit: usize) -> String {
    truncate_width(&text, limit)
}

fn pad(text: &str, width: usize) -> String {
    let shown = truncate_width(text, width);
    let used = display_width(&shown);
    format!("{shown}{}", " ".repeat(width.saturating_sub(used)))
}

fn info_block(frame: &mut Frame, area: Rect, app: &App) {
    let theme = app.theme;
    let focused = matches!(app.core_focus, CoreField::Kind | CoreField::Dir);
    let block = Block::bordered()
        .title(" 核心信息 ")
        .border_style(block_style(focused, app))
        .style(Style::default().bg(theme.surface));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height < 2 {
        return;
    }
    let padded = Rect {
        x: inner.x + 1,
        width: inner.width.saturating_sub(2),
        height: inner.height,
        ..inner
    };
    if padded.width == 0 {
        return;
    }
    let rows = Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).split(padded);
    let kind = {
        let store = lock_store(&app.store);
        store.settings().core_type
    };
    let dir = paths::core_dir();
    let file_path = app.core.core_file_target(kind);
    let status = app.target_status(InstallTarget::Core(kind));
    let file_label = display_path(&file_path);

    let version = if app.core_version.is_empty() {
        "—".to_string()
    } else {
        app.core_version.clone()
    };
    let cells = |row: Rect| {
        let columns = Layout::horizontal([Constraint::Ratio(1, 2), Constraint::Ratio(1, 2)])
            .spacing(1)
            .split(row);
        (columns[0], columns[1])
    };
    let (kind_cell, status_cell) = cells(rows[0]);
    let (dir_cell, file_cell) = cells(rows[1]);
    let kind_selected = app.core_focus == CoreField::Kind;
    let dir_selected = app.core_focus == CoreField::Dir;
    let selected_label_style = Style::default()
        .fg(theme.accent)
        .add_modifier(Modifier::BOLD);

    let label = "核心类型：";
    let chips: Vec<(bool, String)> = CoreKind::ALL
        .iter()
        .map(|item| {
            (
                *item == kind,
                format!(
                    " {} {} ",
                    if *item == kind { "●" } else { "○" },
                    item.label()
                ),
            )
        })
        .collect();
    let chips_width: usize = chips
        .iter()
        .map(|(_, text)| display_width(text))
        .sum::<usize>()
        + chips.len().saturating_sub(1);
    let label_style = if kind_selected {
        selected_label_style
    } else {
        Style::default().fg(theme.muted)
    };
    let mut spans: Vec<Span> = vec![Span::styled(label, label_style)];
    let available = kind_cell.width as usize;
    if display_width(label) + chips_width <= available {
        for (index, (selected, text)) in chips.into_iter().enumerate() {
            if index > 0 {
                spans.push(Span::raw(" "));
            }
            spans.push(chip_span(selected, text, theme));
        }
    } else {
        let mut used = display_width(label);
        let mut clipped = false;
        for (index, (selected, text)) in chips.into_iter().enumerate() {
            let gap = usize::from(index > 0);
            if used + gap + display_width(&text) > available {
                clipped = true;
                break;
            }
            if gap > 0 {
                spans.push(Span::raw(" "));
                used += gap;
            }
            used += display_width(&text);
            spans.push(chip_span(selected, text, theme));
        }
        if clipped && used < available {
            spans.push(Span::styled("…", Style::default().fg(theme.muted)));
        }
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), kind_cell);
    let (version_value, version_style) = if app.core_version.is_empty() {
        (version.clone(), Style::default().fg(theme.muted))
    } else {
        (version.clone(), Style::default().fg(theme.fg))
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("核心版本：", Style::default().fg(theme.muted)),
            Span::styled(
                truncate_width(
                    &version_value,
                    (status_cell.width as usize).saturating_sub(display_width("核心版本：")),
                ),
                version_style,
            ),
        ])),
        status_cell,
    );

    let editing = app.core_dir_editing;
    let glyph = cursor::glyph(app.cursor_glyph_fallback);
    let dir_width = (dir_cell.width as usize).saturating_sub(display_width("核心目录："));
    let tail = if editing {
        tail_fit(&app.core_dir_input, dir_width.saturating_sub(1))
    } else {
        String::new()
    };
    let (dir_value, dir_style) = if editing {
        (format!("{tail}{glyph}"), Style::default().fg(theme.accent))
    } else {
        (
            truncate_width(&display_path(&dir), dir_width),
            Style::default().fg(theme.fg),
        )
    };
    if editing && !app.cursor_glyph_fallback && dir_cell.width > 0 {
        let offset = display_width("核心目录：") + display_width(&tail);
        let limit = dir_cell.width.saturating_sub(1) as usize;
        let cursor_x = dir_cell.x + offset.min(limit) as u16;
        frame.set_cursor_position(Position::new(cursor_x, dir_cell.y));
    }
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(
                "核心目录：",
                if dir_selected {
                    selected_label_style
                } else {
                    Style::default().fg(theme.muted)
                },
            ),
            Span::styled(dir_value, dir_style),
        ])),
        dir_cell,
    );
    let file_width = (file_cell.width as usize).saturating_sub(display_width("核心文件："));
    let (file_value, file_style) = match status {
        AssetStatus::Ready => (
            truncate_width(&file_label, file_width),
            Style::default().fg(theme.success),
        ),
        AssetStatus::Invalid => (
            truncate_width(&file_label, file_width),
            Style::default().fg(theme.danger),
        ),
        AssetStatus::Downloading if file_path.exists() => (
            truncate_width(&file_label, file_width),
            Style::default().fg(theme.accent),
        ),
        AssetStatus::Downloading => ("—".to_string(), Style::default().fg(theme.accent)),
        _ => ("—".to_string(), Style::default().fg(theme.danger)),
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("核心文件：", Style::default().fg(theme.muted)),
            Span::styled(file_value, file_style),
        ])),
        file_cell,
    );
    let caret_style = Style::default()
        .fg(theme.accent)
        .add_modifier(Modifier::BOLD);
    if kind_selected && inner.x > 0 {
        frame.render_widget(
            Paragraph::new(Span::styled("›", caret_style)),
            Rect {
                x: inner.x,
                y: rows[0].y,
                width: 1,
                height: 1,
            },
        );
    }
    if dir_selected && inner.x > 0 {
        frame.render_widget(
            Paragraph::new(Span::styled("›", caret_style)),
            Rect {
                x: inner.x,
                y: rows[1].y,
                width: 1,
                height: 1,
            },
        );
    }
}

fn chip_span(selected: bool, text: String, theme: crate::tui::theme::Theme) -> Span<'static> {
    if selected {
        Span::styled(
            text,
            Style::default()
                .fg(theme.ink)
                .bg(theme.accent)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(text, Style::default().fg(theme.muted))
    }
}

fn runtime_block(frame: &mut Frame, area: Rect, app: &App) {
    let kind = {
        let store = lock_store(&app.store);
        store.settings().core_type
    };
    let file_status = app.target_status(InstallTarget::Core(kind));
    let status = &app.status;
    let port_focused = app.core_focus == CoreField::Port;
    let port_value = if app.port_editing {
        app.port_input.clone()
    } else {
        status.mixed_port.to_string()
    };
    let cells = [
        info_grid::InfoCell::new("文件状态", file_status.label())
            .short_label("状态")
            .value_color(asset_status_color(app, file_status)),
        info_grid::InfoCell::new("监听端口", port_value)
            .short_label("端口")
            .focused(port_focused)
            .editing(app.port_editing)
            .glyph_fallback(app.cursor_glyph_fallback),
        info_grid::InfoCell::new(
            "进程号",
            status
                .pid
                .map(|pid| pid.to_string())
                .unwrap_or_else(|| "—".to_string()),
        )
        .short_label("PID"),
    ];
    info_grid::row(frame, area, app.theme, &cells);
}

fn platform_block(frame: &mut Frame, area: Rect, app: &App) {
    let theme = app.theme;
    let block = Block::bordered()
        .title(" 系统平台 ")
        .border_style(block_style(false, app))
        .style(Style::default().bg(theme.surface));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height < 2 {
        return;
    }
    let padded = Rect {
        x: inner.x + 1,
        width: inner.width.saturating_sub(2),
        height: inner.height,
        ..inner
    };
    if padded.width == 0 {
        return;
    }
    let rows = Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).split(padded);
    let cells = |row: Rect| {
        let columns = Layout::horizontal([Constraint::Ratio(1, 2), Constraint::Ratio(1, 2)])
            .spacing(1)
            .split(row);
        (columns[0], columns[1])
    };
    let info = &app.platform_info;
    let pairs = [
        (
            rows[0],
            ("平台类型：", info.platform.as_str()),
            ("处理器：", info.cpu.as_str()),
        ),
        (
            rows[1],
            ("运行内存：", info.memory.as_str()),
            ("检测时间：", info.detected_at.as_str()),
        ),
    ];
    for (row, (left_label, left_value), (right_label, right_value)) in pairs {
        let (left_cell, right_cell) = cells(row);
        for (cell, label, value) in [
            (left_cell, left_label, left_value),
            (right_cell, right_label, right_value),
        ] {
            let width = (cell.width as usize).saturating_sub(display_width(label));
            let value_style = if value == "—" {
                Style::default().fg(theme.muted)
            } else {
                Style::default().fg(theme.fg)
            };
            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled(label, Style::default().fg(theme.muted)),
                    Span::styled(truncate_width(value, width), value_style),
                ])),
                cell,
            );
        }
    }
}

fn capture_block(frame: &mut Frame, area: Rect, app: &App) {
    use crate::config::CaptureMode;
    let theme = app.theme;
    let focused = app.core_focus == CoreField::Capture;
    let block = Block::bordered()
        .title(" 流量接管 ")
        .border_style(block_style(focused, app))
        .style(Style::default().bg(theme.surface));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height < 2 || inner.width < 2 {
        return;
    }
    let mode = {
        let store = lock_store(&app.store);
        store.settings().capture_mode
    };
    let rows = Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).split(inner);
    let options = [
        (CaptureMode::SystemProxy, "仅对遵循系统代理设置的应用生效"),
        (CaptureMode::Tun, "通过虚拟网卡按系统路由接管设备流量"),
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
            (format!(" ○ {label} "), Style::default().fg(theme.muted))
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

fn storage_block(frame: &mut Frame, area: Rect, app: &App, compact: bool) {
    let theme = app.theme;
    let focused = app.core_focus == CoreField::Storage;
    let block = Block::bordered()
        .title(" 存储位置 ")
        .border_style(block_style(focused, app))
        .style(Style::default().bg(theme.surface));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 || inner.width == 0 {
        return;
    }
    let padded = Rect {
        x: inner.x + 1,
        width: inner.width.saturating_sub(2),
        height: inner.height,
        ..inner
    };
    if padded.width == 0 {
        return;
    }
    let fields = crate::paths::StorageField::ALL;
    let selected = app.storage_selected.min(fields.len() - 1);
    let values: Vec<String> = fields
        .iter()
        .map(|field| crate::paths::storage_display_value(*field))
        .collect();
    let pairs: Vec<[usize; 2]> = if compact {
        let base = (selected / 2) * 2;
        vec![[base, (base + 1).min(fields.len() - 1)]]
    } else {
        vec![[0, 1], [2, 3]]
    };
    let row_heights: Vec<Constraint> = pairs
        .iter()
        .map(|_| Constraint::Length(1))
        .collect();
    let rows = Layout::vertical(row_heights).split(padded);
    let selected_style = Style::default()
        .fg(theme.accent)
        .add_modifier(Modifier::BOLD);
    let caret_style = Style::default()
        .fg(theme.accent)
        .add_modifier(Modifier::BOLD);
    let glyph = cursor::glyph(app.cursor_glyph_fallback);
    for (index, pair) in pairs.iter().enumerate() {
        let Some(row) = rows.get(index) else {
            continue;
        };
        let cells = Layout::horizontal([Constraint::Ratio(1, 2), Constraint::Ratio(1, 2)])
            .spacing(1)
            .split(*row);
        for (column, field_index) in pair.iter().enumerate() {
            let Some(cell) = cells.get(column) else {
                continue;
            };
            let field = fields[*field_index];
            let item_selected = focused && selected == *field_index;
            let editing = item_selected && app.storage_editing;
            let label = format!("{}：", field.label());
            let value_width = (cell.width as usize).saturating_sub(display_width(&label));
            let mut cursor_offset = None;
            let (value_text, value_style) = if editing {
                let tail = tail_fit(&app.storage_input, value_width.saturating_sub(1));
                cursor_offset = Some(display_width(&label) + display_width(&tail));
                (
                    format!("{tail}{glyph}"),
                    Style::default().fg(theme.accent),
                )
            } else {
                (
                    truncate_width(&values[*field_index], value_width),
                    Style::default().fg(theme.fg),
                )
            };
            let label_style = if item_selected {
                selected_style
            } else {
                Style::default().fg(theme.muted)
            };
            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled(label, label_style),
                    Span::styled(value_text, value_style),
                ])),
                *cell,
            );
            if let Some(offset) = cursor_offset {
                if !app.cursor_glyph_fallback && cell.width > 0 {
                    let limit = cell.width.saturating_sub(1) as usize;
                    let cursor_x = cell.x + offset.min(limit) as u16;
                    frame.set_cursor_position(Position::new(cursor_x, cell.y));
                }
            }
        }
        if focused && pair.contains(&selected) && inner.x > 0 {
            frame.render_widget(
                Paragraph::new(Span::styled("›", caret_style)),
                Rect {
                    x: inner.x,
                    y: row.y,
                    width: 1,
                    height: 1,
                },
            );
        }
    }
}

fn mode_line(app: &App, selected: bool, width: usize) -> Vec<Span<'static>> {
    let theme = app.theme;
    let mode = app.mirror_mode();
    let compact_chips = width < 56;
    let caret = if selected { "›" } else { " " };
    let mut spans: Vec<Span> = vec![
        Span::styled(caret, Style::default().fg(theme.accent)),
        Span::styled(
            "CDN 模式：",
            if selected {
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme.muted)
            },
        ),
    ];
    for (index, item) in crate::install::MirrorMode::ALL.iter().enumerate() {
        if index > 0 && !compact_chips {
            spans.push(Span::raw(" "));
        }
        let mark = if *item == mode { "●" } else { "○" };
        let text = if compact_chips {
            format!("{mark}{}", item.label())
        } else {
            format!(" {mark} {} ", item.label())
        };
        spans.push(chip_span(*item == mode, text, theme));
    }
    spans
}

fn cdn_block(frame: &mut Frame, area: Rect, app: &App) {
    let theme = app.theme;
    let focused = app.core_focus == CoreField::Cdn;
    let block = Block::bordered()
        .title(" CDN 加速 ")
        .border_style(block_style(focused, app))
        .style(Style::default().bg(theme.surface));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 || inner.width <= 2 {
        return;
    }
    let body = Rect {
        x: inner.x,
        y: inner.y,
        width: inner.width.saturating_sub(1),
        height: inner.height,
    };
    let width = body.width as usize;
    let caret_w = 1usize;
    let gap = 2usize;
    let label_w = width
        .saturating_sub(caret_w + 4 + gap)
        .saturating_sub(12)
        .clamp(10, 30);
    let mirror_status_w = width.saturating_sub(caret_w + label_w + 4 + gap);

    let mirrors = app.mirrors();
    let selected_row = app.cdn_rows().get(app.cdn_selected).copied();

    let mode_selected = focused && selected_row == Some(CdnRow::Mode);
    let mode_spans = mode_line(app, mode_selected, width);
    let mode_rect = Rect {
        x: body.x,
        y: body.y,
        width: body.width,
        height: 1,
    };
    frame.render_widget(Paragraph::new(Line::from(mode_spans)), mode_rect);
    let list_rect = Rect {
        x: body.x,
        y: body.y + 2,
        width: body.width,
        height: body.height.saturating_sub(2),
    };
    if list_rect.height == 0 {
        return;
    }

    let mut items: Vec<(Option<CdnRow>, Line)> = Vec::new();
    let mut edit_pos: Option<usize> = None;
    if width >= 60 {
        items.push((
            None,
            Line::from(vec![
                Span::raw(" "),
                Span::styled(pad("下载线路", label_w), Style::default().fg(theme.muted)),
                Span::raw(" ".repeat(gap)),
                Span::styled(pad("类型", 4), Style::default().fg(theme.muted)),
                Span::raw(" ".repeat(gap)),
                Span::styled(
                    pad("延迟", mirror_status_w),
                    Style::default().fg(theme.muted),
                ),
            ]),
        ));
    }
    let glyph = cursor::glyph(app.cursor_glyph_fallback);
    let edit_line = |input: &str| -> Line<'static> {
        let shown = tail_fit(
            &format!("{input}{glyph}"),
            width.saturating_sub(caret_w).max(1),
        );
        Line::from(vec![
            Span::styled("›", Style::default().fg(theme.accent)),
            Span::styled(shown, Style::default().fg(theme.accent)),
        ])
    };
    for (index, prefix) in mirrors.iter().enumerate() {
        let row = CdnRow::Mirror(index);
        if let Some(edit) = app
            .mirror_edit
            .as_ref()
            .filter(|edit| !edit.is_new && edit.index == index)
        {
            edit_pos = Some(items.len());
            items.push((Some(row), edit_line(&edit.input)));
            continue;
        }
        let selected = focused && selected_row == Some(row);
        let (status_text, status_style) = probe_text(app, prefix);
        items.push((
            Some(row),
            row_line(
                app,
                selected,
                &crate::install::mirror_label(prefix),
                "镜像",
                &status_text,
                status_style,
                label_w,
                mirror_status_w,
                gap,
            ),
        ));
    }
    if let Some(edit) = app.mirror_edit.as_ref().filter(|edit| edit.is_new) {
        edit_pos = Some(items.len());
        items.push((None, edit_line(&edit.input)));
    }
    {
        let row = CdnRow::Direct;
        let selected = focused && selected_row == Some(row);
        let (status_text, status_style) = probe_text(app, "");
        items.push((
            Some(row),
            row_line(
                app,
                selected,
                "GitHub 直连",
                "直连",
                &status_text,
                status_style,
                label_w,
                mirror_status_w,
                gap,
            ),
        ));
    }

    let visible = list_rect.height as usize;
    let selected_pos = selected_row.and_then(|row| {
        items
            .iter()
            .position(|(item_row, _)| *item_row == Some(row))
    });
    let selected_pos = selected_pos.or(edit_pos);
    let offset = match selected_pos {
        Some(pos) if pos >= visible => pos + 1 - visible,
        _ => 0,
    };
    let mut lines: Vec<Line> = items
        .iter()
        .skip(offset)
        .take(visible)
        .map(|(_, line)| line.clone())
        .collect();
    if let Some(pos) = selected_pos {
        if pos >= offset && pos - offset < lines.len() {
            let index = pos - offset;
            lines[index] = fill_selection(lines[index].clone(), inner.width as usize, theme);
        }
    }
    let row_rect = Rect {
        x: inner.x,
        y: list_rect.y,
        width: inner.width,
        height: list_rect.height,
    };
    frame.render_widget(Paragraph::new(lines), row_rect);
    if let Some(pos) = edit_pos {
        if !app.cursor_glyph_fallback && pos >= offset && pos - offset < visible {
            let input = app
                .mirror_edit
                .as_ref()
                .map(|edit| edit.input.clone())
                .unwrap_or_default();
            let shown = tail_fit(
                &format!("{input}{glyph}"),
                width.saturating_sub(caret_w).max(1),
            );
            let cursor_x = list_rect.x
                + (caret_w + display_width(&shown).saturating_sub(display_width(glyph))) as u16;
            let cursor_y = list_rect.y + (pos - offset) as u16;
            frame.set_cursor_position(Position::new(
                cursor_x.min(list_rect.x + list_rect.width.saturating_sub(1)),
                cursor_y,
            ));
        }
    }
}

fn core_list_block(frame: &mut Frame, area: Rect, app: &App) {
    let theme = app.theme;
    let focused = app.core_focus == CoreField::Download;
    let block = Block::bordered()
        .title(" 核心列表 ")
        .border_style(block_style(focused, app))
        .style(Style::default().bg(theme.surface));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 || inner.width == 0 {
        return;
    }
    let width = inner.width as usize;
    let name_w = 10usize;
    let gap = 2usize;
    let status_w = 10usize;
    let progress_w = 26usize;
    let wide = width >= 1 + name_w + gap + status_w + gap + 11 + gap + progress_w;
    let (status_w, tail_w) = if wide {
        let rest = width.saturating_sub(1 + name_w + gap + status_w + gap + gap + progress_w);
        (status_w, rest)
    } else {
        (width.saturating_sub(1 + name_w + gap), 0usize)
    };
    let mut items: Vec<(Option<usize>, Line)> = Vec::new();
    if wide {
        items.push((
            None,
            Line::from(vec![
                Span::raw(" "),
                Span::styled(pad("软件", name_w), Style::default().fg(theme.muted)),
                Span::raw(" ".repeat(gap)),
                Span::styled(pad("状态", status_w), Style::default().fg(theme.muted)),
                Span::raw(" ".repeat(gap)),
                Span::styled(pad("路径 / 操作", tail_w), Style::default().fg(theme.muted)),
                Span::raw(" ".repeat(gap)),
                Span::styled(pad("进度", progress_w), Style::default().fg(theme.muted)),
            ]),
        ));
    }
    let runtime_dir = paths::runtime_dir();
    for (index, target) in InstallTarget::ALL.iter().enumerate() {
        let selected = focused && app.list_selected == index;
        let status = app.target_status(*target);
        let installed = status.is_ready();
        let installing = app
            .install_tasks
            .iter()
            .find(|task| task.target == *target);
        let tail_text = match target {
            InstallTarget::Core(kind) => {
                display_path(&app.core.core_file_target(*kind))
            }
            InstallTarget::Geo => display_path(&runtime_dir.join("GeoSite.dat")),
        };
        let failed_reason = app
            .install_failed
            .iter()
            .find(|(failed_target, _)| failed_target == target)
            .map(|(_, reason)| reason.clone());
        let mut tail_is_error = false;
        let tail_text = if installing.is_some() {
            if selected {
                "Esc 取消".to_string()
            } else {
                "下载中…".to_string()
            }
        } else if let Some(reason) = failed_reason {
            tail_is_error = true;
            if reason.is_empty() {
                "下载失败".to_string()
            } else {
                format!("下载失败：{reason}")
            }
        } else if status == AssetStatus::Downloading {
            "下载中…".to_string()
        } else if installed {
            if selected {
                match app.update_state.get(target) {
                    Some(UpdateState::Newer { latest, .. }) => {
                        format!("按 u 更新 → {latest}")
                    }
                    Some(UpdateState::UpToDate(version)) => {
                        format!("已是最新 {version}")
                    }
                    Some(UpdateState::Checking) => "检查中…".to_string(),
                    Some(UpdateState::Unavailable(_)) => "版本未知（按 u 重试）".to_string(),
                    Some(UpdateState::NoVersion) => "按 u 重新下载（无版本号）".to_string(),
                    None if *target == InstallTarget::Geo => "按 u 重新下载 Geo 数据".to_string(),
                    None => "按 u 检查更新".to_string(),
                }
            } else {
                tail_text
            }
        } else if selected {
            if status == AssetStatus::Invalid {
                "Enter 重新下载".to_string()
            } else {
                "Enter 下载".to_string()
            }
        } else {
            String::new()
        };
        let status_text = status.label().to_string();
        let status_style = asset_status_style(app, status);
        let name_style = if selected {
            Style::default().fg(theme.fg).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.fg)
        };
        let caret_style = if selected {
            Style::default().fg(theme.accent)
        } else {
            Style::default().fg(theme.muted)
        };
        let tail_style = if tail_is_error {
            Style::default().fg(theme.danger)
        } else {
            Style::default().fg(theme.muted)
        };
        let mut spans = vec![
            Span::styled(if selected { "›" } else { " " }, caret_style),
            Span::styled(pad(target.label(), name_w), name_style),
            Span::raw(" ".repeat(gap)),
            Span::styled(pad(&status_text, status_w), status_style),
        ];
        if wide {
            let (percent, progress_style) = match installing {
                Some(task) => (task.percent.unwrap_or(0), Style::default().fg(theme.accent)),
                None if installed => (100u8, Style::default().fg(theme.success)),
                None => (0u8, Style::default().fg(theme.muted)),
            };
            let filled = ((percent as usize * 10 + 50) / 100).clamp(0, 10);
            let bar = format!("{}{}", "█".repeat(filled), "░".repeat(10 - filled));
            let speed = installing
                .filter(|_| percent < 100)
                .and_then(|task| task.speed.as_deref())
                .filter(|speed| !speed.is_empty());
            let progress_text = match speed {
                Some(speed) => format!("{bar} {percent:>3}% {speed}"),
                None => format!("{bar} {percent:>3}%"),
            };
            spans.push(Span::raw(" ".repeat(gap)));
            spans.push(Span::styled(pad(&tail_text, tail_w), tail_style));
            spans.push(Span::raw(" ".repeat(gap)));
            spans.push(Span::styled(
                pad(&progress_text, progress_w),
                progress_style,
            ));
        } else if !tail_text.is_empty() {
            spans.push(Span::raw(" ".repeat(gap)));
            spans.push(Span::styled(
                fit(
                    tail_text,
                    width.saturating_sub(1 + name_w + gap + status_w + gap),
                ),
                tail_style,
            ));
        }
        let line = Line::from(spans);
        let line = if selected {
            fill_selection(line, inner.width as usize, theme)
        } else {
            line
        };
        items.push((Some(index), line));
    }
    let visible = inner.height as usize;
    let selected_pos = items
        .iter()
        .position(|(row, _)| *row == Some(app.list_selected));
    let offset = match selected_pos {
        Some(pos) if pos >= visible => pos + 1 - visible,
        _ => 0,
    };
    let lines: Vec<Line> = items
        .iter()
        .skip(offset)
        .take(visible)
        .map(|(_, line)| line.clone())
        .collect();
    frame.render_widget(Paragraph::new(lines), inner);
}

#[allow(clippy::too_many_arguments)]
fn row_line(
    app: &App,
    selected: bool,
    label: &str,
    kind: &str,
    status_text: &str,
    status_style: Style,
    label_w: usize,
    status_w: usize,
    gap: usize,
) -> Line<'static> {
    let theme = app.theme;
    let name_style = if selected {
        Style::default().fg(theme.fg).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(theme.fg)
    };
    let caret_style = if selected {
        Style::default().fg(theme.accent)
    } else {
        Style::default().fg(theme.muted)
    };
    let line = Line::from(vec![
        Span::styled(if selected { "›" } else { " " }, caret_style),
        Span::styled(pad(label, label_w), name_style),
        Span::raw(" ".repeat(gap)),
        Span::styled(pad(kind, 4), Style::default().fg(theme.muted)),
        Span::raw(" ".repeat(gap)),
        Span::styled(fit(status_text.to_string(), status_w), status_style),
    ]);
    if selected {
        line.style(Style::default().bg(theme.highlight_bg).fg(theme.fg))
    } else {
        line
    }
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

fn asset_status_color(app: &App, status: AssetStatus) -> ratatui::style::Color {
    let theme = app.theme;
    match status {
        AssetStatus::Ready => theme.success,
        AssetStatus::Downloading => theme.accent,
        AssetStatus::Invalid => theme.danger,
        AssetStatus::NotReady => theme.muted,
    }
}

fn asset_status_style(app: &App, status: AssetStatus) -> Style {
    Style::default().fg(asset_status_color(app, status))
}

fn probe_text(app: &App, prefix: &str) -> (String, Style) {
    let theme = app.theme;
    match app.mirror_probe.get(prefix) {
        Some(MirrorProbeState::Probing) => {
            ("探测中…".to_string(), Style::default().fg(theme.accent))
        }
        Some(MirrorProbeState::Ok(millis)) => {
            (format!("✓ {millis} ms"), Style::default().fg(theme.success))
        }
        Some(MirrorProbeState::Failed(error)) => {
            (format!("✗ {error}"), Style::default().fg(theme.danger))
        }
        None => ("—".to_string(), Style::default().fg(theme.muted)),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LanTone {
    Ok,
    Muted,
    Warn,
}

fn lan_config(app: &App) -> (bool, u16) {
    let store = lock_store(&app.store);
    let settings = store.settings();
    (settings.lan_share, settings.mixed_port)
}

fn lan_entries(app: &App, lan_share: bool, port: u16) -> Vec<(String, String, LanTone)> {
    let running = app.status.running;
    if !lan_share {
        let (status, tone) = if running {
            ("可用", LanTone::Ok)
        } else {
            ("未启动", LanTone::Muted)
        };
        return vec![(format!("127.0.0.1:{port}"), status.to_string(), tone)];
    }
    app.lan_snapshot
        .addresses
        .iter()
        .map(|ip| {
            let (status, tone) = if !running {
                ("未启动", LanTone::Muted)
            } else {
                match app.lan_snapshot.firewall {
                    crate::lan::FirewallState::Allowed => ("可用", LanTone::Ok),
                    crate::lan::FirewallState::Blocked => ("未放行", LanTone::Warn),
                    crate::lan::FirewallState::Unknown => ("未知", LanTone::Muted),
                }
            };
            (format!("{ip}:{port}"), status.to_string(), tone)
        })
        .collect()
}

fn lan_tone_style(tone: LanTone, theme: crate::tui::theme::Theme) -> Style {
    match tone {
        LanTone::Ok => Style::default().fg(theme.success),
        LanTone::Muted => Style::default().fg(theme.muted),
        LanTone::Warn => Style::default().fg(theme.warn),
    }
}

fn lan_block(frame: &mut Frame, area: Rect, app: &App) {
    let theme = app.theme;
    let focused = app.core_focus == CoreField::Lan;
    let block = Block::bordered()
        .title(" 局域共享 ")
        .padding(Padding::horizontal(1))
        .border_style(block_style(focused, app))
        .style(Style::default().bg(theme.surface));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 || inner.width == 0 {
        return;
    }
    let (lan_share, port) = lan_config(app);
    let rows = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(1),
    ])
    .split(inner);
    let cols = Layout::horizontal([
        Constraint::Ratio(1, 3),
        Constraint::Ratio(1, 3),
        Constraint::Ratio(1, 3),
    ])
    .split(rows[0]);
    let chips = [(!lan_share, "未开启"), (lan_share, "已开启")];
    let label_style = if focused {
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(theme.muted)
    };
    let mut status_spans = vec![Span::styled("共享状态：", label_style)];
    for (selected, label) in chips {
        let dot = if selected { "●" } else { "○" };
        status_spans.push(chip_span(selected, format!(" {dot} {label} "), theme));
    }
    frame.render_widget(Paragraph::new(Line::from(status_spans)), cols[0]);
    if focused && inner.x > 0 {
        frame.render_widget(
            Paragraph::new(Span::styled(
                "›",
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            )),
            Rect {
                x: inner.x - 1,
                y: rows[0].y,
                width: 1,
                height: 1,
            },
        );
    }
    let listen = if lan_share {
        format!("0.0.0.0:{port}")
    } else {
        format!("127.0.0.1:{port}")
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("监听地址：", Style::default().fg(theme.muted)),
            Span::styled(listen, Style::default().fg(theme.fg)),
        ])),
        cols[1],
    );
    let (firewall, firewall_style) = match app.lan_snapshot.firewall {
        crate::lan::FirewallState::Allowed => ("已放行", Style::default().fg(theme.success)),
        crate::lan::FirewallState::Blocked => ("未放行", Style::default().fg(theme.warn)),
        crate::lan::FirewallState::Unknown => ("未知", Style::default().fg(theme.muted)),
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("防火墙：", Style::default().fg(theme.muted)),
            Span::styled(firewall, firewall_style),
        ])),
        cols[2],
    );

    let table_area = rows[2];
    let width = table_area.width as usize;
    let idx_w = 4usize;
    let gap = 2usize;
    let status_w = 10usize;
    let addr_w = width.saturating_sub(idx_w + gap + gap + status_w).max(10);
    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(vec![
        Span::styled(pad("序号", idx_w), Style::default().fg(theme.muted)),
        Span::raw(" ".repeat(gap)),
        Span::styled(pad("代理地址", addr_w), Style::default().fg(theme.muted)),
        Span::raw(" ".repeat(gap)),
        Span::styled(pad("代理状态", status_w), Style::default().fg(theme.muted)),
    ]));
    let entries = lan_entries(app, lan_share, port);
    if entries.is_empty() {
        lines.push(Line::from(vec![
            Span::styled(pad("—", idx_w), Style::default().fg(theme.muted)),
            Span::raw(" ".repeat(gap)),
            Span::styled(
                truncate_width("未检测到局域网地址", addr_w),
                Style::default().fg(theme.muted),
            ),
        ]));
    } else {
        for (index, (address, status, tone)) in entries.iter().enumerate() {
            lines.push(Line::from(vec![
                Span::styled(
                    pad(&(index + 1).to_string(), idx_w),
                    Style::default().fg(theme.muted),
                ),
                Span::raw(" ".repeat(gap)),
                Span::styled(
                    pad(&truncate_width(address, addr_w), addr_w),
                    Style::default().fg(theme.fg),
                ),
                Span::raw(" ".repeat(gap)),
                Span::styled(pad(status, status_w), lan_tone_style(*tone, theme)),
            ]));
        }
    }
    frame.render_widget(Paragraph::new(lines), table_area);
}
