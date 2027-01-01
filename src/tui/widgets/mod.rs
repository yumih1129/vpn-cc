pub mod dialog;
pub mod info_grid;
pub mod sparkline;
pub mod table;
pub mod toast;

use crate::tui::layout::{display_width, is_wide_char};

pub fn format_bytes(value: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut size = value as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{value} B")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

pub fn format_speed(value: u64) -> String {
    format!("{}/s", format_bytes(value))
}

pub fn format_time(timestamp: &str) -> String {
    timestamp
        .get(11..19)
        .map(|time| time.to_string())
        .unwrap_or_else(|| timestamp.to_string())
}

pub fn tail_fit(text: &str, limit: usize) -> String {
    if limit == 0 {
        return String::new();
    }
    if display_width(text) <= limit {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut used = 0usize;
    let mut start = chars.len();
    while start > 0 {
        let width = if is_wide_char(chars[start - 1]) { 2 } else { 1 };
        if used + width > limit {
            break;
        }
        used += width;
        start -= 1;
    }
    chars[start..].iter().collect()
}

pub fn truncate_width(text: &str, limit: usize) -> String {
    if limit == 0 {
        return String::new();
    }
    if display_width(text) <= limit {
        return text.to_string();
    }
    let mut output = String::new();
    let mut used = 0;
    for ch in text.chars() {
        let width = if is_wide_char(ch) { 2 } else { 1 };
        if used + width + 1 > limit {
            break;
        }
        output.push(ch);
        used += width;
    }
    output.push('…');
    output
}
