//! 纯文本光标编辑原语：字符索引光标 + 行级操作。
//! 光标以字符索引表示，字节偏移只在内部换算。

/// 按 '\n' 切分文本，保留末尾空行
pub fn split_lines(text: &str) -> Vec<&str> {
    text.split('\n').collect()
}

/// 文本字符数
pub fn char_len(text: &str) -> usize {
    text.chars().count()
}

/// 收敛光标到合法范围
pub fn clamp_cursor(text: &str, cursor: usize) -> usize {
    cursor.min(char_len(text))
}

fn byte_index(text: &str, cursor: usize) -> usize {
    text.char_indices()
        .nth(cursor)
        .map(|(index, _)| index)
        .unwrap_or(text.len())
}

fn char_index_at(text: &str, byte: usize) -> usize {
    text[..byte].chars().count()
}

fn line_starts(text: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (index, ch) in text.char_indices() {
        if ch == '\n' {
            starts.push(index + ch.len_utf8());
        }
    }
    starts
}

fn line_end(text: &str, starts: &[usize], line: usize) -> usize {
    if line + 1 < starts.len() {
        starts[line + 1] - 1
    } else {
        text.len()
    }
}

/// 光标所在行号与列号（列按字符计）
pub fn cursor_line_col(text: &str, cursor: usize) -> (usize, usize) {
    let cursor = clamp_cursor(text, cursor);
    let byte = byte_index(text, cursor);
    let starts = line_starts(text);
    let line = starts.iter().rposition(|start| *start <= byte).unwrap_or(0);
    let col = text[starts[line]..byte].chars().count();
    (line, col)
}

fn cursor_at_col(text: &str, line: usize, col: usize) -> usize {
    let starts = line_starts(text);
    if line >= starts.len() {
        return char_len(text);
    }
    let start = starts[line];
    let end = line_end(text, &starts, line);
    match text[start..end].char_indices().nth(col) {
        Some((offset, _)) => char_index_at(text, start + offset),
        None => char_index_at(text, end),
    }
}

/// 左移一字符
pub fn move_left(text: &str, cursor: usize) -> usize {
    clamp_cursor(text, cursor).saturating_sub(1)
}

/// 右移一字符
pub fn move_right(text: &str, cursor: usize) -> usize {
    (clamp_cursor(text, cursor) + 1).min(char_len(text))
}

/// 上移一行，返回新光标与目标列
pub fn move_up(text: &str, cursor: usize, goal: Option<usize>) -> (usize, Option<usize>) {
    let (line, col) = cursor_line_col(text, cursor);
    let goal = goal.unwrap_or(col);
    if line == 0 {
        return (clamp_cursor(text, cursor), Some(goal));
    }
    (cursor_at_col(text, line - 1, goal), Some(goal))
}

/// 下移一行，返回新光标与目标列
pub fn move_down(text: &str, cursor: usize, goal: Option<usize>) -> (usize, Option<usize>) {
    let (line, col) = cursor_line_col(text, cursor);
    let goal = goal.unwrap_or(col);
    let starts = line_starts(text);
    if line + 1 >= starts.len() {
        return (clamp_cursor(text, cursor), Some(goal));
    }
    (cursor_at_col(text, line + 1, goal), Some(goal))
}

/// 移到行首
pub fn move_home(text: &str, cursor: usize) -> usize {
    let (line, _) = cursor_line_col(text, cursor);
    let starts = line_starts(text);
    char_index_at(text, starts.get(line).copied().unwrap_or(0))
}

/// 移到行尾
pub fn move_end(text: &str, cursor: usize) -> usize {
    let (line, _) = cursor_line_col(text, cursor);
    let starts = line_starts(text);
    char_index_at(text, line_end(text, &starts, line))
}

/// 在光标处插入字符
pub fn insert_char(text: &mut String, cursor: &mut usize, value: char) {
    let position = clamp_cursor(text, *cursor);
    let byte = byte_index(text, position);
    text.insert(byte, value);
    *cursor = position + 1;
}

/// 在光标处插入字符串
pub fn insert_str(text: &mut String, cursor: &mut usize, value: &str) {
    if value.is_empty() {
        return;
    }
    let position = clamp_cursor(text, *cursor);
    let byte = byte_index(text, position);
    text.insert_str(byte, value);
    *cursor = position + value.chars().count();
}

/// 删除光标前一个字符，跨行时合并两行
pub fn delete_backward(text: &mut String, cursor: &mut usize) -> bool {
    let position = clamp_cursor(text, *cursor);
    if position == 0 {
        *cursor = 0;
        return false;
    }
    let byte = byte_index(text, position);
    let start = text[..byte]
        .char_indices()
        .last()
        .map(|(i, _)| i)
        .unwrap_or(0);
    text.replace_range(start..byte, "");
    *cursor = position - 1;
    true
}

/// 删除光标处字符，跨行时合并两行
pub fn delete_forward(text: &mut String, cursor: &mut usize) -> bool {
    let position = clamp_cursor(text, *cursor);
    let byte = byte_index(text, position);
    let length = text[byte..]
        .chars()
        .next()
        .map(|ch| ch.len_utf8())
        .unwrap_or(0);
    if length == 0 {
        *cursor = position;
        return false;
    }
    text.replace_range(byte..byte + length, "");
    true
}

/// 删除光标所在整行
pub fn delete_line(text: &mut String, cursor: &mut usize) -> bool {
    let position = clamp_cursor(text, *cursor);
    let (line, _) = cursor_line_col(text, position);
    let starts = line_starts(text);
    let start = starts[line];
    if line + 1 < starts.len() {
        let end = starts[line + 1];
        text.replace_range(start..end, "");
        *cursor = char_index_at(text, start);
    } else if line > 0 {
        let begin = start - 1;
        text.replace_range(begin..text.len(), "");
        *cursor = char_index_at(text, begin);
    } else {
        text.clear();
        *cursor = 0;
    }
    true
}

/// 清空光标所在行内容，保留换行
pub fn clear_line(text: &mut String, cursor: &mut usize) -> bool {
    let position = clamp_cursor(text, *cursor);
    let (line, _) = cursor_line_col(text, position);
    let starts = line_starts(text);
    let start = starts[line];
    let end = line_end(text, &starts, line);
    if start == end {
        *cursor = position;
        return false;
    }
    text.replace_range(start..end, "");
    *cursor = char_index_at(text, start);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "GEOSITE,private,DIRECT\nMATCH,PROXY";

    #[test]
    fn cursor_line_col_tracks_position() {
        assert_eq!(cursor_line_col(SAMPLE, 0), (0, 0));
        assert_eq!(cursor_line_col(SAMPLE, 6), (0, 6));
        assert_eq!(cursor_line_col(SAMPLE, 21), (0, 21));
        assert_eq!(cursor_line_col(SAMPLE, 22), (0, 22));
        assert_eq!(cursor_line_col(SAMPLE, 23), (1, 0));
        assert_eq!(cursor_line_col(SAMPLE, 25), (1, 2));
    }

    #[test]
    fn arrows_move_within_and_across_lines() {
        let mut cursor = char_len(SAMPLE);
        assert_eq!(cursor_line_col(SAMPLE, cursor), (1, 11));
        cursor = move_left(SAMPLE, cursor);
        assert_eq!(cursor_line_col(SAMPLE, cursor), (1, 10));
        let (cursor, goal) = move_up(SAMPLE, cursor, None);
        assert_eq!(cursor_line_col(SAMPLE, cursor), (0, 10));
        let (cursor, _) = move_down(SAMPLE, cursor, goal);
        assert_eq!(cursor_line_col(SAMPLE, cursor), (1, 10));
    }

    #[test]
    fn up_down_keep_goal_column() {
        let text = "longer line here\nab\nanother line";
        let (cursor, goal) = move_up(text, 24, None);
        assert_eq!(cursor_line_col(text, cursor), (1, 2));
        assert_eq!(goal, Some(4));
        let (cursor, _) = move_down(text, cursor, goal);
        assert_eq!(cursor_line_col(text, cursor), (2, 4));
    }

    #[test]
    fn home_and_end_jump_to_line_bounds() {
        assert_eq!(move_home(SAMPLE, 25), 23);
        assert_eq!(move_end(SAMPLE, 21), 22);
    }

    #[test]
    fn insert_and_delete_work_at_cursor() {
        let mut text = SAMPLE.to_string();
        let mut cursor = 0usize;
        insert_char(&mut text, &mut cursor, '#');
        assert_eq!(text, "#GEOSITE,private,DIRECT\nMATCH,PROXY");
        assert_eq!(cursor, 1);
        assert!(delete_backward(&mut text, &mut cursor));
        assert_eq!(text, SAMPLE);
        assert_eq!(cursor, 0);
        assert!(!delete_backward(&mut text, &mut cursor));
    }

    #[test]
    fn backspace_merges_lines() {
        let mut text = SAMPLE.to_string();
        let mut cursor = 23usize;
        assert!(delete_backward(&mut text, &mut cursor));
        assert_eq!(text, "GEOSITE,private,DIRECTMATCH,PROXY");
        assert_eq!(cursor, 22);
    }

    #[test]
    fn delete_forward_merges_lines() {
        let mut text = SAMPLE.to_string();
        let mut cursor = 22usize;
        assert!(delete_forward(&mut text, &mut cursor));
        assert_eq!(text, "GEOSITE,private,DIRECTMATCH,PROXY");
    }

    #[test]
    fn delete_line_removes_target_line() {
        let mut text = SAMPLE.to_string();
        let mut cursor = 0usize;
        assert!(delete_line(&mut text, &mut cursor));
        assert_eq!(text, "MATCH,PROXY");
        assert_eq!(cursor, 0);
    }

    #[test]
    fn delete_line_removes_last_line() {
        let mut text = SAMPLE.to_string();
        let mut cursor = 25usize;
        assert!(delete_line(&mut text, &mut cursor));
        assert_eq!(text, "GEOSITE,private,DIRECT");
        assert_eq!(cursor, 22);
    }

    #[test]
    fn clear_line_keeps_newline() {
        let mut text = SAMPLE.to_string();
        let mut cursor = 3usize;
        assert!(clear_line(&mut text, &mut cursor));
        assert_eq!(text, "\nMATCH,PROXY");
        assert_eq!(cursor, 0);
    }

    #[test]
    fn split_lines_keeps_trailing_empty_line() {
        assert_eq!(split_lines("a\nb"), vec!["a", "b"]);
        assert_eq!(split_lines("a\n"), vec!["a", ""]);
        assert_eq!(split_lines(""), vec![""]);
    }

    #[test]
    fn out_of_range_cursor_is_normalized() {
        let mut text = String::new();
        let mut cursor = 5usize;
        assert!(!delete_backward(&mut text, &mut cursor));
        assert_eq!(cursor, 0, "无效光标应被收敛到文本范围内");
        assert!(!delete_forward(&mut text, &mut cursor));
        assert_eq!(cursor, 0);
        assert!(!clear_line(&mut text, &mut cursor));
        assert_eq!(cursor, 0);

        insert_char(&mut text, &mut cursor, 'a');
        assert_eq!(text, "a");
        assert_eq!(cursor, 1, "插入后光标应落在新字符之后");
    }

    #[test]
    fn movement_clamps_out_of_range_cursor() {
        let text = "ab";
        assert_eq!(move_left(text, 9), 1);
        assert_eq!(move_right(text, 9), 2);
        assert_eq!(move_home(text, 9), 0);
        assert_eq!(move_end(text, 9), 2);
        assert_eq!(move_up(text, 9, None).0, 2);
        assert_eq!(move_down(text, 9, None).0, 2);
    }

    #[test]
    fn delete_forward_keeps_cursor_in_range() {
        let mut text = "ab".to_string();
        let mut cursor = 7usize;
        assert!(!delete_forward(&mut text, &mut cursor));
        assert_eq!(cursor, 2, "无效光标应被收敛到文本末尾");
    }
}
