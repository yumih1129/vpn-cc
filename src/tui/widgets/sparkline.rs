use std::collections::VecDeque;

const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

pub fn render(values: &VecDeque<u64>, width: usize) -> String {
    if values.is_empty() || width == 0 {
        return String::new();
    }
    let collected: Vec<u64> = values.iter().copied().collect();
    let start = collected.len().saturating_sub(width);
    let slice = &collected[start..];
    let max = slice.iter().copied().max().unwrap_or(0).max(1) as f64;
    slice
        .iter()
        .map(|value| {
            let index = ((*value as f64 / max) * 7.0).round() as usize;
            BARS[index.min(BARS.len() - 1)]
        })
        .collect()
}
