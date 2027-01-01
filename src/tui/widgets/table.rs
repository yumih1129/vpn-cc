use ratatui::widgets::{Cell, Row};

pub fn header(labels: &[&'static str]) -> Row<'static> {
    Row::new(labels.iter().map(|label| Cell::from(*label)))
}
