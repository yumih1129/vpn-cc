use super::settings::{SUBSCRIPTION_REFRESH_DAILY_AT, SUBSCRIPTION_REFRESH_DAILY_HOUR};

pub fn now_iso() -> String {
    chrono::Local::now()
        .format("%Y-%m-%dT%H:%M:%S%.3f%:z")
        .to_string()
}

pub fn iso_after_secs(seconds: i64) -> String {
    (chrono::Local::now() + chrono::Duration::seconds(seconds))
        .format("%Y-%m-%dT%H:%M:%S%.3f%:z")
        .to_string()
}

fn local_datetime_for_hour(
    date: chrono::NaiveDate,
    hour: u32,
) -> Option<chrono::DateTime<chrono::Local>> {
    use chrono::TimeZone;
    let naive = date.and_hms_opt(hour.min(23), 0, 0)?;
    match chrono::Local.from_local_datetime(&naive) {
        chrono::LocalResult::Single(value) => Some(value),
        chrono::LocalResult::Ambiguous(first, _) => Some(first),
        chrono::LocalResult::None => {
            let mut candidate = naive;
            for _ in 0..6 {
                candidate += chrono::Duration::hours(1);
                if candidate.date() != date {
                    break;
                }
                match chrono::Local.from_local_datetime(&candidate) {
                    chrono::LocalResult::Single(value) => return Some(value),
                    chrono::LocalResult::Ambiguous(first, _) => return Some(first),
                    chrono::LocalResult::None => {}
                }
            }
            None
        }
    }
}

fn next_daily_local(
    hour: u32,
    now: chrono::DateTime<chrono::Local>,
) -> chrono::DateTime<chrono::Local> {
    let today = now.date_naive();
    for offset in 0..=3 {
        let Some(date) = today.checked_add_days(chrono::Days::new(offset)) else {
            continue;
        };
        if let Some(candidate) = local_datetime_for_hour(date, hour) {
            if candidate > now {
                return candidate;
            }
        }
    }
    now + chrono::Duration::hours(24)
}

pub fn next_refresh_at_for_hours_from(
    hours: u32,
    now: chrono::DateTime<chrono::Local>,
) -> Option<String> {
    if hours == 0 {
        return None;
    }
    let deadline = if hours == SUBSCRIPTION_REFRESH_DAILY_AT {
        next_daily_local(SUBSCRIPTION_REFRESH_DAILY_HOUR, now)
    } else {
        now + chrono::Duration::hours(i64::from(hours))
    };
    Some(deadline.format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string())
}

pub fn next_refresh_at_for_hours(hours: u32) -> Option<String> {
    next_refresh_at_for_hours_from(hours, chrono::Local::now())
}

