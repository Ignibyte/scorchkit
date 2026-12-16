pub mod attack_chain;
pub mod attack_path;
pub mod dashboard;
pub mod diff;
pub mod html;
pub mod json;
pub mod pdf;
pub mod sarif;
pub mod terminal;

pub(crate) fn report_minute(stamp: scorchkit_time::UtcTimestamp) -> String {
    let (hour, minute, _) = stamp.as_hms();
    format!("{} {hour:02}:{minute:02}", stamp.date())
}

pub(crate) fn report_date(stamp: scorchkit_time::UtcTimestamp) -> String {
    let (_, _, second) = stamp.as_hms();
    format!("{}:{second:02} UTC", report_minute(stamp))
}

pub(crate) fn format_duration(
    start: scorchkit_time::UtcTimestamp,
    end: scorchkit_time::UtcTimestamp,
) -> String {
    let seconds = end.duration_since(start).whole_seconds();
    if seconds < 60 {
        format!("{seconds}s")
    } else {
        format!("{}m {}s", seconds / 60, seconds % 60)
    }
}
