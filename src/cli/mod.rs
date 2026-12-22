pub mod args;
#[cfg(feature = "storage")]
pub(crate) mod control_adapter;
#[cfg(feature = "control-api")]
pub mod control_api;
mod controls;
#[cfg(feature = "storage")]
pub mod db;
pub mod doctor;
#[cfg(feature = "storage")]
pub mod finding;
mod imported;
pub mod init;
#[cfg(feature = "storage")]
pub mod job;
mod pilot;
#[cfg(feature = "storage")]
pub mod project;
#[cfg(feature = "mcp")]
mod readiness;
pub mod runner;
#[cfg(feature = "storage")]
pub mod schedule;
#[cfg(feature = "mcp")]
pub mod serve;
mod status;
pub use status::read as read_status;
#[cfg(feature = "team")]
pub mod team;
#[cfg(feature = "storage")]
pub mod webhook;

#[cfg(feature = "storage")]
fn format_utc_minute(value: scorchkit_time::UtcTimestamp) -> crate::engine::error::Result<String> {
    let (seconds, _) = value.unix_parts();
    let utc = time::UtcDateTime::from_unix_timestamp(seconds)
        .map_err(|error| crate::engine::error::ScorchError::Config(error.to_string()))?;
    Ok(format!("{} {:02}:{:02} UTC", utc.date(), utc.hour(), utc.minute()))
}
