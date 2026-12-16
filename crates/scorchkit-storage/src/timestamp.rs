//! `PostgreSQL` timestamp decoding for the public storage records.

use scorchkit_time::UtcTimestamp;
use sqlx::error::BoxDynError;
use sqlx::postgres::{PgTypeInfo, PgValueFormat, PgValueRef};
use sqlx::{Decode, Postgres, Type, ValueRef};
use time::{macros::format_description, OffsetDateTime};

pub struct PgTimestamp(Option<UtcTimestamp>);

impl Type<Postgres> for PgTimestamp {
    fn type_info() -> PgTypeInfo {
        <OffsetDateTime as Type<Postgres>>::type_info()
    }
}

impl Decode<'_, Postgres> for PgTimestamp {
    fn decode(value: PgValueRef<'_>) -> Result<Self, BoxDynError> {
        if value.is_null() {
            return Ok(Self(None));
        }
        let stamp = match value.format() {
            PgValueFormat::Binary => <OffsetDateTime as Decode<Postgres>>::decode(value)?,
            PgValueFormat::Text => parse_text(value.as_str()?)?,
        };
        Ok(Self(Some(stamp.try_into()?)))
    }
}

impl TryFrom<PgTimestamp> for UtcTimestamp {
    type Error = sqlx::error::UnexpectedNullError;

    fn try_from(value: PgTimestamp) -> Result<Self, Self::Error> {
        value.0.ok_or(sqlx::error::UnexpectedNullError)
    }
}

impl From<PgTimestamp> for Option<UtcTimestamp> {
    fn from(value: PgTimestamp) -> Self {
        value.0
    }
}

fn parse_text(input: &str) -> Result<OffsetDateTime, BoxDynError> {
    // PostgreSQL emits unsigned era years. The time parser uses signed astronomical years.
    let (stamp, before_ce) = input.strip_suffix(" BC").map_or((input, false), |s| (s, true));
    let (year, rest) = stamp.split_once('-').ok_or("missing PostgreSQL timestamp year")?;
    let normalized;
    let stamp = if before_ce || year.len() > 4 {
        let year = year.parse::<i32>()?;
        let year = if before_ce { 1_i32.checked_sub(year).ok_or("invalid BC year")? } else { year };
        normalized = format!("{year:+05}-{rest}");
        normalized.as_str()
    } else {
        stamp
    };

    // Both the fractional second and the minute/second parts of the offset can be absent.
    let format = format_description!(
        "[year]-[month]-[day] [hour]:[minute]:[second][optional [.[subsecond]]][offset_hour sign:mandatory][optional [:[offset_minute][optional [:[offset_second]]]]]"
    );
    Ok(OffsetDateTime::parse(stamp, format)?)
}
