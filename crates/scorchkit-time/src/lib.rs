//! UTC timestamps shared by versioned `ScorchKit` records.

use std::{fmt, str::FromStr};

#[cfg(feature = "schema")]
use std::borrow::Cow;

#[cfg(feature = "schema")]
use schemars::{json_schema, JsonSchema, Schema, SchemaGenerator};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use time::{Date, Month, UtcDateTime};

/// A v1 UTC instant, including any recorded leap second.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct UtcTimestamp {
    // Keeping the whole second separate orders its leap second after all normal fractions.
    second: UtcDateTime,
    nanos: u32,
}

const BILLION: u32 = 1_000_000_000;
// The range already accepted by the v1 event reader.
const V1_YEARS: std::ops::RangeInclusive<i32> = -262_143..=262_142;

impl UtcTimestamp {
    /// The UTC instant at the start of 1970.
    pub const UNIX_EPOCH: Self = Self { second: UtcDateTime::UNIX_EPOCH, nanos: 0 };

    /// Read the system UTC clock for a new record.
    ///
    /// # Panics
    ///
    /// Panics if the system clock is outside the supported v1 calendar range.
    #[must_use]
    pub fn now() -> Self {
        Self::try_from(time::OffsetDateTime::now_utc())
            .unwrap_or_else(|error| panic!("system UTC clock: {error}"))
    }

    /// Construct from Unix seconds and nanoseconds. A leap second uses the preceding
    /// second and a nanosecond value from one billion through 1,999,999,999.
    #[must_use]
    pub fn from_unix_parts(seconds: i64, nanos: u32) -> Option<Self> {
        let second = UtcDateTime::from_unix_timestamp(seconds).ok()?;
        if !V1_YEARS.contains(&second.year())
            || nanos >= 2 * BILLION
            || (nanos >= BILLION && second.second() != 59)
        {
            return None;
        }
        Some(Self { second, nanos })
    }

    /// Return the UTC calendar date for display.
    #[must_use]
    pub const fn date(self) -> Date {
        self.second.date()
    }

    /// Return the UTC hour, minute, and second, including a recorded leap second of 60.
    #[must_use]
    pub const fn as_hms(self) -> (u8, u8, u8) {
        let (hour, minute, second) = self.second.as_hms();
        (hour, minute, if self.nanos >= BILLION { 60 } else { second })
    }

    /// Format a v1 report or digest timestamp with an explicit UTC offset.
    #[must_use]
    pub fn to_rfc3339(self) -> String {
        self.to_string().replace('Z', "+00:00")
    }

    /// Parse the RFC 3339 spelling used for v1 imports and signed validity windows.
    /// The v1 reader accepts a space between the date and clock and a Unicode minus in the offset.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid calendar instant or a timestamp outside this syntax.
    pub fn parse_from_rfc3339(value: &str) -> Result<Self, &'static str> {
        if has_rfc3339_layout(value) {
            return parse_timestamp(value).ok_or("invalid RFC 3339 timestamp");
        }
        Err("invalid RFC 3339 timestamp")
    }

    /// Signed elapsed time using the v1 calendar and its recorded leap seconds.
    #[must_use]
    pub fn duration_since(self, earlier: Self) -> time::Duration {
        // V1 subtracts calendar days and UTC times of day separately. A leap
        // second contributes to the interval when the later clock time crosses it.
        let clock = self.second.time();
        let previous = earlier.second.time();
        let correction = i64::from(clock > previous && earlier.nanos >= BILLION)
            - i64::from(clock < previous && self.nanos >= BILLION);
        (self.second - earlier.second)
            + time::Duration::seconds(correction)
            + time::Duration::nanoseconds(i64::from(self.nanos) - i64::from(earlier.nanos))
    }

    /// Shift this instant by a signed interval, retaining a recorded leap second
    /// while the result is within it. Returns `None` outside the v1 date range.
    #[must_use]
    pub fn checked_add(self, interval: time::Duration) -> Option<Self> {
        let billion = i128::from(BILLION);
        let mut nanos = i128::from(self.nanos) + interval.whole_nanoseconds();
        if self.nanos >= BILLION {
            // The recorded minute has an extra second before its next ordinary minute.
            if (billion..2 * billion).contains(&nanos) {
                return Some(Self { nanos: u32::try_from(nanos).ok()?, ..self });
            }
            if nanos >= 2 * billion {
                nanos -= billion;
            }
        }
        let seconds = i128::from(self.second.unix_timestamp()) + nanos.div_euclid(billion);
        Self::from_unix_parts(seconds.try_into().ok()?, nanos.rem_euclid(billion).try_into().ok()?)
    }

    /// Unix microseconds used by v1 triage identities. The v1 year limits fit in an i64.
    /// Fractional leap seconds map onto the following second on this scale.
    #[must_use]
    pub fn unix_microseconds(self) -> i64 {
        self.second.unix_timestamp() * 1_000_000 + i64::from(self.nanos / 1_000)
    }

    /// Get the Unix seconds and the leap-second-preserving nanosecond field.
    #[must_use]
    pub const fn unix_parts(self) -> (i64, u32) {
        (self.second.unix_timestamp(), self.nanos)
    }
}

impl TryFrom<time::OffsetDateTime> for UtcTimestamp {
    type Error = &'static str;

    fn try_from(value: time::OffsetDateTime) -> Result<Self, Self::Error> {
        Self::from_unix_parts(value.unix_timestamp(), value.nanosecond())
            .ok_or("timestamp outside the v1 range")
    }
}

// A leap second has no lossless representation in OffsetDateTime.
impl TryFrom<UtcTimestamp> for time::OffsetDateTime {
    type Error = time::error::ComponentRange;

    fn try_from(value: UtcTimestamp) -> Result<Self, Self::Error> {
        Ok(value.second.replace_nanosecond(value.nanos)?.into())
    }
}

impl fmt::Display for UtcTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (hour, minute, second) = self.as_hms();
        write!(f, "{}T{hour:02}:{minute:02}:{second:02}", self.date())?;
        let fraction = self.nanos % BILLION;
        if fraction != 0 {
            if fraction.is_multiple_of(1_000_000) {
                write!(f, ".{:03}", fraction / 1_000_000)?;
            } else if fraction.is_multiple_of(1_000) {
                write!(f, ".{:06}", fraction / 1_000)?;
            } else {
                write!(f, ".{fraction:09}")?;
            }
        }
        f.write_str("Z")
    }
}

// Consume only ASCII digits. The split always falls on a UTF-8 boundary.
fn digits<'a>(input: &mut &'a str, limit: usize) -> &'a str {
    let len = input.bytes().take(limit).take_while(u8::is_ascii_digit).count();
    let (number, rest) = input.split_at(len);
    *input = rest;
    number
}

// The archive reader also accepts unpadded fields, signed years and compact offsets.
// Check the stricter input grammar before sharing its calendar and leap-second conversion.
fn has_rfc3339_layout(value: &str) -> bool {
    let Some((clock, mut zone)) = value.split_at_checked(19) else { return false };
    if !clock.bytes().zip(b"0000-00-00T00:00:00").all(|(byte, field)| match field {
        b'0' => byte.is_ascii_digit(),
        b'T' => matches!(byte, b'T' | b't' | b' '),
        punctuation => byte == *punctuation,
    }) {
        return false;
    }
    if let Some(fraction) = zone.strip_prefix('.') {
        zone = fraction;
        if digits(&mut zone, usize::MAX).is_empty() {
            return false;
        }
    }
    if zone.eq_ignore_ascii_case("Z") {
        return true;
    }
    zone.strip_prefix(['+', '-', '−']).is_some_and(|offset| {
        matches!(offset.as_bytes(), [b'0'..=b'9', b'0'..=b'9', b':', b'0'..=b'9', b'0'..=b'9'])
    })
}

fn component(input: &mut &str, separator: char) -> Option<u8> {
    *input = input.trim_start().strip_prefix(separator)?.trim_start();
    digits(input, 2).parse().ok()
}

fn offset_seconds(zone: &str) -> Option<i64> {
    let zone = zone.trim();
    if zone.eq_ignore_ascii_case("Z") || zone.eq_ignore_ascii_case("UTC") {
        return Some(0);
    }
    let sign = zone.chars().next()?;
    let multiplier = match sign {
        '+' => 1,
        '-' | '−' => -1,
        _ => return None,
    };
    let mut rest = zone.strip_prefix(sign)?;
    let hours = digits(&mut rest, 2);
    // v1 also accepted compact offsets and whitespace as an offset separator.
    let minutes = rest.trim_start_matches(|c: char| c == ':' || c.is_whitespace());
    if hours.len() != 2 || minutes.len() != 2 || !minutes.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let hours: i64 = hours.parse().ok()?;
    let minutes: i64 = minutes.parse().ok()?;
    (hours < 24 && minutes < 60).then_some(multiplier * (3600 * hours + 60 * minutes))
}

fn parse_timestamp(value: &str) -> Option<UtcTimestamp> {
    let mut input = value.trim_start();
    let sign = input.chars().next()?;
    let signed = matches!(sign, '+' | '-');
    if signed {
        input = input.strip_prefix(sign)?;
    }
    let magnitude: i32 = digits(&mut input, if signed { usize::MAX } else { 4 }).parse().ok()?;
    let year = if sign == '-' { -magnitude } else { magnitude };
    if !V1_YEARS.contains(&year) {
        return None;
    }
    let month = Month::try_from(component(&mut input, '-')?).ok()?;
    let date = Date::from_calendar_date(year, month, component(&mut input, '-')?).ok()?;

    // Unlike intra-component whitespace, the date/time separator itself is literal.
    input = input.strip_prefix(['T', 't', ' '])?.trim_start();
    let hour = digits(&mut input, 2).parse().ok()?;
    let minute = component(&mut input, ':')?;
    let second = component(&mut input, ':')?;
    if second > 60 {
        return None;
    }
    let local = date.with_hms(hour, minute, second.min(59)).ok()?.as_utc();
    let mut nanos = u32::from(second == 60) * BILLION;
    if let Some(mut rest) = input.strip_prefix('.') {
        let fraction = digits(&mut rest, usize::MAX);
        if fraction.is_empty() {
            return None;
        }
        let mut place = BILLION / 10;
        for digit in fraction.bytes().take(9) {
            nanos += u32::from(digit - b'0') * place;
            place /= 10;
        }
        input = rest;
    }
    UtcTimestamp::from_unix_parts(local.unix_timestamp() - offset_seconds(input)?, nanos)
}

impl FromStr for UtcTimestamp {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        parse_timestamp(value).ok_or("invalid v1 timestamp")
    }
}

impl Serialize for UtcTimestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for UtcTimestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TimestampVisitor;

        impl de::Visitor<'_> for TimestampVisitor {
            type Value = UtcTimestamp;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a v1 date-time string with a UTC offset")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                value.parse().map_err(E::custom)
            }
        }
        deserializer.deserialize_str(TimestampVisitor)
    }
}

#[cfg(feature = "schema")]
impl JsonSchema for UtcTimestamp {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        "DateTime".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": "string", "format": "date-time" })
    }
}
