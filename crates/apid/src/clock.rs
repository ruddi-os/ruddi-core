//! Time stamps as the API writes them (RFC 3339, UTC).

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use utoipa::openapi::schema::{KnownFormat, ObjectBuilder, SchemaFormat, Type};

const DAY: i64 = 86_400;

/// Unix seconds now.
pub fn now() -> i64 {
    now_ms().div_euclid(1000)
}

/// Unix milliseconds now.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// A point in time, in JSON an RFC 3339 string in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(i64);

impl Time {
    pub fn from_secs(secs: i64) -> Self {
        Self(secs.saturating_mul(1000))
    }

    pub fn from_ms(ms: i64) -> Self {
        Self(ms)
    }

    pub fn now() -> Self {
        Self(now_ms())
    }

    pub fn as_ms(self) -> i64 {
        self.0
    }

    /// Reads an RFC 3339 time, with any offset from UTC.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let number = |range: std::ops::Range<usize>| {
            let part = text.get(range)?;
            let digits = part.bytes().all(|b| b.is_ascii_digit());
            digits.then(|| part.parse::<i64>().ok()).flatten()
        };
        let is = |at: usize, any: &[u8]| text.as_bytes().get(at).is_some_and(|b| any.contains(b));
        if !(is(4, b"-") && is(7, b"-") && is(10, b"Tt ") && is(13, b":") && is(16, b":")) {
            return None;
        }
        let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
        let (h, m, s) = (number(11..13)?, number(14..16)?, number(17..19)?);
        let days = days(year, month, day);
        // A day such as 30 February comes back as another one. A leap
        // second counts as the last second of its minute.
        if civil(days) != (year, month, day) || h > 23 || m > 59 || s > 60 {
            return None;
        }
        let rest = text.get(19..)?;
        let (millis, zone) = match rest.strip_prefix('.') {
            None => (0, rest),
            Some(f) => {
                let end = f.find(|c: char| !c.is_ascii_digit())?;
                let (digits, zone) = f.split_at(end);
                let three: String = digits.chars().chain("000".chars()).take(3).collect();
                (three.parse().ok().filter(|_| end > 0)?, zone)
            }
        };
        let offset = match zone.as_bytes() {
            b"Z" | b"z" => 0,
            [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
                let start = text.len() - 5;
                let (h, m) = (number(start..start + 2)?, number(start + 3..start + 5)?);
                if h > 23 || m > 59 {
                    return None;
                }
                let minutes = h * 60 + m;
                if *sign == b'-' { -minutes } else { minutes }
            }
            _ => return None,
        };
        let secs = days * DAY + h * 3600 + (m - offset) * 60 + s.min(59);
        Some(Self(secs * 1000 + millis))
    }

    /// From an unsigned count as the daemons send it.
    pub fn from_unix(secs: u64) -> Self {
        Self::from_secs(i64::try_from(secs).unwrap_or(i64::MAX))
    }
}

impl std::fmt::Display for Time {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Years 0 to 9999, the range of RFC 3339.
        let ms = self.0.clamp(-62_167_219_200_000, 253_402_300_799_999);
        let (secs, milli) = (ms.div_euclid(1000), ms.rem_euclid(1000));
        let (days, second) = (secs.div_euclid(DAY), secs.rem_euclid(DAY));
        let (year, month, day) = civil(days);
        let (h, m, s) = (second / 3600, second / 60 % 60, second % 60);
        write!(f, "{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}")?;
        if milli != 0 {
            write!(f, ".{milli:03}")?;
        }
        f.write_str("Z")
    }
}

/// A date in the Gregorian calendar to days since 1970-01-01.
fn days(year: i64, month: i64, day: i64) -> i64 {
    // Counted from 0000-03-01, so that a leap day ends its year.
    let y = if month <= 2 { year - 1 } else { year };
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    y * 365 + y.div_euclid(4) - y.div_euclid(100) + y.div_euclid(400) + day_of_year - 719_468
}

/// Days since 1970-01-01 to a date in the Gregorian calendar.
fn civil(days: i64) -> (i64, i64, i64) {
    // Counted from 0000-03-01, so that a leap day ends its year.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

impl Serialize for Time {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Time {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::parse(&text).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "{text:?} is not a time such as 2026-12-31T23:59:59Z"
            ))
        })
    }
}

impl utoipa::PartialSchema for Time {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        ObjectBuilder::new()
            .schema_type(Type::String)
            .format(Some(SchemaFormat::KnownFormat(KnownFormat::DateTime)))
            .description(Some("RFC 3339 time in UTC"))
            .into()
    }
}

impl utoipa::ToSchema for Time {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_times() {
        for (secs, text) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_399, "2000-02-28T23:59:59Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (1_709_164_800, "2024-02-29T00:00:00Z"),
            (1_798_761_599, "2026-12-31T23:59:59Z"),
            (-1, "1969-12-31T23:59:59Z"),
            (4_102_444_800, "2100-01-01T00:00:00Z"),
        ] {
            assert_eq!(Time::from_secs(secs).to_string(), text);
            assert_eq!(Time::parse(text), Some(Time::from_secs(secs)));
        }
        assert_eq!(
            Time::from_ms(1_709_164_800_070).to_string(),
            "2024-02-29T00:00:00.070Z"
        );
        assert_eq!(
            Time::from_unix(u64::MAX).to_string(),
            "9999-12-31T23:59:59.999Z"
        );
    }

    #[test]
    fn reads_times_as_others_write_them() {
        let ms = 1_709_164_800_070;
        for text in [
            "2024-02-29T00:00:00.070Z",
            "2024-02-29t00:00:00.0701234z",
            "2024-02-29T02:00:00.07+02:00",
            "2024-02-28 18:30:00.07-05:30",
        ] {
            assert_eq!(Time::parse(text), Some(Time::from_ms(ms)), "{text}");
        }
        for bad in [
            "",
            "2024-02-29",
            "2024-02-29T00:00Z",
            "2024-02-29T00:00:00",
            "2024-02-29T00:00:00.Z",
            "2023-02-29T00:00:00Z",
            "2024-13-01T00:00:00Z",
            "2024-00-01T00:00:00Z",
            "2024-02-29T24:00:00Z",
            "2024-02-29T00:00:00+0200",
            "2024-02-29T00:00:00+24:00",
            "+024-02-29T00:00:00Z",
            "2024-02-29T00:00:00ä",
        ] {
            assert_eq!(Time::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn every_day_follows_the_one_before() {
        let mut last = civil(-1);
        for day in 0..80_000 {
            let d = civil(day);
            let next_day = d.0 == last.0 && d.1 == last.1 && d.2 == last.2 + 1;
            let next_month = d.2 == 1 && (d.1 == last.1 + 1 || (d.1 == 1 && last.1 == 12));
            assert!(next_day || next_month, "{last:?} then {d:?}");
            assert_eq!(days(d.0, d.1, d.2), day);
            last = d;
        }
    }
}
