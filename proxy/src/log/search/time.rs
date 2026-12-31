//! The times of a search of the records in the database: a count of microseconds since 1970-01-01T00:00:00Z, read from
//! and written as `2026-10-25T08:00:00.123456Z`.
//!
//! The text that is read is the form of the `ts` of a record: `YYYY-MM-DDTHH:MM:SS`, a fraction of 1 to 9 digits or
//! none, and `Z`. A fraction of more than 6 digits is cut to microseconds, which is what `timestamptz` of PostgreSQL
//! holds (`DATETIME(3)` of MySQL holds milliseconds, and the shipper stores the milliseconds the proxy wrote). The
//! years are 1000 to 9999, the years that every column of the database takes, so that a time never makes the database
//! refuse a statement. The text that is written always has 6 digits after the seconds.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::log::time::civil_from_days;

/// The microseconds in a second.
pub const SECOND: i64 = 1_000_000;
/// The microseconds in an hour.
pub const HOUR: i64 = 3600 * SECOND;
/// The microseconds in a day.
pub const DAY: i64 = 24 * HOUR;

/// 1000-01-01T00:00:00Z and 9999-12-31T23:59:59.999999Z, in microseconds since the epoch.
const FIRST: i64 = -30_610_224_000 * SECOND;
const LAST: i64 = 253_402_300_800 * SECOND - 1;

/// A time, in microseconds since 1970-01-01T00:00:00Z, within the years 1000 to 9999.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Micros(i64);

/// The parts of a time, as a database takes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parts {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub micro: u32,
}

fn is_leap(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in(year: i64, month: i64) -> i64 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// The days from 1970-01-01 to the date (proleptic Gregorian calendar).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The number that the digits of `text[from..to]` make; none if any of them is not a digit.
fn digits(text: &str, from: usize, to: usize) -> Option<i64> {
    let part = text.get(from..to)?;
    part.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| part.parse().ok())?
}

impl Micros {
    /// The first and the last time that a search can have.
    pub const FIRST: Micros = Micros(FIRST);
    pub const LAST: Micros = Micros(LAST);

    /// The time `micros` microseconds since the epoch. None: it is outside the years 1000 to 9999.
    pub fn from_epoch(micros: i64) -> Option<Micros> {
        (FIRST..=LAST).contains(&micros).then_some(Micros(micros))
    }

    /// The microseconds since the epoch.
    pub fn since_epoch(self) -> i64 {
        self.0
    }

    /// The time now, held to the years that a time can have.
    pub fn now() -> Micros {
        let since = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| i64::try_from(since.as_micros()).unwrap_or(LAST));
        Micros(since.clamp(FIRST, LAST))
    }

    /// This time moved by `delta` microseconds. None: the result is outside the years that a time can have.
    pub fn plus(self, delta: i64) -> Option<Micros> {
        Micros::from_epoch(self.0.checked_add(delta)?)
    }

    /// The microseconds from `earlier` to this time (negative if it is before).
    pub fn since(self, earlier: Micros) -> i64 {
        self.0 - earlier.0
    }

    /// The time that `text` holds (see the module comment). None: it is not such a time, or a part of it is out of
    /// range.
    pub fn parse(text: &str) -> Option<Micros> {
        let bytes = text.as_bytes();
        if !text.is_ascii() || !(20..=30).contains(&bytes.len()) || bytes[bytes.len() - 1] != b'Z' {
            return None;
        }
        for (at, sign) in [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')] {
            if bytes[at] != sign {
                return None;
            }
        }
        let (year, month, day) = (
            digits(text, 0, 4)?,
            digits(text, 5, 7)?,
            digits(text, 8, 10)?,
        );
        let (hour, minute, second) = (
            digits(text, 11, 13)?,
            digits(text, 14, 16)?,
            digits(text, 17, 19)?,
        );
        if !(1000..=9999).contains(&year)
            || !(1..=12).contains(&month)
            || day < 1
            || day > days_in(year, month)
            || hour > 23
            || minute > 59
            || second > 59
        {
            return None;
        }
        let fraction = &text[19..text.len() - 1];
        let micro = match fraction.strip_prefix('.') {
            None if fraction.is_empty() => 0,
            Some(digits) if (1..=9).contains(&digits.len()) => {
                // Every digit is looked at, also the 7th to the 9th, which are cut. The first 6 are kept, filled with
                // zeros when there are fewer.
                self::digits(digits, 0, digits.len())?;
                let kept = format!("{digits:0<6}");
                self::digits(&kept, 0, 6)?
            }
            _ => return None,
        };
        let seconds =
            days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second;
        Micros::from_epoch(seconds * SECOND + micro)
    }

    /// The time cut down to milliseconds, which is what the proxy writes and the search of the record files compares.
    pub fn floor_millis(self) -> Micros {
        Micros(self.0 - self.0.rem_euclid(1000))
    }

    /// The parts of the time.
    pub fn parts(self) -> Parts {
        let days = self.0.div_euclid(DAY);
        let rest = self.0.rem_euclid(DAY);
        let (year, month, day) = civil_from_days(days);
        // The values are within the years 1000 to 9999, so they fit their types.
        Parts {
            year: u16::try_from(year).unwrap_or(0),
            month: u8::try_from(month).unwrap_or(0),
            day: u8::try_from(day).unwrap_or(0),
            hour: u8::try_from(rest / HOUR).unwrap_or(0),
            minute: u8::try_from(rest % HOUR / (60 * SECOND)).unwrap_or(0),
            second: u8::try_from(rest % (60 * SECOND) / SECOND).unwrap_or(0),
            micro: u32::try_from(rest % SECOND).unwrap_or(0),
        }
    }

    /// The text of the time, with 6 digits after the seconds.
    pub fn text(self) -> String {
        let p = self.parts();
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}Z",
            p.year, p.month, p.day, p.hour, p.minute, p.second, p.micro
        )
    }
}

#[cfg(test)]
mod tests;
