//! SOA serial selection policies shared by offline sign and the inline daemon.

use clap::ValueEnum;
use time::OffsetDateTime;

/// How to choose the next signed SOA serial.
///
/// Inline default is [`SerialPolicy::Increment`]. Offline `sign` default is
/// [`SerialPolicy::Keep`]. With [`SerialPolicy::Unixtime`], prefer
/// `publish_mode = "periodic"` and a short `publish_interval` (e.g. `1s`) so
/// secondary-visible publishes stay ≤ ~1 Hz.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum SerialPolicy {
    /// Leave the existing SOA serial unchanged (offline default).
    Keep,
    /// `last.wrapping_add(1)` (inline default).
    #[default]
    Increment,
    /// Wall-clock Unix seconds, or `last+1` when that would not advance.
    Unixtime,
    /// Classic `YYYYMMDDxx` (UTC). Spills past `xx=99` with `last+1` when needed.
    Yyyymmdd,
}

impl SerialPolicy {
    /// Parse a TOML / config token (`keep`, `increment`, `unixtime`, `yyyymmdd`).
    pub fn parse_config(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "keep" => Some(Self::Keep),
            "increment" | "" => Some(Self::Increment),
            "unixtime" | "unix" => Some(Self::Unixtime),
            "yyyymmdd" | "date" => Some(Self::Yyyymmdd),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Keep => "keep",
            Self::Increment => "increment",
            Self::Unixtime => "unixtime",
            Self::Yyyymmdd => "yyyymmdd",
        }
    }
}

/// Choose the next SOA serial for `policy` given the previous value and a
/// Unix timestamp (seconds). `now_unix <= 0` falls back to increment-style
/// behaviour for time-based policies.
pub fn next_serial(policy: SerialPolicy, last: u32, now_unix: i64) -> u32 {
    match policy {
        SerialPolicy::Keep => last,
        SerialPolicy::Increment => last.wrapping_add(1),
        SerialPolicy::Unixtime => next_unixtime(last, now_unix),
        SerialPolicy::Yyyymmdd => next_yyyymmdd(last, now_unix),
    }
}

/// Like [`next_serial`] using the current UTC wall clock for time-based policies.
pub fn next_serial_now(policy: SerialPolicy, last: u32) -> u32 {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    next_serial(policy, last, now)
}

fn next_unixtime(last: u32, now_unix: i64) -> u32 {
    if now_unix <= 0 {
        return last.wrapping_add(1);
    }
    let t = now_unix.min(u32::MAX as i64) as u32;
    if t > last {
        t
    } else {
        last.wrapping_add(1)
    }
}

fn next_yyyymmdd(last: u32, now_unix: i64) -> u32 {
    let Some(base) = yyyymmdd_base(now_unix) else {
        return last.wrapping_add(1);
    };
    // First publish of the UTC day (or jump forward onto the date scheme).
    if base > last {
        base
    } else {
        // Continue within the day, or spill past xx=99 (YYYYMMDD100, …).
        last.wrapping_add(1)
    }
}

/// `YYYYMMDD * 100` for the UTC calendar day of `now_unix`, or `None` if out of range.
fn yyyymmdd_base(now_unix: i64) -> Option<u32> {
    let dt = OffsetDateTime::from_unix_timestamp(now_unix).ok()?;
    let y = dt.year();
    if !(0..=9999).contains(&y) {
        return None;
    }
    let (month, day) = (u8::from(dt.month()) as u32, dt.day() as u32);
    let ymd = (y as u32)
        .checked_mul(10_000)?
        .checked_add(month * 100)?
        .checked_add(day)?;
    ymd.checked_mul(100)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keep_and_increment() {
        assert_eq!(next_serial(SerialPolicy::Keep, 42, 1_700_000_000), 42);
        assert_eq!(next_serial(SerialPolicy::Increment, 42, 0), 43);
        assert_eq!(next_serial(SerialPolicy::Increment, u32::MAX, 0), 0);
    }

    #[test]
    fn unixtime_advances_and_floors() {
        assert_eq!(
            next_serial(SerialPolicy::Unixtime, 100, 1_700_000_000),
            1_700_000_000
        );
        assert_eq!(
            next_serial(SerialPolicy::Unixtime, 1_700_000_050, 1_700_000_000),
            1_700_000_051
        );
        assert_eq!(
            next_serial(SerialPolicy::Unixtime, 1_700_000_000, 1_700_000_000),
            1_700_000_001
        );
    }

    #[test]
    fn yyyymmdd_day_start_and_spill() {
        // 2024-06-15 12:00:00 UTC
        let noon = 1_718_452_800;
        let base = yyyymmdd_base(noon).unwrap();
        assert_eq!(base, 2024061500);
        assert_eq!(next_serial(SerialPolicy::Yyyymmdd, 1, noon), base);
        assert_eq!(next_serial(SerialPolicy::Yyyymmdd, base, noon), base + 1);
        assert_eq!(
            next_serial(SerialPolicy::Yyyymmdd, base + 99, noon),
            base + 100,
            "spill past xx=99"
        );
    }

    #[test]
    fn parse_config_tokens() {
        assert_eq!(
            SerialPolicy::parse_config("unixtime"),
            Some(SerialPolicy::Unixtime)
        );
        assert_eq!(
            SerialPolicy::parse_config("YYYYMMDD"),
            Some(SerialPolicy::Yyyymmdd)
        );
        assert_eq!(
            SerialPolicy::parse_config("increment"),
            Some(SerialPolicy::Increment)
        );
        assert_eq!(SerialPolicy::parse_config("nope"), None);
    }
}
