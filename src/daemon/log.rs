//! The daemon's log: one line per event, each starting with the UTC time.
//!
//! Lines go to stderr, which `process::launch` points at the log file. The
//! daemon logs only a handful of fixed events, so lines have no level, though
//! one that reports a problem starts with `error:` or `warning:`. Nothing that
//! a client sends is logged except the protocol and build of a client that
//! speaks another protocol, with the build cut to 64 characters.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// Log a line formatted as by `format!`.
// No caller until the server and lifecycle modules log events.
#[allow(unused_macros)]
macro_rules! log {
    ($($arg:tt)*) => {
        $crate::daemon::log::write_line(format_args!($($arg)*))
    };
}

#[allow(unused_imports)]
pub(crate) use log;

const SECONDS_PER_DAY: u64 = 24 * 60 * 60;

/// Write `message` to stderr as one line, after the current UTC time. A
/// write that fails is ignored, so a full disk can't stop the daemon.
pub fn write_line(message: fmt::Arguments<'_>) {
    let line = format!("{} {message}\n", timestamp(SystemTime::now()));
    // The test harness captures only what goes through the print macros,
    // which panic when a write fails.
    #[cfg(test)]
    eprint!("{line}");
    #[cfg(not(test))]
    {
        use std::io::Write;
        let _ = std::io::stderr().write_all(line.as_bytes());
    }
}

/// `time` as an RFC 3339 UTC timestamp with milliseconds, such as
/// `2026-12-08T16:00:00.000Z`. A time before 1970, which only a clock that's
/// set wrong gives, is shown as the start of 1970.
fn timestamp(time: SystemTime) -> String {
    let since_epoch = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = since_epoch.as_secs();
    let (year, month, day) = civil_from_days(seconds / SECONDS_PER_DAY);
    let of_day = seconds % SECONDS_PER_DAY;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        of_day / 3600,
        of_day % 3600 / 60,
        of_day % 60,
        since_epoch.subsec_millis()
    )
}

/// The year, month and day that is `days` days after 1970-01-01 in the
/// Gregorian calendar, by Howard Hinnant's `civil_from_days`. It counts from
/// 0000-03-01 instead, so each leap day ends its year, and in eras of 400
/// years, which all have the same number of days.
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    const DAYS_FROM_0000_03_01_TO_1970_01_01: u64 = 719_468;
    const DAYS_PER_ERA: u64 = 146_097;
    let days = days + DAYS_FROM_0000_03_01_TO_1970_01_01;
    let era = days / DAYS_PER_ERA;
    let day_of_era = days % DAYS_PER_ERA;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    // Months count from March, which is 0.
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    // January and February end the year that starts in March.
    let year = era * 400 + year_of_era + u64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::{civil_from_days, timestamp};

    #[test]
    fn timestamps_are_rfc_3339_utc_with_milliseconds() {
        for (millis, expected) in [
            (0, "1970-01-01T00:00:00.000Z"),
            (951_827_696_789, "2000-02-29T12:34:56.789Z"),
            (1_796_745_600_000, "2026-12-08T16:00:00.000Z"),
            // 2100 isn't a leap year.
            (4_107_542_399_000, "2100-02-28T23:59:59.000Z"),
            (4_107_542_400_000, "2100-03-01T00:00:00.000Z"),
            (253_402_300_799_999, "9999-12-31T23:59:59.999Z"),
        ] {
            assert_eq!(
                timestamp(UNIX_EPOCH + Duration::from_millis(millis)),
                expected
            );
        }
    }

    #[test]
    fn times_before_1970_show_as_its_start() {
        assert_eq!(
            timestamp(UNIX_EPOCH - Duration::from_secs(1)),
            "1970-01-01T00:00:00.000Z"
        );
    }

    /// Count the days one at a time for two 400-year eras, which covers
    /// every kind of year, and check each date.
    #[test]
    fn every_day_has_the_right_date() {
        let is_leap = |year: u64| {
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
        };
        let days_in = |year, month| match month {
            2 if is_leap(year) => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        let mut date = (1970, 1, 1);
        for days in 0..2 * 146_097 {
            assert_eq!(civil_from_days(days), date, "{days} days");
            let (year, month, day) = date;
            date = if day < days_in(year, month) {
                (year, month, day + 1)
            } else if month < 12 {
                (year, month + 1, 1)
            } else {
                (year + 1, 1, 1)
            };
        }
    }
}
