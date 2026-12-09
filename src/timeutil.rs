use std::time::{SystemTime, UNIX_EPOCH};

/// Format the current UTC wall-clock time as an RFC 3339 timestamp with nanosecond precision.
pub fn now_utc_rfc3339() -> String {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format_unix_rfc3339(duration.as_secs(), duration.subsec_nanos())
}

/// Format Unix seconds and subsecond nanoseconds as an RFC 3339 UTC string.
/// Uses Howard Hinnant's civil-from-days conversion to avoid external calendar crates.
pub fn format_unix_rfc3339(unix_secs: u64, subsec_nanos: u32) -> String {
    let days_since_epoch = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;

    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let (year, month, day) = civil_from_days(days_since_epoch);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:09}Z",
        year, month, day, hour, minute, second, subsec_nanos
    )
}

/// Return UTC `(year, month, day)` offset by `delta_days` from today.
pub fn utc_date_offset_days(delta_days: i64) -> (i32, u8, u8) {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let days = (duration.as_secs() / 86_400) as i64 + delta_days;
    let (year, month, day) = civil_from_days(days);
    (year as i32, month as u8, day as u8)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::format_unix_rfc3339;

    #[test]
    fn formats_unix_epoch_and_known_dates() {
        assert_eq!(format_unix_rfc3339(0, 0), "1970-01-01T00:00:00.000000000Z");
        // 2026-12-09T02:36:32.123456789Z = 1796783792 seconds since epoch
        assert_eq!(
            format_unix_rfc3339(1_796_783_792, 123_456_789),
            "2026-12-09T02:36:32.123456789Z"
        );
        // Leap day 2024-02-29T23:59:59.000000001Z = 1709251199
        assert_eq!(
            format_unix_rfc3339(1_709_251_199, 1),
            "2024-02-29T23:59:59.000000001Z"
        );
    }
}
