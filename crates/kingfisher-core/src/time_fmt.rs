//! Lightweight pure-Rust UTC/offset timestamp formatting and parsing helpers.
//!
//! Shared across workspace crates so callers avoid pulling `jiff::fmt::strtime`,
//! `jiff::fmt::rfc2822`, and `jiff::fmt::temporal` formatting/parsing tables.

use std::fmt::Write as _;

const DAYS_OF_WEEK: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] =
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// Converts Unix epoch seconds to `(year, month 1..=12, day 1..=31, hour 0..=23, min 0..=59, sec 0..=59, weekday 0=Sun..6=Sat)`.
pub fn civil_from_unix_secs(secs: i64) -> (i32, u8, u8, u8, u8, u8, u8) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400) as u32;
    let hour = (rem / 3_600) as u8;
    let min = ((rem % 3_600) / 60) as u8;
    let sec = (rem % 60) as u8;
    // 1970-01-01 was Thursday (4).
    let weekday = (days + 4).rem_euclid(7) as u8;

    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + i64::from(m <= 2)) as i32;
    (year, m as u8, d as u8, hour, min, sec, weekday)
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Converts civil UTC date/time to Unix epoch seconds, validating calendar bounds.
pub fn unix_secs_from_civil(
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    min: u8,
    sec: u8,
) -> Option<i64> {
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || min > 59
        || sec > 59
    {
        return None;
    }
    // Howard Hinnant's days_from_civil algorithm.
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    days.checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec))
}

/// Formats UTC epoch seconds as RFC 7231 / HTTP IMF-fixdate (`"Wed, 21 Oct 2015 07:28:00 GMT"`).
#[inline(never)]
pub fn format_http_gmt(unix_secs: i64) -> String {
    let (y, mo, d, h, mi, s, wd) = civil_from_unix_secs(unix_secs);
    let mut out = String::with_capacity(29);
    let _ = write!(
        out,
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        DAYS_OF_WEEK[wd as usize],
        d,
        MONTHS[(mo - 1) as usize],
        y,
        h,
        mi,
        s
    );
    out
}

/// Formats UTC epoch seconds as AWS SigV4 timestamp (`"YYYYMMDDTHHMMSSZ"`).
#[inline(never)]
pub fn format_amz_date(unix_secs: i64) -> String {
    let (y, mo, d, h, mi, s, _) = civil_from_unix_secs(unix_secs);
    let mut out = String::with_capacity(16);
    let _ = write!(out, "{y:04}{mo:02}{d:02}T{h:02}{mi:02}{s:02}Z");
    out
}

/// Formats UTC epoch seconds as compact date (`"YYYYMMDD"`).
#[inline(never)]
pub fn format_ymd_compact(unix_secs: i64) -> String {
    let (y, mo, d, _, _, _, _) = civil_from_unix_secs(unix_secs);
    let mut out = String::with_capacity(8);
    let _ = write!(out, "{y:04}{mo:02}{d:02}");
    out
}

fn normalize_unix_subsec(unix_secs: i64, subsec_nanos: i32) -> (i64, u32) {
    if subsec_nanos < 0 {
        // `jiff::Timestamp` sign-normalizes pre-1970 subseconds toward zero
        // (e.g. `as_second() == 0, subsec_nanosecond() == -500_000_000` for
        // `1969-12-31T23:59:59.500Z`). Borrow 1 second so the wall clock and
        // fractional digits match the exact instant.
        let adj = subsec_nanos.saturating_add(1_000_000_000).clamp(0, 999_999_999) as u32;
        (unix_secs.saturating_sub(1), adj)
    } else {
        (unix_secs, subsec_nanos.min(999_999_999) as u32)
    }
}

fn push_subsec(out: &mut String, nanos: u32, precision: Option<usize>) {
    let prec = precision.unwrap_or(if nanos == 0 {
        0
    } else if nanos.is_multiple_of(1_000_000) {
        3
    } else if nanos.is_multiple_of(1_000) {
        6
    } else {
        9
    });
    let p = prec.min(9);
    if p > 0 {
        let div = 10u32.pow((9 - p) as u32);
        let _ = write!(out, ".{:0width$}", nanos / div, width = p);
    }
}

/// Formats UTC epoch seconds + subsec nanos as RFC 3339 with trailing `Z`.
/// `precision: None` selects AutoSi (`0`, `3`, `6`, or `9` fractional digits).
#[inline(never)]
pub fn format_rfc3339_utc(unix_secs: i64, subsec_nanos: i32, precision: Option<usize>) -> String {
    let (unix_secs, nanos) = normalize_unix_subsec(unix_secs, subsec_nanos);
    let (y, mo, d, h, mi, s, _) = civil_from_unix_secs(unix_secs);
    let mut out = String::with_capacity(32);
    let _ = write!(out, "{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}");
    push_subsec(&mut out, nanos, precision);
    out.push('Z');
    out
}

/// Formats epoch seconds + subsec nanos with numeric offset (`±HH:MM` or `±HH:MM:SS`) as RFC 3339.
/// `precision: None` selects AutoSi (`0`, `3`, `6`, or `9` fractional digits).
#[inline(never)]
pub fn format_rfc3339_offset(
    unix_secs: i64,
    subsec_nanos: i32,
    offset_secs: i32,
    precision: Option<usize>,
) -> String {
    let (unix_secs, nanos) = normalize_unix_subsec(unix_secs, subsec_nanos);
    let local_secs = unix_secs + i64::from(offset_secs);
    let (y, mo, d, h, mi, s, _) = civil_from_unix_secs(local_secs);
    let mut out = String::with_capacity(36);
    let _ = write!(out, "{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}");
    push_subsec(&mut out, nanos, precision);
    push_offset_colon(&mut out, offset_secs);
    out
}

fn push_offset_colon(out: &mut String, offset_secs: i32) {
    let sign = if offset_secs < 0 { '-' } else { '+' };
    let abs = offset_secs.unsigned_abs();
    let oh = abs / 3_600;
    let om = (abs % 3_600) / 60;
    let os = abs % 60;
    if os == 0 {
        let _ = write!(out, "{sign}{oh:02}:{om:02}");
    } else {
        let _ = write!(out, "{sign}{oh:02}:{om:02}:{os:02}");
    }
}

/// Formats epoch seconds + offset as `"YYYY-MM-DD HH:MM:SS +HH:MM"`.
#[inline(never)]
pub fn format_human_offset(unix_secs: i64, offset_secs: i32) -> String {
    let local_secs = unix_secs + i64::from(offset_secs);
    let (y, mo, d, h, mi, s, _) = civil_from_unix_secs(local_secs);
    let mut out = String::with_capacity(26);
    let _ = write!(out, "{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02} ");
    push_offset_colon(&mut out, offset_secs);
    out
}

/// Formats UTC epoch seconds as `"YYYY-MM-DD HH:MM:SS UTC"`.
#[inline(never)]
pub fn format_human_utc(unix_secs: i64) -> String {
    let (y, mo, d, h, mi, s, _) = civil_from_unix_secs(unix_secs);
    let mut out = String::with_capacity(23);
    let _ = write!(out, "{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02} UTC");
    out
}

fn parse_digits_u32(b: &[u8]) -> Option<u32> {
    if b.is_empty() {
        return None;
    }
    let mut v = 0u32;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u32::from(c - b'0'))?;
    }
    Some(v)
}

/// Parses strict `"YYYY-MM-DD"` into `(year, month, day)`.
pub fn parse_yyyy_mm_dd(s: &str) -> Option<(i32, u8, u8)> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let year = parse_digits_u32(&b[0..4])? as i32;
    let month = parse_digits_u32(&b[5..7])? as u8;
    let day = parse_digits_u32(&b[8..10])? as u8;
    if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return None;
    }
    Some((year, month, day))
}

fn parse_iso_date_time_prefix(s: &str) -> Option<(i64, i32, &str)> {
    let b = s.as_bytes();
    if b.len() < 16 {
        return None;
    }
    let (year, month, day) = parse_yyyy_mm_dd(s.get(0..10)?)?;
    if !matches!(b[10], b'T' | b't' | b' ') {
        return None;
    }
    if b[13] != b':' {
        return None;
    }
    let hour = parse_digits_u32(&b[11..13])? as u8;
    let min = parse_digits_u32(&b[14..16])? as u8;
    let mut pos = 16usize;
    let sec = if pos < b.len() && b[pos] == b':' {
        if pos + 3 > b.len() {
            return None;
        }
        let s_val = parse_digits_u32(&b[pos + 1..pos + 3])? as u8;
        pos += 3;
        s_val
    } else {
        0
    };
    let mut nanos = 0i32;
    if pos < b.len() && matches!(b[pos], b'.' | b',') {
        pos += 1;
        let start = pos;
        let mut scale = 100_000_000i32;
        while pos < b.len() && b[pos].is_ascii_digit() {
            if scale > 0 {
                nanos += i32::from(b[pos] - b'0') * scale;
                scale /= 10;
            }
            pos += 1;
        }
        if pos == start {
            return None;
        }
    }
    let civil_secs = unix_secs_from_civil(year, month, day, hour, min, sec)?;
    Some((civil_secs, nanos, &s[pos..]))
}

/// Parses an RFC 3339 / ISO 8601 timestamp with numeric offset (`Z`, `±HH:MM`, `±HHMM`, or `±HH`)
/// and optional trailing `[...]` IANA annotation, returning `(unix_secs, subsec_nanos, offset_secs)`.
#[inline(never)]
pub fn parse_rfc3339_with_offset(s: &str) -> Option<(i64, i32, i32)> {
    let (civil_secs, nanos, rest) = parse_iso_date_time_prefix(s)?;
    // Strip optional RFC 9557 `[Zone]` suffix.
    let tz = match rest.find('[') {
        Some(idx) if rest.ends_with(']') => &rest[..idx],
        Some(_) => return None,
        None => rest,
    };
    let offset_secs = if tz.eq_ignore_ascii_case("z") {
        0i32
    } else {
        let tb = tz.as_bytes();
        let sign = match *tb.first()? {
            b'+' => 1i32,
            b'-' => -1i32,
            _ => return None,
        };
        let digits = &tb[1..];
        let (oh, om, os) = match digits.len() {
            2 => (parse_digits_u32(digits)?, 0, 0),
            4 => (parse_digits_u32(&digits[0..2])?, parse_digits_u32(&digits[2..4])?, 0),
            5 if digits[2] == b':' => {
                (parse_digits_u32(&digits[0..2])?, parse_digits_u32(&digits[3..5])?, 0)
            }
            8 if digits[2] == b':' && digits[5] == b':' => (
                parse_digits_u32(&digits[0..2])?,
                parse_digits_u32(&digits[3..5])?,
                parse_digits_u32(&digits[6..8])?,
            ),
            _ => return None,
        };
        if oh > 23 || om > 59 || os > 59 {
            return None;
        }
        sign * (oh as i32 * 3_600 + om as i32 * 60 + os as i32)
    };
    let unix_secs = civil_secs.checked_sub(i64::from(offset_secs))?;
    Some((unix_secs, nanos, offset_secs))
}

/// Parses a naive ISO 8601 datetime (`YYYY-MM-DD[T| ]HH:MM[:SS[.fff]]`) without timezone as UTC.
#[inline(never)]
pub fn parse_naive_iso_datetime(s: &str) -> Option<(i64, i32)> {
    let (civil_secs, nanos, rest) = parse_iso_date_time_prefix(s)?;
    if !rest.is_empty() {
        return None;
    }
    Some((civil_secs, nanos))
}

/// Parses an RFC 2822 / HTTP IMF-fixdate timestamp (e.g. `"Wed, 21 Oct 2015 07:28:00 GMT"` or
/// `"Wed, 21 Oct 2015 07:28:00 +0000"`) into Unix epoch seconds.
#[inline(never)]
pub fn parse_rfc2822_unix_secs(s: &str) -> Option<i64> {
    let s = s.trim();
    let rest = match s.split_once(',') {
        Some((dow, after)) => {
            let dow = dow.trim();
            if !DAYS_OF_WEEK.iter().any(|d| d.eq_ignore_ascii_case(dow)) {
                return None;
            }
            after.trim_start()
        }
        None => s,
    };
    let mut parts = rest.split_ascii_whitespace();
    let day_raw = parts.next()?;
    if !(1..=2).contains(&day_raw.len()) {
        return None;
    }
    let day = u8::try_from(parse_digits_u32(day_raw.as_bytes())?).ok()?;
    let month_str = parts.next()?;
    let month = (MONTHS.iter().position(|m| m.eq_ignore_ascii_case(month_str))? + 1) as u8;
    let year_raw = parts.next()?;
    let year = match year_raw.len() {
        4 => parse_digits_u32(year_raw.as_bytes())? as i32,
        2 => {
            let y = parse_digits_u32(year_raw.as_bytes())? as i32;
            if y < 50 { 2000 + y } else { 1900 + y }
        }
        _ => return None,
    };
    let time_str = parts.next()?;
    let mut tparts = time_str.split(':');
    let hour_raw = tparts.next()?;
    let min_raw = tparts.next()?;
    if hour_raw.len() != 2 || min_raw.len() != 2 {
        return None;
    }
    let hour = u8::try_from(parse_digits_u32(hour_raw.as_bytes())?).ok()?;
    let min = u8::try_from(parse_digits_u32(min_raw.as_bytes())?).ok()?;
    let sec = match tparts.next() {
        Some(sv) => {
            if sv.len() != 2 {
                return None;
            }
            u8::try_from(parse_digits_u32(sv.as_bytes())?).ok()?
        }
        None => 0,
    };
    if tparts.next().is_some() {
        return None;
    }
    let tz = parts.next()?;
    // RFC 2822 allows an optional trailing parenthesized comment after the timezone
    // (e.g. `Wed, 21 Oct 2015 07:28:00 +0000 (UTC)`).
    if let Some(first_extra) = parts.next() {
        let mut depth = 0usize;
        let mut started = false;
        let mut finished = false;
        for token in std::iter::once(first_extra).chain(parts) {
            for ch in token.chars() {
                if finished {
                    return None;
                }
                match ch {
                    '(' => {
                        started = true;
                        depth += 1;
                    }
                    ')' => {
                        if depth == 0 {
                            return None;
                        }
                        depth -= 1;
                        if depth == 0 {
                            finished = true;
                        }
                    }
                    _ => {
                        if !started {
                            return None;
                        }
                    }
                }
            }
        }
        if !started || depth != 0 {
            return None;
        }
    }
    let offset_secs = match tz.to_ascii_uppercase().as_str() {
        "GMT" | "UTC" | "UT" | "Z" => 0i32,
        "EDT" => -4 * 3_600,
        "EST" | "CDT" => -5 * 3_600,
        "CST" | "MDT" => -6 * 3_600,
        "MST" | "PDT" => -7 * 3_600,
        "PST" => -8 * 3_600,
        _ => {
            let tb = tz.as_bytes();
            if tb.len() != 5 {
                return None;
            }
            let sign = match tb[0] {
                b'+' => 1i32,
                b'-' => -1i32,
                _ => return None,
            };
            let oh = parse_digits_u32(&tb[1..3])?;
            let om = parse_digits_u32(&tb[3..5])?;
            if oh > 23 || om > 59 {
                return None;
            }
            sign * (oh as i32 * 3_600 + om as i32 * 60)
        }
    };
    let civil = unix_secs_from_civil(year, month, day, hour, min, sec)?;
    civil.checked_sub(i64::from(offset_secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_formats_and_parsers() {
        // 2015-10-21T07:28:00Z = 1445412480
        let ts = 1_445_412_480i64;
        assert_eq!(format_http_gmt(ts), "Wed, 21 Oct 2015 07:28:00 GMT");
        assert_eq!(parse_rfc2822_unix_secs("Wed, 21 Oct 2015 07:28:00 GMT"), Some(ts));
        assert_eq!(parse_rfc2822_unix_secs("Wed, 21 Oct 2015 09:28:00 +0200"), Some(ts));
        assert_eq!(format_amz_date(ts), "20151021T072800Z");
        assert_eq!(format_ymd_compact(ts), "20151021");
        assert_eq!(format_rfc3339_utc(ts, 0, None), "2015-10-21T07:28:00Z");
        assert_eq!(format_rfc3339_utc(ts, 123_000_000, None), "2015-10-21T07:28:00.123Z");
        assert_eq!(format_rfc3339_offset(ts, 0, 0, None), "2015-10-21T07:28:00+00:00");
        assert_eq!(format_rfc3339_offset(ts, 0, -5 * 3_600, None), "2015-10-21T02:28:00-05:00");
        assert_eq!(format_human_offset(ts, 2 * 3_600), "2015-10-21 09:28:00 +02:00");
        assert_eq!(format_human_utc(ts), "2015-10-21 07:28:00 UTC");
        assert_eq!(parse_yyyy_mm_dd("2024-02-29"), Some((2024, 2, 29)));
        assert_eq!(parse_yyyy_mm_dd("2023-02-29"), None);
        assert_eq!(
            parse_rfc3339_with_offset("2015-10-21T09:28:00.5+02:00"),
            Some((ts, 500_000_000, 7_200))
        );
        assert_eq!(parse_rfc3339_with_offset("2015-10-21T09:28:00+0200"), Some((ts, 0, 7_200)));
        assert_eq!(parse_naive_iso_datetime("2015-10-21T07:28:00"), Some((ts, 0)));
        assert_eq!(parse_rfc2822_unix_secs("Wed, 277 Oct 2015 07:28:00 GMT"), None);
        assert_eq!(parse_rfc2822_unix_secs("Wed, 21 Oct 2015 263:28:00 GMT"), None);
        assert_eq!(parse_rfc2822_unix_secs("Wed, 21 Oct 2015 07:284:00 GMT"), None);
    }

    #[test]
    fn handles_pre_1970_subsecs_arbitrary_precision_subminute_offsets_and_rfc2822_comments() {
        assert_eq!(format_rfc3339_utc(0, -500_000_000, None), "1969-12-31T23:59:59.500Z");
        assert_eq!(format_rfc3339_utc(-1, -877_000_000, None), "1969-12-31T23:59:58.123Z");
        assert_eq!(
            format_rfc3339_offset(0, -500_000_000, 3_600, None),
            "1970-01-01T00:59:59.500+01:00"
        );

        assert_eq!(format_rfc3339_utc(0, 123_456_789, Some(1)), "1970-01-01T00:00:00.1Z");
        assert_eq!(format_rfc3339_utc(0, 123_456_789, Some(2)), "1970-01-01T00:00:00.12Z");
        assert_eq!(format_rfc3339_utc(0, 123_456_789, Some(4)), "1970-01-01T00:00:00.1234Z");
        assert_eq!(format_rfc3339_utc(0, 123_456_789, Some(8)), "1970-01-01T00:00:00.12345678Z");

        let parsed = parse_rfc3339_with_offset("2024-01-01T00:00:00+01:00:30").unwrap();
        assert_eq!(
            format_rfc3339_offset(parsed.0, parsed.1, parsed.2, None),
            "2024-01-01T00:00:00+01:00:30"
        );
        assert_eq!(format_human_offset(0, 3_630), "1970-01-01 01:00:30 +01:00:30");

        let ts = 1_445_412_480i64;
        assert_eq!(parse_rfc2822_unix_secs("Wed, 21 Oct 2015 07:28:00 +0000 (UTC)"), Some(ts));
        assert_eq!(
            parse_rfc2822_unix_secs("Wed, 21 Oct 2015 07:28:00 +0000 (Coordinated Universal Time)"),
            Some(ts)
        );
        assert_eq!(parse_rfc2822_unix_secs("Wed, 21 Oct 2015 07:28:00 +0000 UTC"), None);
        assert_eq!(parse_rfc2822_unix_secs("Wed, 21 Oct 2015 07:28:00 +0000 (UTC"), None);
    }
}
