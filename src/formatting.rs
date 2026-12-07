//! Small formatting helpers shared by CLI progress and reports.

use std::{fmt, time::Duration};

const SECS_PER_MINUTE: u64 = 60;
const SECS_PER_HOUR: u64 = 3_600;
const SECS_PER_DAY: u64 = 86_400;
const SECS_PER_WEEK: u64 = 7 * SECS_PER_DAY;
// Match humantime's calendar unit constants (30.44 days/month, 365.25 days/year).
const SECS_PER_MONTH: u64 = 2_630_016;
const SECS_PER_YEAR: u64 = 31_557_600;

/// Format a [`Duration`] in compact human-readable form (e.g., `0s`, `1m 23s 456ms`).
pub(crate) fn format_duration(duration: Duration) -> impl fmt::Display {
    FormattedDuration(duration)
}

struct FormattedDuration(Duration);

impl fmt::Display for FormattedDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secs = self.0.as_secs();
        let nanos = self.0.subsec_nanos();
        if secs == 0 && nanos == 0 {
            return f.write_str("0s");
        }

        let years = secs / SECS_PER_YEAR;
        let rem = secs % SECS_PER_YEAR;
        let months = rem / SECS_PER_MONTH;
        let rem = rem % SECS_PER_MONTH;
        let days = rem / SECS_PER_DAY;
        let rem = rem % SECS_PER_DAY;
        let hours = rem / SECS_PER_HOUR;
        let rem = rem % SECS_PER_HOUR;
        let minutes = rem / SECS_PER_MINUTE;
        let seconds = rem % SECS_PER_MINUTE;

        let millis = u64::from(nanos / 1_000_000);
        let micros = u64::from((nanos / 1_000) % 1_000);
        let rem_nanos = u64::from(nanos % 1_000);

        let parts = [
            (years, "y"),
            (months, "M"),
            (days, "d"),
            (hours, "h"),
            (minutes, "m"),
            (seconds, "s"),
            (millis, "ms"),
            (micros, "us"),
            (rem_nanos, "ns"),
        ];

        let mut wrote_any = false;
        for (value, unit) in parts {
            if value > 0 {
                if wrote_any {
                    f.write_str(" ")?;
                }
                write!(f, "{value}{unit}")?;
                wrote_any = true;
            }
        }
        Ok(())
    }
}

/// Parse a human-readable duration string such as `30s`, `1m 500ms`, or `2h`.
pub(crate) fn parse_duration(input: &str) -> Result<Duration, String> {
    let mut rest = input.trim();
    if rest.is_empty() {
        return Err("duration value was empty".to_string());
    }

    let mut total_secs: u64 = 0;
    let mut total_nanos: u64 = 0;

    while !rest.is_empty() {
        let digit_end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
        if digit_end == 0 {
            return Err(format!("expected number in duration `{input}` near `{rest}`"));
        }
        let value: u64 = rest[..digit_end]
            .parse()
            .map_err(|_| format!("duration value overflow in `{input}`"))?;
        rest = rest[digit_end..].trim_start();

        let unit_end = rest
            .find(|c: char| c.is_ascii_whitespace() || c.is_ascii_digit())
            .unwrap_or(rest.len());
        if unit_end == 0 {
            return Err(format!("missing time unit in duration `{input}`"));
        }
        let unit = &rest[..unit_end];
        rest = rest[unit_end..].trim_start();

        let (add_secs, add_nanos) = match unit {
            "ns" | "nsec" | "nsecs" | "nanosec" | "nanosecs" | "nanosecond" | "nanoseconds" => {
                (value / 1_000_000_000, value % 1_000_000_000)
            }
            "us" | "µs" | "μs" | "usec" | "usecs" | "microsec" | "microsecs" | "microsecond"
            | "microseconds" => (value / 1_000_000, (value % 1_000_000) * 1_000),
            "ms" | "msec" | "msecs" | "millisec" | "millisecs" | "millisecond" | "milliseconds" => {
                (value / 1_000, (value % 1_000) * 1_000_000)
            }
            "s" | "sec" | "secs" | "second" | "seconds" => (value, 0),
            "m" | "min" | "mins" | "minute" | "minutes" => {
                (value.checked_mul(SECS_PER_MINUTE).ok_or_else(|| overflow_err(input))?, 0)
            }
            "h" | "hr" | "hrs" | "hour" | "hours" => {
                (value.checked_mul(SECS_PER_HOUR).ok_or_else(|| overflow_err(input))?, 0)
            }
            "d" | "day" | "days" => {
                (value.checked_mul(SECS_PER_DAY).ok_or_else(|| overflow_err(input))?, 0)
            }
            "w" | "week" | "weeks" => {
                (value.checked_mul(SECS_PER_WEEK).ok_or_else(|| overflow_err(input))?, 0)
            }
            "M" | "month" | "months" => {
                (value.checked_mul(SECS_PER_MONTH).ok_or_else(|| overflow_err(input))?, 0)
            }
            "y" | "year" | "years" => {
                (value.checked_mul(SECS_PER_YEAR).ok_or_else(|| overflow_err(input))?, 0)
            }
            other => return Err(format!("unknown time unit `{other}` in duration `{input}`")),
        };

        total_secs = total_secs.checked_add(add_secs).ok_or_else(|| overflow_err(input))?;
        total_nanos += add_nanos;
        if total_nanos >= 1_000_000_000 {
            total_secs = total_secs
                .checked_add(total_nanos / 1_000_000_000)
                .ok_or_else(|| overflow_err(input))?;
            total_nanos %= 1_000_000_000;
        }
    }

    Ok(Duration::new(total_secs, total_nanos as u32))
}

fn overflow_err(input: &str) -> String {
    format!("duration overflow in `{input}`")
}

/// Group an unsigned decimal count in threes with ASCII commas.
pub(crate) fn comma_grouped(count: u128) -> String {
    let digits = count.to_string();
    let mut grouped = String::with_capacity(digits.len() + (digits.len() - 1) / 3);
    for (index, digit) in digits.bytes().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(char::from(digit));
    }
    grouped
}

/// Prefix nonempty lines, retaining blank lines and trailing newlines verbatim.
pub(crate) fn prefixed<'a, W: fmt::Write>(
    writer: &'a mut W,
    prefix: &'static str,
) -> impl fmt::Write + 'a {
    Prefixed { writer, prefix, line_start: true }
}

struct Prefixed<'a, W> {
    writer: &'a mut W,
    prefix: &'static str,
    line_start: bool,
}

impl<W: fmt::Write> fmt::Write for Prefixed<'_, W> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for line in text.split_inclusive('\n') {
            if self.line_start && !line.starts_with('\n') {
                self.writer.write_str(self.prefix)?;
                self.line_start = false;
            }
            self.writer.write_str(line)?;
            self.line_start = line.ends_with('\n');
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    #[test]
    fn count_grouping_preserves_boundaries_and_zeroes() {
        for (count, expected) in [
            (0, "0"),
            (9, "9"),
            (10, "10"),
            (99, "99"),
            (100, "100"),
            (999, "999"),
            (1_000, "1,000"),
            (1_001, "1,001"),
            (10_000, "10,000"),
            (100_000, "100,000"),
            (999_999, "999,999"),
            (1_000_000, "1,000,000"),
            (1_000_001, "1,000,001"),
            (u64::MAX as u128, "18,446,744,073,709,551,615"),
            (u128::MAX, "340,282,366,920,938,463,463,374,607,431,768,211,455"),
        ] {
            assert_eq!(comma_grouped(count), expected, "count: {count}");
        }
    }

    #[test]
    fn count_grouping_handles_every_decimal_width() {
        for exponent in 0..=38 {
            let count = 10_u128.pow(exponent);
            let expected = format!(
                "1{}{}",
                "0".repeat(exponent as usize % 3),
                ",000".repeat(exponent as usize / 3)
            );
            assert_eq!(comma_grouped(count), expected);
        }
        assert_eq!(comma_grouped(usize::MAX as u128).replace(',', ""), usize::MAX.to_string());
    }

    #[test]
    fn line_prefixing_preserves_empty_lines_and_line_endings() {
        for (input, expected) in [
            ("", ""),
            ("first", " |__first"),
            ("\n", "\n"),
            ("\n\n", "\n\n"),
            ("\nfirst\n\nsecond\n", "\n |__first\n\n |__second\n"),
            ("first\r\nsecond\r\n", " |__first\r\n |__second\r\n"),
            ("first\n \nsecond", " |__first\n |__ \n |__second"),
            ("é漢字\n🦀", " |__é漢字\n |__🦀"),
        ] {
            let mut output = String::new();
            write!(prefixed(&mut output, " |__"), "{input}").unwrap();
            assert_eq!(output, expected, "input: {input:?}");
        }
    }

    #[test]
    fn line_prefixing_keeps_state_across_format_fragments() {
        let mut output = String::new();
        {
            let mut writer = prefixed(&mut output, " |__");
            writer.write_str("").unwrap();
            writer.write_char('\n').unwrap();
            writer.write_str("Auth").unwrap();
            writer.write_str("or: ").unwrap();
            writer.write_str("").unwrap();
            writer.write_str("Alice\n").unwrap();
            writer.write_str("").unwrap();
            writer.write_str("\n").unwrap();
            writer.write_str("Bob").unwrap();
            writer.write_char('\n').unwrap();
            writer.write_char('🦀').unwrap();
        }
        assert_eq!(output, "\n |__Author: Alice\n\n |__Bob\n |__🦀");
    }

    #[test]
    fn line_prefixing_covers_multiple_interpolations_and_trailing_newlines() {
        let mut output = String::new();
        let author = "Alice\n\nBob";
        let email = "mail\n";
        writeln!(prefixed(&mut output, " |__"), "Author........: {author} <{email}>").unwrap();
        assert_eq!(output, " |__Author........: Alice\n\n |__Bob <mail\n |__>\n");

        let mut output = String::new();
        write!(prefixed(&mut output, ""), "a\n\nb\n").unwrap();
        assert_eq!(output, "a\n\nb\n");
    }

    #[test]
    fn line_prefixing_propagates_writer_errors() {
        struct FailAfter(usize);
        impl fmt::Write for FailAfter {
            fn write_str(&mut self, _: &str) -> fmt::Result {
                if self.0 == 0 {
                    Err(fmt::Error)
                } else {
                    self.0 -= 1;
                    Ok(())
                }
            }
        }

        // Fail while writing a prefix, line content, or a subsequent line.
        for writes in 0..4 {
            assert!(write!(prefixed(&mut FailAfter(writes), " |__"), "a\nb").is_err());
        }
    }

    #[test]
    fn format_duration_matches_human_readable_output() {
        assert_eq!(format_duration(Duration::ZERO).to_string(), "0s");
        assert_eq!(format_duration(Duration::from_nanos(42)).to_string(), "42ns");
        assert_eq!(format_duration(Duration::from_micros(12)).to_string(), "12us");
        assert_eq!(format_duration(Duration::from_millis(250)).to_string(), "250ms");
        assert_eq!(format_duration(Duration::new(83, 456_000_000)).to_string(), "1m 23s 456ms");
        assert_eq!(format_duration(Duration::from_secs(3_600 + 120)).to_string(), "1h 2m");
        assert_eq!(
            format_duration(Duration::from_secs(SECS_PER_YEAR + 2 * SECS_PER_DAY + 5)).to_string(),
            "1y 2d 5s"
        );
    }

    #[test]
    fn parse_duration_handles_single_compound_and_invalid_inputs() {
        assert_eq!(parse_duration("0s").unwrap(), Duration::ZERO);
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_duration("15us").unwrap(), Duration::from_micros(15));
        assert_eq!(parse_duration("15µs").unwrap(), Duration::from_micros(15));
        assert_eq!(parse_duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration("2m 30s").unwrap(), Duration::from_secs(150));
        assert_eq!(parse_duration("1h30m250ms").unwrap(), Duration::new(5_400, 250_000_000));
        assert_eq!(parse_duration("1 week 2 days").unwrap(), Duration::from_secs(9 * SECS_PER_DAY));
        assert_eq!(parse_duration("1y").unwrap(), Duration::from_secs(SECS_PER_YEAR));
        assert_eq!(parse_duration("2M").unwrap(), Duration::from_secs(2 * SECS_PER_MONTH));

        assert!(parse_duration("").is_err());
        assert!(parse_duration("   ").is_err());
        assert!(parse_duration("42").is_err());
        assert!(parse_duration("abc").is_err());
        assert!(parse_duration("10lightyears").is_err());
        assert!(parse_duration("99999999999999999999999s").is_err());
        assert!(parse_duration("18446744073709551615h").is_err());
    }
}
