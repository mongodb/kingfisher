use anyhow::{Context, Result, bail, ensure};
use jiff::{ZonedDateTime, civil::DateTime};

use super::{month_name, weekday_name};

#[derive(Clone, Copy)]
enum Field {
    Literal(char),
    Space,
    Year,
    ShortYear,
    MonthName(usize),
    Weekday(usize),
    Month(usize),
    Day(usize),
    YearDay(usize),
    Hour(usize, bool),
    Minute(usize),
    Second(usize),
    Period(bool),
    Fraction(char, usize, bool),
    Abbreviation,
    Offset(OffsetStyle),
}

#[derive(Clone, Copy)]
struct OffsetStyle {
    zulu: bool,
    components: usize,
    colon: bool,
}

fn fields(mut layout: &str) -> impl Iterator<Item = Field> + '_ {
    std::iter::from_fn(move || {
        let (field, width) = next_field(layout)?;
        layout = &layout[width..];
        Some(field)
    })
}

fn next_field(layout: &str) -> Option<(Field, usize)> {
    use Field::*;

    const TOKENS: &[(&str, Field)] = &[
        ("January", MonthName(0)),
        ("Monday", Weekday(0)),
        ("Jan", MonthName(3)),
        ("Mon", Weekday(3)),
        ("MST", Abbreviation),
        ("2006", Year),
        ("06", ShortYear),
        ("01", Month(2)),
        ("1", Month(1)),
        ("02", Day(2)),
        ("_2", Day(0)),
        ("2", Day(1)),
        ("__2", YearDay(0)),
        ("002", YearDay(3)),
        ("03", Hour(2, true)),
        ("3", Hour(1, true)),
        ("04", Minute(2)),
        ("4", Minute(1)),
        ("05", Second(2)),
        ("5", Second(1)),
        ("PM", Period(true)),
        ("pm", Period(false)),
    ];
    const OFFSETS: &[(&str, usize, bool)] = &[
        ("07:00:00", 3, true),
        ("070000", 3, false),
        ("07:00", 2, true),
        ("0700", 2, false),
        ("07", 1, false),
    ];
    let first = layout.chars().next()?;
    match first {
        ' ' => return Some((Space, 1)),
        '1' if layout.starts_with("15") => return Some((Hour(0, false), 2)),
        '_' if layout.starts_with("_2006") => return Some((Literal('_'), 1)),
        'Z' | '-' => {
            if let Some((token, components, colon)) =
                OFFSETS.iter().find(|(token, _, _)| layout[1..].starts_with(token))
            {
                return Some((
                    Offset(OffsetStyle {
                        zulu: first == 'Z',
                        components: *components,
                        colon: *colon,
                    }),
                    token.len() + 1,
                ));
            }
        }
        '.' | ',' => {
            if let Some(digit @ (b'0' | b'9')) = layout.as_bytes().get(1).copied() {
                let count =
                    layout.as_bytes()[1..].iter().take_while(|value| **value == digit).count();
                if !layout.as_bytes().get(count + 1).is_some_and(u8::is_ascii_digit) {
                    return Some((Fraction(first, count, digit == b'9'), count + 1));
                }
            }
        }
        _ => {}
    }
    TOKENS
        .iter()
        .find_map(|(token, field)| {
            let rest = layout.strip_prefix(token)?;
            if matches!(*token, "Jan" | "Mon") && rest.starts_with(|c: char| c.is_ascii_lowercase())
            {
                return None;
            }
            Some((*field, token.len()))
        })
        .or(Some((Literal(first), first.len_utf8())))
}

#[derive(Default)]
pub(super) struct ParsedZone<'a> {
    pub offset: Option<i32>,
    pub abbreviation: Option<&'a str>,
    pub utc: bool,
}

pub(super) fn parse<'a>(layout: &str, mut input: &'a str) -> Result<(DateTime, ParsedZone<'a>)> {
    use Field::*;

    let mut year = 0;
    let (mut month, mut day, mut year_day) = (None, None, None);
    let (mut hour, mut minute, mut second, mut nanos) = (0, 0, 0, 0);
    let mut period = None;
    let mut zone = ParsedZone::default();
    let mut fields = fields(layout).peekable();
    while let Some(field) = fields.next() {
        match field {
            Literal(char) => input = input.strip_prefix(char).context("invalid time literal")?,
            Space => {
                input = input
                    .strip_prefix(' ')
                    .context("expected space in date")?
                    .trim_start_matches(' ');
                while matches!(fields.peek(), Some(Space)) {
                    fields.next();
                }
            }
            Year => year = number(&mut input, 4, 4)?,
            ShortYear => {
                let short = number(&mut input, 2, 2)?;
                year = if short < 69 { 2000 + short } else { 1900 + short };
            }
            MonthName(width) => {
                month = Some(name_index(&mut input, (1..=12).map(month_name), width)? + 1)
            }
            Weekday(width) => {
                name_index(&mut input, (0..=6).map(weekday_name), width)?;
            }
            Month(width) => {
                let value = number(&mut input, width, 2)?;
                ensure!((1..=12).contains(&value), "month out of range");
                month = Some(value);
            }
            Day(width) | YearDay(width) => {
                let year_day_field = matches!(field, YearDay(_));
                if width == 0 {
                    input = strip_spaces(input, if year_day_field { 2 } else { 1 });
                }
                let value = number(&mut input, width.max(1), if year_day_field { 3 } else { 2 })?;
                if year_day_field {
                    year_day = Some(value);
                } else {
                    day = Some(value);
                }
            }
            Hour(width, twelve_hour) => {
                hour = number(&mut input, width.max(1), 2)?;
                ensure!(hour <= if twelve_hour { 12 } else { 23 }, "hour out of range");
            }
            Minute(width) => {
                minute = number(&mut input, width, 2)?;
                ensure!(minute < 60, "minute out of range");
            }
            Second(width) => {
                second = number(&mut input, width, 2)?;
                ensure!(second < 60, "second out of range");
                if !matches!(fields.peek(), Some(Fraction(..)))
                    && let Some(value) = fraction(&mut input, None)?
                {
                    nanos = value;
                }
            }
            Period(uppercase) => {
                let names = if uppercase { ["AM", "PM"] } else { ["am", "pm"] };
                period = names.iter().position(|name| input.starts_with(name));
                ensure!(period.is_some(), "invalid time period");
                input = &input[2..];
            }
            Fraction(_, width, optional) => {
                if let Some(value) = fraction(&mut input, (!optional).then_some(width))? {
                    nanos = value;
                }
            }
            Abbreviation => {
                if let Some(rest) = input.strip_prefix("UTC") {
                    zone.utc = true;
                    input = rest;
                } else {
                    zone.abbreviation = Some(abbreviation(&mut input)?);
                }
            }
            Offset(style) => {
                if let Some(rest) = input.strip_prefix('Z').filter(|_| style.zulu) {
                    zone.utc = true;
                    input = rest;
                } else {
                    zone.offset = Some(style.parse(&mut input)?);
                }
            }
        }
    }
    ensure!(input.is_empty(), "extra date text");
    if period == Some(1) && hour < 12 {
        hour += 12;
    }
    if period == Some(0) && hour == 12 {
        hour = 0;
    }
    if let Some(year_day) = year_day {
        let date = jiff::civil::Date::new(year, 1, 1)?.with().day_of_year(year_day).build()?;
        ensure!(
            month.is_none_or(|month| month == i16::from(date.month())),
            "day of year does not match month"
        );
        ensure!(
            day.is_none_or(|day| day == i16::from(date.day())),
            "day of year does not match day"
        );
        month = Some(i16::from(date.month()));
        day = Some(i16::from(date.day()));
    }
    let month = i8::try_from(month.unwrap_or(1))?;
    let day = i8::try_from(day.unwrap_or(1))?;
    let civil = DateTime::new(year, month, day, hour as i8, minute as i8, second as i8, nanos)?;
    Ok((civil, zone))
}

fn strip_spaces(mut input: &str, max: usize) -> &str {
    for _ in 0..max {
        let Some(rest) = input.strip_prefix(' ') else { break };
        input = rest;
    }
    input
}

fn number(input: &mut &str, min: usize, max: usize) -> Result<i16> {
    let count = input.bytes().take(max).take_while(u8::is_ascii_digit).count();
    ensure!(count >= min, "wrong width for date number");
    let (digits, rest) = input.split_at(count);
    *input = rest;
    Ok(digits.parse()?)
}

fn name_index(
    input: &mut &str,
    names: impl Iterator<Item = &'static str>,
    width: usize,
) -> Result<i16> {
    for (index, name) in names.enumerate() {
        let name = if width == 0 { name } else { &name[..width] };
        if input.get(..name.len()).is_some_and(|text| text.eq_ignore_ascii_case(name)) {
            *input = &input[name.len()..];
            return Ok(index as i16);
        }
    }
    bail!("invalid date name")
}

fn fraction(input: &mut &str, width: Option<usize>) -> Result<Option<i32>> {
    let Some(rest) = input
        .strip_prefix(['.', ','])
        .filter(|rest| rest.as_bytes().first().is_some_and(u8::is_ascii_digit))
    else {
        ensure!(width.is_none(), "missing fractional second");
        return Ok(None);
    };
    let count =
        rest.bytes().take(width.unwrap_or(usize::MAX)).take_while(u8::is_ascii_digit).count();
    ensure!(width.is_none_or(|width| count == width), "wrong width for fractional second");
    let precision = count.min(9);
    *input = &rest[count..];
    Ok(Some(rest[..precision].parse::<i32>()? * 10i32.pow(9 - precision as u32)))
}

fn signed_hour_width(input: &str) -> Option<usize> {
    let digits = input.strip_prefix(['+', '-'])?;
    let count = digits.bytes().take_while(u8::is_ascii_digit).count();
    (digits[..count].parse::<u8>().ok()? <= 23).then_some(count + 1)
}

fn abbreviation<'a>(input: &mut &'a str) -> Result<&'a str> {
    let width = if ["ChST", "MeST", "WITA"].iter().any(|name| input.starts_with(name)) {
        4
    } else if let Some(suffix) = input.strip_prefix("GMT") {
        3 + signed_hour_width(suffix).unwrap_or(0)
    } else if let Some(width) = signed_hour_width(input) {
        width
    } else {
        let width = input.bytes().take(6).take_while(u8::is_ascii_uppercase).count();
        ensure!(
            width == 3 || ((4..=5).contains(&width) && input.as_bytes()[width - 1] == b'T'),
            "invalid time zone abbreviation"
        );
        width
    };
    let (abbreviation, rest) = input.split_at(width);
    *input = rest;
    Ok(abbreviation)
}

impl OffsetStyle {
    fn parse(self, input: &mut &str) -> Result<i32> {
        let sign = if let Some(rest) = input.strip_prefix('+') {
            *input = rest;
            1
        } else {
            *input = input.strip_prefix('-').context("expected time zone offset")?;
            -1
        };
        let mut result = 0;
        for (index, limit) in [24, 60, 60].into_iter().take(self.components).enumerate() {
            if index > 0 && self.colon {
                *input = input.strip_prefix(':').context("invalid offset separator")?;
            }
            let number = number(input, 2, 2)?;
            ensure!(number <= limit, "time zone offset out of range");
            result += i32::from(number) * [3600, 60, 1][index];
        }
        Ok(sign * result)
    }

    fn format(self, seconds: i32, output: &mut String) {
        use std::fmt::Write as _;
        if self.zulu && seconds == 0 {
            output.push('Z');
            return;
        }
        // Go takes the leading sign from whole minutes, even with second precision.
        let negative = seconds / 60 < 0;
        output.push(if negative { '-' } else { '+' });
        let seconds = if negative { -seconds } else { seconds };
        for (index, number) in [seconds / 3600, seconds / 60 % 60, seconds % 60]
            .into_iter()
            .take(self.components)
            .enumerate()
        {
            if index > 0 && self.colon {
                output.push(':');
            }
            if number < 0 {
                output.push('-');
            }
            let _ = write!(output, "{:02}", number.abs());
        }
    }
}

pub(super) fn format(layout: &str, date: &ZonedDateTime, abbreviation: &str) -> String {
    use std::fmt::Write as _;

    use Field::*;
    let (year, month, day) = (date.year(), date.month(), date.day());
    let (hour, minute, second) = (date.hour(), date.minute(), date.second());
    let mut output = String::with_capacity(layout.len());
    for field in fields(layout) {
        let status = match field {
            Literal(value) => {
                output.push(value);
                Ok(())
            }
            Space => {
                output.push(' ');
                Ok(())
            }
            Year if year < 0 => write!(output, "-{:04}", year.unsigned_abs()),
            Year => write!(output, "{year:04}"),
            ShortYear => write!(output, "{:02}", year.unsigned_abs() % 100),
            MonthName(width) | Weekday(width) => {
                let name = if matches!(field, MonthName(_)) {
                    month_name(month as u8)
                } else {
                    weekday_name(date.weekday().to_sunday_zero_offset() as u8)
                };
                output.push_str(if width == 0 { name } else { &name[..width] });
                Ok(())
            }
            Month(width) => write!(output, "{month:0width$}"),
            Day(0) => write!(output, "{day:2}"),
            Day(width) => write!(output, "{day:0width$}"),
            YearDay(0) => write!(output, "{:3}", date.day_of_year()),
            YearDay(_) => write!(output, "{:03}", date.day_of_year()),
            Hour(width, true) => {
                let hour = (hour + 11) % 12 + 1;
                write!(output, "{hour:0width$}")
            }
            Hour(_, false) => write!(output, "{hour:02}"),
            Minute(width) => write!(output, "{minute:0width$}"),
            Second(width) => write!(output, "{second:0width$}"),
            Period(uppercase) => {
                output.push_str(match (hour < 12, uppercase) {
                    (true, true) => "AM",
                    (true, false) => "am",
                    (false, true) => "PM",
                    (false, false) => "pm",
                });
                Ok(())
            }
            Fraction(separator, width, trim) => {
                let digits = format!("{:09}", date.subsec_nanosecond());
                let digits = &digits[..width.min(9)];
                let digits = if trim { digits.trim_end_matches('0') } else { digits };
                if !digits.is_empty() {
                    output.push(separator);
                    output.push_str(digits);
                }
                Ok(())
            }
            Abbreviation => {
                output.push_str(abbreviation);
                Ok(())
            }
            Offset(style) => {
                style.format(date.offset().seconds(), &mut output);
                Ok(())
            }
        };
        debug_assert!(status.is_ok(), "writing to a String cannot fail");
    }
    output
}
