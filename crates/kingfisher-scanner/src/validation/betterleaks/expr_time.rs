use std::{
    cmp::Ordering,
    ops::Deref,
    sync::{Arc, OnceLock},
    time::Instant,
};

use anyhow::{Context, Result, bail, ensure};
use jiff::{
    SignedDuration, Span, Timestamp, ZonedDateTime,
    civil::DateTime,
    tz::{Offset, TimeZone},
};

use super::Value;

mod layout;

const NANOS_PER_SECOND: i64 = 1_000_000_000;
const UNIX_TO_GO_EPOCH: i64 = 62_135_596_800;
const RFC3339_NANO: &str = "2006-01-02T15:04:05.999999999Z07:00";
const DEFAULT_LAYOUTS: &[&str] = &[
    "2006-01-02",
    "15:04:05",
    "2006-01-02 15:04:05",
    "2006-01-02T15:04:05Z07:00",
    "02 Jan 06 15:04 MST",
    "Monday, 02-Jan-06 15:04:05 MST",
    "Mon, 02 Jan 2006 15:04:05 MST",
];

pub(super) fn call(name: &str, args: &[Value]) -> Result<Value> {
    match (name, args) {
        ("now", []) => Ok(Date::now().into_value()),
        ("now", [Value::TimeZone(zone)]) => Ok(zone.at(Timestamp::now()).into_value()),
        ("timezone", [Value::String(zone)]) => Ok(Value::TimeZone(timezone(zone)?)),
        ("duration", [Value::String(value)]) => Ok(Value::Duration(parse_duration(value)?)),
        ("date", args) => parse_date(args).map(Date::into_value),
        _ => bail!("{name}: unexpected arguments"),
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Location {
    zone: TimeZone,
    pub name: Arc<str>,
    abbreviation: Option<Arc<str>>,
}

impl Location {
    fn named(zone: TimeZone, name: &str) -> Self {
        Self { zone, name: name.into(), abbreviation: None }
    }

    fn utc() -> Self {
        Self::named(TimeZone::UTC, "UTC")
    }

    fn local() -> Self {
        Self::named(TimeZone::system(), "Local")
    }

    fn fixed(offset: Offset, name: Option<&str>) -> Self {
        let mut location = Self::named(TimeZone::fixed(offset), name.unwrap_or_default());
        location.abbreviation = name.map(Arc::from);
        location
    }

    fn at(&self, timestamp: Timestamp) -> Date {
        Date {
            zoned: timestamp.to_zoned_datetime(self.zone.clone()),
            location: self.clone(),
            monotonic: None,
        }
    }

    fn resolve(&self, civil: DateTime) -> Result<Date> {
        // Go resolves gaps and folds using the zone offset at the same wall-clock UTC time,
        // then uses the effective offset after applying that first approximation.
        let approximate = Offset::UTC.to_timestamp(civil)?;
        let first = self.zone.to_offset(approximate);
        let adjusted = first.to_timestamp(civil)?;
        let offset = self.zone.to_offset(adjusted);
        Ok(self.at(offset.to_timestamp(civil)?))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Date {
    zoned: ZonedDateTime,
    location: Location,
    monotonic: Option<i64>,
}

impl Deref for Date {
    type Target = ZonedDateTime;

    fn deref(&self) -> &ZonedDateTime {
        &self.zoned
    }
}

impl Date {
    fn now() -> Self {
        static CLOCK_ORIGIN: OnceLock<Instant> = OnceLock::new();
        let start = CLOCK_ORIGIN.get_or_init(Instant::now);
        let mut date = Location::local().at(Timestamp::now());
        date.monotonic = i64::try_from(start.elapsed().as_nanos().max(1)).ok();
        date
    }

    pub(super) fn compare(&self, other: &Self) -> Ordering {
        match (self.monotonic, other.monotonic) {
            (Some(left), Some(right)) => left.cmp(&right),
            _ => self.timestamp().cmp(&other.timestamp()),
        }
    }

    fn into_value(self) -> Value {
        Value::Date(Box::new(self))
    }

    fn format(&self, template: &str) -> String {
        layout::format(template, self, &self.abbreviation())
    }

    fn abbreviation(&self) -> String {
        let name = self.zone_name();
        if name.is_empty() {
            return layout::format("-0700", self, "");
        }
        name
    }

    fn zone_name(&self) -> String {
        if let Some(name) = &self.location.abbreviation {
            return name.to_string();
        }
        if self.location.name.is_empty() {
            return String::new();
        }
        self.time_zone().to_offset_info(self.timestamp()).abbreviation().to_owned()
    }
}

fn timezone(name: &str) -> Result<Location> {
    ensure!(!name.starts_with(['/', '\\']) && !name.contains(".."), "timezone: invalid location");
    match name {
        "" | "UTC" => Ok(Location::utc()),
        "Local" => Ok(Location::local()),
        _ => TimeZone::get(name)
            .map(|zone| Location::named(zone, name))
            .map_err(|_| anyhow::anyhow!("timezone: unknown location")),
    }
}

pub(super) fn supports_method(method: &str) -> bool {
    matches!(
        method,
        "Unix"
            | "UnixMilli"
            | "UnixMicro"
            | "UnixNano"
            | "Format"
            | "String"
            | "Add"
            | "Sub"
            | "Before"
            | "After"
            | "Equal"
            | "UTC"
            | "In"
            | "Year"
            | "Month"
            | "Day"
            | "Hour"
            | "Minute"
            | "Second"
            | "Nanosecond"
            | "Hours"
            | "Minutes"
            | "Seconds"
            | "Milliseconds"
            | "Microseconds"
            | "Nanoseconds"
            | "AddDate"
            | "Compare"
            | "GoString"
            | "ISOWeek"
            | "IsDST"
            | "IsZero"
            | "Local"
            | "Location"
            | "Round"
            | "Truncate"
            | "Weekday"
            | "YearDay"
            | "Zone"
            | "ZoneBounds"
            | "Abs"
            | "AppendBinary"
            | "AppendFormat"
            | "AppendText"
            | "GobEncode"
            | "MarshalBinary"
            | "MarshalJSON"
            | "MarshalText"
    )
}

pub(super) fn call_method(receiver: &Value, method: &str, args: &[Value]) -> Result<Value> {
    use Value::{Bool, Bytes, Date, Duration, Float, Integer, Month, String, Weekday};

    match (receiver, method, args) {
        (Date(value), "Unix", []) => Ok(Integer(unix_units(value, 1_000_000_000))),
        (Date(value), "UnixMilli", []) => Ok(Integer(unix_units(value, 1_000_000))),
        (Date(value), "UnixMicro", []) => Ok(Integer(unix_units(value, 1_000))),
        (Date(value), "UnixNano", []) => Ok(Integer(value.timestamp().as_nanosecond() as i64)),
        (Date(value), "Format", [String(layout)]) => Ok(String(value.format(layout))),
        (Date(value), "String", []) => Ok(String(display_date(value))),
        (Date(value), "GoString", []) => Ok(String(go_string(value))),
        (Date(value), "UTC", []) => Ok(Location::utc().at(value.timestamp()).into_value()),
        (Date(value), "Local", []) => Ok(Location::local().at(value.timestamp()).into_value()),
        (Date(value), "Location", []) => Ok(Value::TimeZone(value.location.clone())),
        (Date(value), "In", [Value::TimeZone(zone)]) => Ok(zone.at(value.timestamp()).into_value()),
        (Date(value), "Add", [Duration(amount)]) => add_duration(value, *amount),
        (Date(value), "AddDate", [Integer(years), Integer(months), Integer(days)]) => {
            add_date(value, *years, *months, *days)
        }
        (Date(value), method @ ("Round" | "Truncate"), [Duration(amount)]) => {
            round_date(value, *amount, method == "Round")
        }
        (Date(left), "Sub", [Date(right)]) => Ok(difference(left, right)),
        (Date(left), "Before", [Date(right)]) => Ok(Bool(left.compare(right).is_lt())),
        (Date(left), "After", [Date(right)]) => Ok(Bool(left.compare(right).is_gt())),
        (Date(left), "Equal", [Date(right)]) => Ok(Bool(left.compare(right).is_eq())),
        (Date(left), "Compare", [Date(right)]) => Ok(Integer(match left.compare(right) {
            Ordering::Less => -1,
            Ordering::Equal => 0,
            Ordering::Greater => 1,
        })),
        (Date(value), "IsDST", []) => {
            Ok(Bool(value.time_zone().to_offset_info(value.timestamp()).dst().is_dst()))
        }
        (Date(value), "IsZero", []) => Ok(Bool(value.timestamp() == zero_date().timestamp())),
        (Date(value), "Zone", []) => Ok(String(value.zone_name())),
        (Date(value), "ZoneBounds", []) => Ok(zone_start(value).into_value()),
        (Date(value), "Year", []) => Ok(Integer(i64::from(value.year()))),
        (Date(value), "Month", []) => Ok(Month(value.month() as u8)),
        (Date(value), "Day", []) => Ok(Integer(i64::from(value.day()))),
        (Date(value), "YearDay", []) => Ok(Integer(i64::from(value.day_of_year()))),
        (Date(value), "Weekday", []) => Ok(Weekday(value.weekday().to_sunday_zero_offset() as u8)),
        (Date(value), "ISOWeek", []) => {
            Ok(Integer(i64::from(value.datetime().iso_week_date().year())))
        }
        (Date(value), "Hour", []) => Ok(Integer(i64::from(value.hour()))),
        (Date(value), "Minute", []) => Ok(Integer(i64::from(value.minute()))),
        (Date(value), "Second", []) => Ok(Integer(i64::from(value.second()))),
        (Date(value), "Nanosecond", []) => Ok(Integer(i64::from(value.subsec_nanosecond()))),
        (Date(value), "MarshalText", []) => Ok(Value::bytes(marshal_text(value)?.into_bytes())),
        (Date(value), "MarshalJSON", []) => {
            Ok(Value::bytes(format!("\"{}\"", marshal_text(value)?).into_bytes()))
        }
        (Date(value), "MarshalBinary" | "GobEncode", []) => {
            Ok(Value::bytes(marshal_binary(value)?))
        }
        (Date(value), "AppendText", [Bytes(prefix)]) => {
            Ok(append(prefix, marshal_text(value)?.as_bytes()))
        }
        (Date(value), "AppendBinary", [Bytes(prefix)]) => {
            Ok(append(prefix, &marshal_binary(value)?))
        }
        (Date(value), "AppendFormat", [Bytes(prefix), String(layout)]) => {
            Ok(append(prefix, value.format(layout).as_bytes()))
        }
        (Duration(value), "String", []) => Ok(String(display_duration(*value))),
        (Duration(value), "Abs", []) => Ok(Duration(value.saturating_abs())),
        (Duration(value), method @ ("Round" | "Truncate"), [Duration(amount)]) => {
            Ok(Duration(round_duration(*value, *amount, method == "Round")))
        }
        (Duration(value), "Hours", []) => {
            Ok(Float(duration_units(*value, 3_600 * NANOS_PER_SECOND)))
        }
        (Duration(value), "Minutes", []) => {
            Ok(Float(duration_units(*value, 60 * NANOS_PER_SECOND)))
        }
        (Duration(value), "Seconds", []) => Ok(Float(duration_units(*value, NANOS_PER_SECOND))),
        (Duration(value), "Milliseconds", []) => Ok(Integer(value / 1_000_000)),
        (Duration(value), "Microseconds", []) => Ok(Integer(value / 1_000)),
        (Duration(value), "Nanoseconds", []) => Ok(Integer(*value)),
        (Month(value), "String", []) => Ok(String(month_name(*value).to_owned())),
        (Weekday(value), "String", []) => Ok(String(weekday_name(*value).to_owned())),
        (Value::TimeZone(zone), "String", []) => Ok(String(zone.name.to_string())),
        _ => bail!("{method}: unsupported receiver or arguments"),
    }
}

fn duration_units(nanos: i64, unit: i64) -> f64 {
    (nanos / unit) as f64 + (nanos % unit) as f64 / unit as f64
}

fn round_duration(value: i64, increment: i64, round: bool) -> i64 {
    if increment <= 0 {
        return value;
    }
    let magnitude = i128::from(value).abs();
    let increment = i128::from(increment);
    let remainder = magnitude % increment;
    let mut result = magnitude - remainder;
    if round && remainder * 2 >= increment {
        result += increment;
    }
    if value < 0 {
        result = -result;
    }
    result.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

pub(super) fn weekday_name(weekday: u8) -> &'static str {
    ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"]
        [usize::from(weekday)]
}

pub(super) fn month_name(month: u8) -> &'static str {
    [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ][usize::from(month) - 1]
}

pub(super) fn arithmetic(operator: &str, left: &Value, right: &Value) -> Result<Value> {
    use Value::{Date, Duration, Float, Integer};

    match (operator, left, right) {
        ("+", Date(value), Duration(amount)) | ("+", Duration(amount), Date(value)) => {
            add_duration(value, *amount)
        }
        ("-", Date(value), Duration(amount)) => add_duration(value, amount.wrapping_neg()),
        ("-", Date(left), Date(right)) => Ok(difference(left, right)),
        ("+", Duration(left), Duration(right)) => Ok(Duration(left.wrapping_add(*right))),
        ("-", Duration(left), Duration(right)) => Ok(Duration(left.wrapping_sub(*right))),
        ("*", Duration(amount), Integer(factor) | Duration(factor))
        | ("*", Integer(factor), Duration(amount)) => Ok(Duration(amount.wrapping_mul(*factor))),
        ("*", Duration(amount), Float(factor)) | ("*", Float(factor), Duration(amount)) => {
            let result = *amount as f64 * *factor;
            ensure!(result.is_finite(), "Non-finite arithmetic result");
            Ok(Float(result))
        }
        _ => bail!("unsupported arithmetic with time values"),
    }
}

fn add_duration(value: &Date, amount: i64) -> Result<Value> {
    let timestamp = value.timestamp().checked_add(SignedDuration::from_nanos(amount))?;
    let mut shifted = value.location.at(timestamp);
    shifted.monotonic = value.monotonic.and_then(|monotonic| monotonic.checked_add(amount));
    Ok(shifted.into_value())
}

fn add_date(value: &Date, years: i64, months: i64, days: i64) -> Result<Value> {
    let year = i128::from(value.year()) + i128::from(years);
    let month = i128::from(value.month() - 1) + i128::from(months);
    let year = i16::try_from(year + month.div_euclid(12))?;
    let month = month.rem_euclid(12) as i8 + 1;
    let date = value.datetime().with().year(year).month(month).day(1).build()?;
    let elapsed_days =
        days.checked_add(i64::from(value.day()) - 1).context("date: day out of range")?;
    let date = date.checked_add(Span::new().try_days(elapsed_days)?)?;
    Ok(value.location.resolve(date)?.into_value())
}

fn round_date(value: &Date, increment: i64, round: bool) -> Result<Value> {
    if increment <= 0 {
        return Ok(value.location.at(value.timestamp()).into_value());
    }
    let increment = i128::from(increment);
    let timestamp = value.timestamp().as_nanosecond();
    let since_zero = timestamp + i128::from(UNIX_TO_GO_EPOCH) * i128::from(NANOS_PER_SECOND);
    let remainder = since_zero.rem_euclid(increment);
    let mut rounded = timestamp - remainder;
    if round && remainder * 2 >= increment {
        rounded += increment;
    }
    Ok(value.location.at(Timestamp::from_nanosecond(rounded)?).into_value())
}

fn zero_date() -> Date {
    Location::utc().at(Timestamp::from_second(-UNIX_TO_GO_EPOCH).expect("Go zero time fits Jiff"))
}

fn unix_units(value: &Date, nanoseconds_per_unit: i128) -> i64 {
    value.timestamp().as_nanosecond().div_euclid(nanoseconds_per_unit) as i64
}

fn zone_start(value: &Date) -> Date {
    // The transition exactly at the current time counts as this period's start.
    let just_after =
        value.timestamp().checked_add(SignedDuration::from_nanos(1)).unwrap_or(value.timestamp());
    value
        .time_zone()
        .preceding(just_after)
        .next()
        .map_or_else(zero_date, |change| value.location.at(change.timestamp()))
}

fn go_string(value: &Date) -> String {
    let zone = match value.location.name.as_ref() {
        "UTC" => "time.UTC".to_owned(),
        "Local" => "time.Local".to_owned(),
        name => format!("time.Location({name:?})"),
    };
    format!(
        "time.Date({}, time.{}, {}, {}, {}, {}, {}, {zone})",
        value.year(),
        month_name(value.month() as u8),
        value.day(),
        value.hour(),
        value.minute(),
        value.second(),
        value.subsec_nanosecond()
    )
}

fn append(prefix: &[u8], suffix: &[u8]) -> Value {
    let mut buffer = Vec::with_capacity(prefix.len() + suffix.len());
    buffer.extend_from_slice(prefix);
    buffer.extend_from_slice(suffix);
    Value::bytes(buffer)
}

fn marshal_text(value: &Date) -> Result<String> {
    ensure!((0..=9999).contains(&value.year()), "time year out of range for RFC3339");
    ensure!(
        value.offset().seconds().unsigned_abs() < 86_400,
        "time offset out of range for RFC3339"
    );
    Ok(rfc3339(value))
}

fn marshal_binary(value: &Date) -> Result<Vec<u8>> {
    let offset = value.offset().seconds();
    let (minutes, seconds) = if value.location.name.as_ref() == "UTC" {
        (-1, 0)
    } else {
        let minutes = i16::try_from(offset / 60)?;
        ensure!(minutes != -1, "time offset out of range for binary encoding");
        (minutes, (offset % 60) as i8)
    };
    let mut buffer = Vec::with_capacity(16);
    buffer.push(if seconds == 0 { 1 } else { 2 });
    buffer.extend_from_slice(&(unix_units(value, 1_000_000_000) + UNIX_TO_GO_EPOCH).to_be_bytes());
    buffer.extend_from_slice(&value.subsec_nanosecond().to_be_bytes());
    buffer.extend_from_slice(&minutes.to_be_bytes());
    if seconds != 0 {
        buffer.push(seconds as u8);
    }
    Ok(buffer)
}

fn difference(left: &Date, right: &Date) -> Value {
    let nanos = match (left.monotonic, right.monotonic) {
        (Some(left), Some(right)) => i128::from(left) - i128::from(right),
        _ => left.timestamp().as_nanosecond() - right.timestamp().as_nanosecond(),
    };
    Value::Duration(nanos.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64)
}

fn parse_date(args: &[Value]) -> Result<Date> {
    let (zone, args) = match args {
        [Value::TimeZone(zone), rest @ ..] => (Some(zone.clone()), rest),
        _ => (None, args),
    };
    let (input, layouts, zone): (&str, &[&str], _) = match args {
        [Value::String(input)] => (input, DEFAULT_LAYOUTS, zone),
        [Value::String(input), Value::String(layout)] => {
            return parse_explicit_date(input, layout, zone.as_ref());
        }
        [Value::String(input), Value::String(layout), Value::String(name)] => {
            return parse_explicit_date(input, layout, Some(&timezone(name)?));
        }
        _ => bail!("date: expected a date string and optional layout and timezone"),
    };
    layouts
        .iter()
        .find_map(|layout| parse_date_layout(input, layout, zone.as_ref()).ok())
        .context("date: invalid date")
}

fn parse_explicit_date(input: &str, layout: &str, zone: Option<&Location>) -> Result<Date> {
    parse_date_layout(input, layout, zone)
        .map_err(|_| anyhow::anyhow!("date: invalid date or layout"))
}

fn parse_date_layout(input: &str, template: &str, location: Option<&Location>) -> Result<Date> {
    ensure!(input.len() <= 4096 && template.len() <= 4096, "date: input or layout is too long");
    let (civil, parsed) = layout::parse(template, input)?;
    if parsed.utc {
        return Location::utc().resolve(civil);
    }
    let offset = parsed.offset.filter(|offset| *offset != -1);
    if offset.is_none() && parsed.abbreviation.is_none() {
        return location.cloned().unwrap_or_else(Location::utc).resolve(civil);
    }
    let local = location.cloned().unwrap_or_else(Location::local);
    if let Some(offset) = offset {
        let offset = Offset::from_seconds(offset)?;
        let timestamp = offset.to_timestamp(civil)?;
        let interpreted = local.at(timestamp);
        if interpreted.offset() == offset
            && parsed.abbreviation.is_none_or(|name| interpreted.zone_name() == name)
        {
            return Ok(interpreted);
        }
        return Ok(Location::fixed(offset, parsed.abbreviation).at(timestamp));
    }
    let name = parsed.abbreviation.context("date: missing zone abbreviation")?;
    if let Some(timestamp) = named_timestamp(civil, &local.zone, name)? {
        return Ok(local.at(timestamp));
    }
    let seconds =
        name.strip_prefix("GMT").and_then(|offset| offset.parse::<i32>().ok()).unwrap_or_default()
            * 3_600;
    Location::fixed(Offset::from_seconds(seconds)?, Some(name)).resolve(civil)
}

fn named_timestamp(civil: DateTime, zone: &TimeZone, name: &str) -> Result<Option<Timestamp>> {
    let approximate = Offset::UTC.to_timestamp(civil)?;
    let current = zone.to_offset_info(approximate);
    let mut possible = (current.abbreviation() == name).then_some(current.offset());
    let offsets = zone.preceding(approximate).take(8).chain(zone.following(approximate).take(8));
    for offset in possible
        .into_iter()
        .chain(offsets.filter(|zone| zone.abbreviation() == name).map(|zone| zone.offset()))
    {
        let adjusted = offset.to_timestamp(civil)?;
        let effective = zone.to_offset_info(adjusted);
        if effective.abbreviation() == name {
            return Ok(Some(effective.offset().to_timestamp(civil)?));
        }
        possible.get_or_insert(offset);
    }
    possible.map(|offset| offset.to_timestamp(civil)).transpose().map_err(Into::into)
}

pub(super) fn rfc3339(value: &Date) -> String {
    value.format(RFC3339_NANO)
}

pub(super) fn display_date(value: &Date) -> String {
    use std::fmt::Write as _;

    let mut formatted = value.format("2006-01-02 15:04:05.999999999 -0700 MST");
    if let Some(elapsed) = value.monotonic {
        let sign = if elapsed < 0 { '-' } else { '+' };
        let elapsed = elapsed.unsigned_abs();
        let (seconds, nanos) =
            (elapsed / NANOS_PER_SECOND as u64, elapsed % NANOS_PER_SECOND as u64);
        let _ = write!(formatted, " m={sign}{seconds}.{nanos:09}");
    }
    formatted
}

fn parse_duration(input: &str) -> Result<i64> {
    let sign = if input.starts_with('-') { -1 } else { 1 };
    let mut rest = input.strip_prefix(['+', '-']).unwrap_or(input);
    if rest == "0" {
        return Ok(0);
    }
    ensure!(!rest.is_empty(), "duration: expected a number with units");
    let mut total = 0i128;
    while !rest.is_empty() {
        let whole_count = rest.bytes().take_while(u8::is_ascii_digit).count();
        let (whole, suffix) = rest.split_at(whole_count);
        let whole: i128 = if whole.is_empty() { 0 } else { whole.parse()? };
        let mut fraction = "";
        rest = suffix;
        if let Some(suffix) = rest.strip_prefix('.') {
            let digits = suffix.bytes().take_while(u8::is_ascii_digit).count();
            (fraction, rest) = suffix.split_at(digits);
        }
        ensure!(whole_count > 0 || !fraction.is_empty(), "duration: expected a number");
        const UNITS: &[(&str, i128)] = &[
            ("ns", 1),
            ("us", 1_000),
            ("µs", 1_000),
            ("μs", 1_000),
            ("ms", 1_000_000),
            ("s", 1_000_000_000),
            ("m", 60_000_000_000),
            ("h", 3_600_000_000_000),
        ];
        let (unit, scale) = UNITS
            .iter()
            .find(|(unit, _)| rest.starts_with(unit))
            .context("duration: missing or unknown unit")?;
        let fractional = fractional_duration(fraction, *scale);
        let whole = whole.checked_mul(*scale).context("duration: value out of range")?;
        total = total
            .checked_add(whole)
            .and_then(|sum| sum.checked_add(fractional))
            .context("duration: value out of range")?;
        ensure!(
            total <= i128::from(i64::MAX) + i128::from(sign < 0),
            "duration: value out of range"
        );
        rest = &rest[unit.len()..];
    }
    Ok((total * sign) as i64)
}

fn fractional_duration(digits: &str, unit: i128) -> i128 {
    // Match the bounded decimal mantissa and floating-point conversion used by Go.
    let mut mantissa = 0u64;
    let mut divisor = 1.0;
    for digit in digits.bytes() {
        let next = mantissa * 10 + u64::from(digit - b'0');
        if next > 1u64 << 63 {
            break;
        }
        mantissa = next;
        divisor *= 10.0;
        if mantissa > (i64::MAX as u64) / 10 {
            break;
        }
    }
    (mantissa as f64 * (unit as f64 / divisor)) as i128
}

pub(super) fn display_duration(nanos: i64) -> String {
    if nanos == 0 {
        return "0s".to_owned();
    }
    let sign = if nanos < 0 { "-" } else { "" };
    let nanos = nanos.unsigned_abs();
    let (unit, precision, scale) = match nanos {
        0..1_000 => ("ns", 0, 1),
        1_000..1_000_000 => ("µs", 3, 1_000),
        1_000_000..1_000_000_000 => ("ms", 6, 1_000_000),
        _ => ("s", 9, 1_000_000_000),
    };
    let whole = nanos / scale;
    let fraction = nanos % scale;
    let mut output = sign.to_owned();
    if unit == "s" && whole >= 3600 {
        output.push_str(&format!("{}h", whole / 3600));
    }
    if unit == "s" && whole >= 60 {
        output.push_str(&format!("{}m", whole % 3600 / 60));
    }
    let whole = if unit == "s" { whole % 60 } else { whole };
    output.push_str(&whole.to_string());
    if fraction != 0 {
        let fraction = format!("{fraction:0precision$}");
        output.push('.');
        output.push_str(fraction.trim_end_matches('0'));
    }
    output.push_str(unit);
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(input: &str) -> Date {
        parse_date(&[Value::String(input.to_owned())]).unwrap()
    }

    #[test]
    fn date_parses_go_default_and_explicit_layouts() {
        let clocks = [
            ("2025-01-15T12:30:00.123Z", "2025-01-15T12:30:00.123Z"),
            ("2025-01-15T07:30:00-05:00", "2025-01-15T07:30:00-05:00"),
            ("2025-01-15", "2025-01-15T00:00:00Z"),
            ("12:30:00", "0000-01-01T12:30:00Z"),
            ("02 Jan 06 15:04 UTC", "2006-01-02T15:04:00Z"),
            ("Monday, 02-Jan-06 15:04:05 UTC", "2006-01-02T15:04:05Z"),
            ("Mon, 02 Jan 2006 15:04:05 UTC", "2006-01-02T15:04:05Z"),
        ];
        for (input, expected) in clocks {
            assert_eq!(rfc3339(&date(input)), expected, "{input}");
        }
        let date = parse_date_layout(
            "2023-04-23T00:30:00.000+0100",
            "2006-01-02T15:04:05-0700",
            Some(&timezone("America/Chicago").unwrap()),
        )
        .unwrap();
        assert_eq!(rfc3339(&date), "2023-04-23T00:30:00+01:00");
    }

    #[test]
    fn go_layouts_preserve_offset_and_fraction_precision() {
        let test_date = date("2025-02-03T16:05:06.123+05:30");
        assert_eq!(
            test_date.format("2006 06 1 2 _2 002 __2 15 3 04 5 PM pm"),
            "2025 25 2 3  3 034  34 16 4 05 6 PM pm"
        );
        assert_eq!(
            test_date.format(
                "Z07 Z0700 Z070000 Z07:00 Z07:00:00 -07 -0700 -070000 -07:00 -07:00:00 MST"
            ),
            "+05 +0530 +053000 +05:30 +05:30:00 +05 +0530 +053000 +05:30 +05:30:00 +0530"
        );
        for (input, template, expected) in [
            (
                "2025-01-15 11:45:00.123 +053045",
                "2006-01-02 15:04:05 -070000",
                "2025-01-15T11:45:00.123 +05:30:45",
            ),
            ("2025-01-15 11:45:00 +05", "2006-01-02 15:04:05 -07", "2025-01-15T11:45:00 +05:00:00"),
            (
                "2025-01-15 11:45:00 -00:00:30",
                "2006-01-02 15:04:05 -07:00:00",
                "2025-01-15T11:45:00 +00:00:-30",
            ),
            (
                "2025-01-15 11:45:00,246",
                "2006-01-02 15:04:05.000",
                "2025-01-15T11:45:00.246 +00:00:00",
            ),
            (
                "2025-01-15 11:45:00.246",
                "2006-01-02 15:04:05,999",
                "2025-01-15T11:45:00.246 +00:00:00",
            ),
            ("2025-01-15 11:45:00,246", "2006-01-02 15:04:05", "2025-01-15T11:45:00.246 +00:00:00"),
            ("2024 060 23:59:00", "2006 002 15:04:05", "2024-02-29T23:59:00 +00:00:00"),
        ] {
            let parsed = parse_date_layout(input, template, None).unwrap();
            assert_eq!(parsed.format("2006-01-02T15:04:05.999999999 -07:00:00"), expected);
        }
        assert!(
            parse_date_layout("2025-01-15 11:45:00.24623", "2006-01-02 15:04:05.000", None)
                .is_err()
        );
        assert!(parse_date_layout("2025 01 220", "2006 01 002", None).is_err());
    }

    #[test]
    fn named_zones_resolve_clock_changes_like_go() {
        let layout = "2006-01-02 15:04:05";
        for (input, zone, expected) in [
            ("2025-03-09 02:30:00", "America/New_York", "2025-03-09 01:30:00 EST"),
            ("2025-03-30 02:30:00", "Europe/Berlin", "2025-03-30 03:30:00 CEST"),
            ("2025-11-02 01:30:00", "America/New_York", "2025-11-02 01:30:00 EDT"),
            ("2025-10-26 02:30:00", "Europe/Berlin", "2025-10-26 02:30:00 CET"),
        ] {
            let parsed = parse_date_layout(input, layout, Some(&timezone(zone).unwrap())).unwrap();
            assert_eq!(parsed.format("2006-01-02 15:04:05 MST"), expected);
        }
        let new_york = timezone("America/New_York").unwrap();
        let layout = "2006-01-02 15:04:05 MST";
        let fold = parse_date_layout("2025-11-02 01:30:00 EST", layout, Some(&new_york)).unwrap();
        assert_eq!(fold.format("MST -07:00"), "EST -05:00");
        let fallback =
            parse_date_layout("2025-05-15 11:45:00 EST", layout, Some(&new_york)).unwrap();
        assert_eq!(fallback.format("15:04:05 MST -07:00"), "12:45:00 EDT -04:00");
        let gmt = parse_date_layout("2025-01-15 11:45:00 GMT+3", layout, None).unwrap();
        assert_eq!(gmt.format("MST -07:00"), "GMT+3 +03:00");
        let named = parse_date_layout("2025-01-15 11:45:00 +03", layout, None).unwrap();
        assert_eq!(named.format("MST -07:00"), "+03 +00:00");
    }

    #[test]
    fn calendar_duration_and_encoding_methods_match_go_results() {
        let near_epoch = date("1969-12-31T23:59:59.999999999Z").into_value();
        for method in ["Unix", "UnixMilli", "UnixMicro", "UnixNano"] {
            assert_eq!(call_method(&near_epoch, method, &[]).unwrap(), Value::Integer(-1));
        }
        let january = date("2025-01-31T04:30:00Z").into_value();
        assert_eq!(call_method(&january, "Weekday", &[]).unwrap(), Value::Weekday(5));
        assert_eq!(call_method(&january, "YearDay", &[]).unwrap(), Value::Integer(31));
        assert_eq!(call_method(&january, "ISOWeek", &[]).unwrap(), Value::Integer(2025));
        let shifted = call_method(
            &january,
            "AddDate",
            &[Value::Integer(0), Value::Integer(1), Value::Integer(0)],
        )
        .unwrap();
        assert_eq!(shifted, date("2025-03-03T04:30:00Z").into_value());
        let sample = date("2025-01-15T04:30:00Z").into_value();
        for (method, expected) in [
            ("GoString", "time.Date(2025, time.January, 15, 4, 30, 0, 0, time.UTC)"),
            ("Zone", "UTC"),
        ] {
            assert_eq!(
                call_method(&sample, method, &[]).unwrap(),
                Value::String(expected.to_owned())
            );
        }
        let location = call_method(&sample, "Location", &[]).unwrap();
        assert_eq!(call_method(&location, "String", &[]).unwrap(), Value::String("UTC".to_owned()));
        let utc_bound = call_method(&sample, "ZoneBounds", &[]).unwrap();
        assert_eq!(call_method(&utc_bound, "IsZero", &[]).unwrap(), Value::Bool(true));
        let fixed = date("2025-01-15T04:30:00+02:00").into_value();
        assert_eq!(call_method(&fixed, "Zone", &[]).unwrap(), Value::String(String::new()));
        assert_eq!(
            call_method(&sample, "MarshalText", &[]).unwrap(),
            Value::bytes(b"2025-01-15T04:30:00Z".to_vec())
        );
        assert_eq!(
            call_method(&sample, "MarshalJSON", &[]).unwrap(),
            Value::bytes(b"\"2025-01-15T04:30:00Z\"".to_vec())
        );
        assert_eq!(
            call_method(&sample, "MarshalBinary", &[]).unwrap(),
            Value::bytes(vec![1, 0, 0, 0, 14, 223, 25, 48, 200, 0, 0, 0, 0, 255, 255])
        );
        let half = date("0000-12-31T23:59:59.500Z").into_value();
        assert_eq!(
            call_method(&half, "Round", &[Value::Duration(NANOS_PER_SECOND)]).unwrap(),
            utc_bound
        );
        assert_eq!(round_duration(-90_000_000_000, 60_000_000_000, true), -120_000_000_000);
        assert_eq!(round_duration(-90_000_000_000, 60_000_000_000, false), -60_000_000_000);
        assert_eq!(
            call_method(&Value::Duration(i64::MIN), "Abs", &[]).unwrap(),
            Value::Duration(i64::MAX)
        );
    }

    #[test]
    fn clock_values_keep_elapsed_time_until_rebased() {
        let now = Date::now();
        assert!(display_date(&now).contains(" m=+"));
        let shifted = add_duration(&now, NANOS_PER_SECOND).unwrap();
        let Value::Date(shifted) = shifted else { panic!("expected a date") };
        assert_eq!(shifted.compare(&now), Ordering::Greater);
        assert_eq!(difference(&shifted, &now), Value::Duration(NANOS_PER_SECOND));
        let rebased = Location::utc().at(now.timestamp());
        assert!(!display_date(&rebased).contains(" m="));
        assert_eq!(now.compare(&rebased), Ordering::Equal);
    }

    #[test]
    fn signed_durations_round_trip_at_nanosecond_precision() {
        for (input, expected) in [
            ("0", "0s"),
            ("480ms", "480ms"),
            ("1001ns", "1.001µs"),
            ("-2h3m4.005006007s", "-2h3m4.005006007s"),
            ("9223372036854775807ns", "2562047h47m16.854775807s"),
            ("-9223372036854775808ns", "-2562047h47m16.854775808s"),
            ("2.0000000007s", "2s"),
        ] {
            assert_eq!(display_duration(parse_duration(input).unwrap()), expected);
        }
        assert!(parse_duration("9223372036854775808ns").is_err());
        assert!(parse_duration("2w").is_err());
    }
}
