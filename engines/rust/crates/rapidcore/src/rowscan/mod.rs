//! Read-only, profile-aware key projection for the JSONL artifact viewer.
//! Python owns ordering, Unicode and numeric conversions, and exceptional rows.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;

use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::value::RawValue;

mod filter;
mod py;

type ProjectedRow = (u64, u64, pyo3::PyObject);

pub(crate) fn register(module: &pyo3::Bound<'_, pyo3::types::PyModule>) -> pyo3::PyResult<()> {
    py::register(module)?;
    filter::register(module)
}

const BATCH_BYTES: u64 = 1024 * 1024;
const BATCH_RECORDS: usize = 4096;

/// A batch is bounded by input bytes and physical lines (plus one long line).
/// Deferred rows and metadata always come from the same opened stream.
pub(crate) struct RecordReader {
    handle: BufReader<File>,
    line: Vec<u8>,
    pub(crate) position: u64,
    line_number: u64,
}

impl RecordReader {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        Ok(Self {
            handle: BufReader::with_capacity(64 * 1024, File::open(path)?),
            line: Vec::new(),
            position: 0,
            line_number: 0,
        })
    }

    /// Return true on EOF or a stop requested by the visitor.
    pub(crate) fn batch(
        &mut self,
        mut visit: impl FnMut(&[u8], u64, u64) -> bool,
    ) -> io::Result<bool> {
        let start = self.position;
        for _ in 0..BATCH_RECORDS {
            let offset = self.position;
            self.line.clear();
            let read = self.handle.read_until(b'\n', &mut self.line)?;
            if read == 0 {
                return Ok(true);
            }
            self.position += read as u64;
            self.line_number += 1;
            let stripped = strip_ascii(&self.line);
            if stripped.first() == Some(&b'{') && !visit(stripped, offset, self.line_number) {
                return Ok(true);
            }
            if self.position - start >= BATCH_BYTES {
                break;
            }
        }
        Ok(false)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Owned {
    Null,
    Bool(bool),
    Int(String),
    Float(String),
    Str(String),
    Container,
}
type Slots = HashMap<usize, Owned>;

#[derive(Deserialize)]
struct Level {
    details: Option<Slots>,
}

#[derive(Deserialize)]
struct Code {
    length: usize,
    // Only values the requested sort projects need to cross the Python boundary.
    values: Option<Vec<Owned>>,
}

#[derive(Deserialize)]
struct TypeEntry {
    details: Option<Slots>,
    codes: HashMap<usize, Code>,
    contexts: HashMap<String, Level>,
}

type Table = HashMap<String, TypeEntry>;
type Wanted = HashMap<String, usize>;

enum Outcome {
    Missing,
    Integer(i64),
    Unparsed,
    DeferRow,
    Container,
    Bool(bool),
    Float(f64),
    Text(String),
}

struct Projection {
    wanted: Wanted,
    table: Table,
    time_keys: usize,
}

impl Projection {
    fn evaluate(&self, stripped: &[u8]) -> Outcome {
        // CPython detects UTF-16/32 automatically and enforces interpreter-specific
        // nesting and integer literal limits. Preserve its value or exception.
        if stripped.get(1) == Some(&0) || needs_python_json(stripped) {
            return Outcome::DeferRow;
        }
        let Ok(text) = std::str::from_utf8(stripped) else {
            return Outcome::DeferRow;
        };
        let mut slots = vec![None; self.wanted.len()];
        let mut deserializer = serde_json::Deserializer::from_str(text);
        let visitor = RowVisitor {
            wanted: &self.wanted,
            slots: &mut slots,
        };
        let Ok(row) = deserializer.deserialize_map(visitor) else {
            return Outcome::DeferRow;
        };
        if deserializer.end().is_err() {
            return Outcome::DeferRow;
        }
        self.classify(&row, &slots).unwrap_or(Outcome::DeferRow)
    }

    fn classify<'a>(
        &'a self,
        row: &Row<'a>,
        slots: &[Option<&'a RawValue>],
    ) -> Result<Outcome, Defer> {
        let resolver = Resolver::new(&self.table, row, slots)?;
        if !resolver.details_is_mapping {
            return Ok(Outcome::Missing);
        }
        if self.time_keys > 0 {
            return chronological(&resolver, self.time_keys);
        }
        Ok(match resolver.get(0)? {
            Scalar::Missing | Scalar::Null => Outcome::Missing,
            Scalar::Container => Outcome::Container,
            Scalar::Bool(value) => Outcome::Bool(value),
            Scalar::Int(Some(value)) => Outcome::Integer(value),
            Scalar::Int(None) => return Err(Defer),
            Scalar::Float(value) => Outcome::Float(value),
            Scalar::Str(text) if is_blank(&text)? => Outcome::Missing,
            Scalar::Str(text) => Outcome::Text(text.into_owned()),
        })
    }
}

/// The record cannot be decided here.
struct Defer;

#[derive(Clone, Copy, PartialEq, Eq)]
enum DetailsKind {
    Absent,
    Null,
    Object,
    Other,
}

struct Row<'a> {
    profile_ref: Option<&'a RawValue>,
    context_ref: Option<&'a RawValue>,
    path: Option<&'a RawValue>,
    details: DetailsKind,
}

enum TopKey {
    ProfileRef,
    ContextRef,
    Path,
    Details,
    Other,
}

struct TopKeySeed;

impl<'de> DeserializeSeed<'de> for TopKeySeed {
    type Value = TopKey;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<TopKey, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl Visitor<'_> for TopKeySeed {
    type Value = TopKey;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an object key")
    }

    fn visit_str<E>(self, key: &str) -> Result<TopKey, E> {
        Ok(match key {
            "details" => TopKey::Details,
            "path" => TopKey::Path,
            "profile_ref" => TopKey::ProfileRef,
            "context_ref" => TopKey::ContextRef,
            _ => TopKey::Other,
        })
    }
}

struct RowVisitor<'s, 'de> {
    wanted: &'s Wanted,
    slots: &'s mut [Option<&'de RawValue>],
}

impl<'s, 'de> Visitor<'de> for RowVisitor<'s, 'de> {
    type Value = Row<'de>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Row<'de>, A::Error> {
        let mut row = Row {
            profile_ref: None,
            context_ref: None,
            path: None,
            details: DetailsKind::Absent,
        };
        // A repeated member replaces the earlier one, as in a Python dict.
        while let Some(key) = map.next_key_seed(TopKeySeed)? {
            match key {
                TopKey::ProfileRef => row.profile_ref = Some(map.next_value()?),
                TopKey::ContextRef => row.context_ref = Some(map.next_value()?),
                TopKey::Path => row.path = Some(map.next_value()?),
                TopKey::Details => {
                    self.slots.iter_mut().for_each(|slot| *slot = None);
                    row.details = map.next_value_seed(DetailsSeed {
                        wanted: self.wanted,
                        slots: self.slots,
                    })?;
                }
                TopKey::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(row)
    }
}

struct DetailsSeed<'s, 'de> {
    wanted: &'s Wanted,
    slots: &'s mut [Option<&'de RawValue>],
}

impl<'s, 'de> DeserializeSeed<'de> for DetailsSeed<'s, 'de> {
    type Value = DetailsKind;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<DetailsKind, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'s, 'de> Visitor<'de> for DetailsSeed<'s, 'de> {
    type Value = DetailsKind;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<DetailsKind, A::Error> {
        while let Some(slot) = map.next_key_seed(SlotSeed {
            wanted: self.wanted,
        })? {
            match slot {
                Some(slot) => self.slots[slot] = Some(map.next_value()?),
                None => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(DetailsKind::Object)
    }

    fn visit_unit<E>(self) -> Result<DetailsKind, E> {
        Ok(DetailsKind::Null)
    }

    fn visit_bool<E>(self, _: bool) -> Result<DetailsKind, E> {
        Ok(DetailsKind::Other)
    }

    fn visit_i64<E>(self, _: i64) -> Result<DetailsKind, E> {
        Ok(DetailsKind::Other)
    }

    fn visit_u64<E>(self, _: u64) -> Result<DetailsKind, E> {
        Ok(DetailsKind::Other)
    }

    fn visit_f64<E>(self, _: f64) -> Result<DetailsKind, E> {
        Ok(DetailsKind::Other)
    }

    fn visit_str<E>(self, _: &str) -> Result<DetailsKind, E> {
        Ok(DetailsKind::Other)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<DetailsKind, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(DetailsKind::Other)
    }
}

struct SlotSeed<'s> {
    wanted: &'s Wanted,
}

impl<'de> DeserializeSeed<'de> for SlotSeed<'_> {
    type Value = Option<usize>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Option<usize>, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl Visitor<'_> for SlotSeed<'_> {
    type Value = Option<usize>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an object key")
    }

    fn visit_str<E>(self, key: &str) -> Result<Option<usize>, E> {
        Ok(self.wanted.get(key).copied())
    }
}

/// A resolved `details` member as Python would see it after `expand_profile`.
enum Scalar<'a> {
    Missing,
    Null,
    Bool(bool),
    /// An `int`; `None` when it does not fit 64 bits.
    Int(Option<i64>),
    Float(f64),
    Str(Cow<'a, str>),
    Container,
}

fn raw_scalar(raw: &RawValue) -> Result<Scalar<'_>, Defer> {
    let text = raw.get();
    Ok(match text.as_bytes()[0] {
        b'"' => {
            if text.contains('\\') {
                // Lone surrogate escapes do not decode here: Python reads the row.
                Scalar::Str(Cow::Owned(
                    serde_json::from_str::<String>(text).map_err(|_| Defer)?,
                ))
            } else {
                Scalar::Str(Cow::Borrowed(&text[1..text.len() - 1]))
            }
        }
        b'{' | b'[' => Scalar::Container,
        b't' => Scalar::Bool(true),
        b'f' => Scalar::Bool(false),
        b'n' => Scalar::Null,
        _ if text.bytes().any(|byte| matches!(byte, b'.' | b'e' | b'E')) => {
            Scalar::Float(text.parse::<f64>().map_err(|_| Defer)?)
        }
        _ => Scalar::Int(text.parse::<i64>().ok()),
    })
}

impl Owned {
    fn scalar(&self) -> Result<Scalar<'_>, Defer> {
        Ok(match self {
            Owned::Null => Scalar::Null,
            Owned::Bool(flag) => Scalar::Bool(*flag),
            Owned::Int(text) => Scalar::Int(text.parse::<i64>().ok()),
            Owned::Float(text) => Scalar::Float(text.parse::<f64>().map_err(|_| Defer)?),
            Owned::Str(text) => Scalar::Str(Cow::Borrowed(text)),
            Owned::Container => Scalar::Container,
        })
    }
}

/// `expand_profile` restricted to the wanted `details` members of one row.
struct Resolver<'a> {
    slots: &'a [Option<&'a RawValue>],
    details_is_object: bool,
    /// False when the expanded row has no `details` mapping (`sort_value` returns `None`).
    details_is_mapping: bool,
    codes: Option<&'a HashMap<usize, Code>>,
    context: Option<&'a Slots>,
    type_level: Option<&'a Slots>,
}

impl<'a> Resolver<'a> {
    fn new(
        table: &'a Table,
        row: &Row<'a>,
        slots: &'a [Option<&'a RawValue>],
    ) -> Result<Self, Defer> {
        let details_is_object = row.details == DetailsKind::Object;
        let mut resolver = Resolver {
            slots,
            details_is_object,
            details_is_mapping: details_is_object,
            codes: None,
            context: None,
            type_level: None,
        };
        // `if profiles and row.get("profile_ref")`.
        if table.is_empty() {
            return Ok(resolver);
        };
        let Some(reference) = profile_reference(row.profile_ref)? else {
            return Ok(resolver);
        };
        let Some(entry) = table.get(reference.as_ref()) else {
            return Ok(resolver);
        };
        if details_is_object {
            resolver.codes = Some(&entry.codes);
            // expand_profile decodes every code, even ones outside the requested key.
            // A bad index in an unrelated field must raise Python's same IndexError.
            for (slot, code) in &entry.codes {
                if let Some(raw) = slots[*slot] {
                    code_index(raw, code.length)?;
                }
            }
        }
        if !entry.contexts.is_empty() && truthy(row.context_ref)? {
            let path = path_text(row.path)?;
            if let Some(level) = entry.contexts.get(path.as_ref()) {
                resolver.context = level.details.as_ref();
            }
        }
        resolver.type_level = entry.details.as_ref();
        if resolver.context.is_some() || resolver.type_level.is_some() {
            // `dict(expanded.get("details") or {})`: a mapping from here on.
            if row.details == DetailsKind::Other {
                return Err(Defer);
            }
            resolver.details_is_mapping = true;
        }
        Ok(resolver)
    }

    /// The expanded `details[name]` of slot `slot`: the row's own value (codes decoded), else the
    /// per-file context template, else the per-type template.
    fn get(&self, slot: usize) -> Result<Scalar<'a>, Defer> {
        let mut value = match self.slots[slot] {
            Some(raw) if self.details_is_object => raw_scalar(raw)?,
            _ => Scalar::Missing,
        };
        if let (Some(code), Some(raw)) = (self.codes.and_then(|c| c.get(&slot)), self.slots[slot]) {
            if let (Some(values), Some(index)) = (&code.values, code_index(raw, code.length)?) {
                value = values.get(index).ok_or(Defer)?.scalar()?;
            }
        }
        for level in [self.context, self.type_level].into_iter().flatten() {
            if let (Scalar::Missing, Some(template)) = (&value, level.get(&slot)) {
                value = template.scalar()?;
            }
        }
        Ok(value)
    }
}

/// Python list indexing applies only to JSON integers (not booleans).
fn code_index(raw: &RawValue, length: usize) -> Result<Option<usize>, Defer> {
    let value = raw.get();
    if !matches!(value.as_bytes()[0], b'-' | b'0'..=b'9') || value.contains(['.', 'e', 'E']) {
        return Ok(None);
    }
    let index = value.parse::<i64>().map_err(|_| Defer)?;
    let length = length as i64;
    let position = if index < 0 { index + length } else { index };
    if position < 0 || position >= length {
        return Err(Defer);
    }
    Ok(Some(position as usize))
}

/// `str(ref)` of a truthy `profile_ref`; `None` when falsy. Non-string references go to Python.
fn profile_reference(raw: Option<&RawValue>) -> Result<Option<Cow<'_, str>>, Defer> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    match raw_scalar(raw)? {
        Scalar::Null | Scalar::Bool(false) => Ok(None),
        Scalar::Str(text) if text.is_empty() => Ok(None),
        Scalar::Str(text) => Ok(Some(text)),
        _ => Err(Defer),
    }
}

fn truthy(raw: Option<&RawValue>) -> Result<bool, Defer> {
    let Some(raw) = raw else {
        return Ok(false);
    };
    match raw_scalar(raw)? {
        Scalar::Null | Scalar::Bool(false) => Ok(false),
        Scalar::Bool(true) => Ok(true),
        Scalar::Str(text) => Ok(!text.is_empty()),
        _ => Err(Defer),
    }
}

/// `str(row.get("path") or "")`.
fn path_text(raw: Option<&RawValue>) -> Result<Cow<'_, str>, Defer> {
    let Some(raw) = raw else {
        return Ok(Cow::Borrowed(""));
    };
    match raw_scalar(raw)? {
        Scalar::Null | Scalar::Bool(false) => Ok(Cow::Borrowed("")),
        Scalar::Str(text) => Ok(text),
        _ => Err(Defer),
    }
}

/// `sort_value(row, "timestamp")` then `SortKeyCollector.add` in chronological mode.
fn chronological(resolver: &Resolver<'_>, time_keys: usize) -> Result<Outcome, Defer> {
    for slot in 0..time_keys {
        let value = match resolver.get(slot)? {
            Scalar::Missing | Scalar::Null | Scalar::Container => continue,
            Scalar::Str(text) => {
                if is_blank(&text)? {
                    continue;
                }
                text
            }
            // A number or boolean is a value, but never a time.
            Scalar::Float(number) if !number.is_finite() => return Ok(Outcome::Missing),
            Scalar::Bool(_) | Scalar::Int(_) | Scalar::Float(_) => return Ok(Outcome::Unparsed),
        };
        let Some((value_ticks, has_offset)) = event_ticks(&value)? else {
            // WHY: the Python fallback may still read ISO date-only evidence.
            return Ok(Outcome::Text(value.into_owned()));
        };
        // WHY: supplemental precision can refine, but never supply, a recorded UTC offset.
        if has_offset {
            if let Scalar::Str(precise) = resolver.get(time_keys + slot)? {
                if let Some((precise_ticks, true)) = event_ticks(&precise)? {
                    if precise_ticks.div_euclid(10) == value_ticks.div_euclid(10) {
                        return Ok(Outcome::Integer(precise_ticks));
                    }
                }
            }
        }
        return Ok(Outcome::Integer(value_ticks));
    }
    Ok(Outcome::Missing)
}

/// ASCII characters `str.strip()`, `str.isspace()` and `\s` treat as whitespace.
fn is_py_ascii_space(byte: u8) -> bool {
    matches!(byte, 0x09..=0x0d | 0x1c..=0x20)
}

fn strip_py_ascii(text: &str) -> &str {
    text.trim_matches(|character: char| character.is_ascii() && is_py_ascii_space(character as u8))
}

/// `bytes.strip()`.
fn strip_ascii(mut line: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = line {
        if matches!(first, 0x09..=0x0d | 0x20) {
            line = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = line {
        if matches!(last, 0x09..=0x0d | 0x20) {
            line = rest;
        } else {
            break;
        }
    }
    line
}

/// `not value.strip()`. Text made only of non-ASCII whitespace is left to Python's Unicode tables.
fn is_blank(text: &str) -> Result<bool, Defer> {
    if text.is_ascii() {
        return Ok(text.bytes().all(is_py_ascii_space));
    }
    let blank = text
        .chars()
        .all(|character| character.is_whitespace() || matches!(character, '\u{1c}'..='\u{1f}'));
    if blank {
        Err(Defer)
    } else {
        Ok(false)
    }
}

// 640 is CPython's smallest configurable integer string limit. 128 opening
// delimiters (including any in strings) are a conservative bound on depth.
fn needs_python_json(line: &[u8]) -> bool {
    const LONG_DIGIT_RUN: usize = 640;
    if line.len() >= 128 && memchr::memchr2_iter(b'{', b'[', line).nth(127).is_some() {
        return true;
    }
    if line.len() < LONG_DIGIT_RUN {
        return false;
    }
    // A run of LONG_DIGIT_RUN digits covers one of these positions.
    let mut position = LONG_DIGIT_RUN / 2;
    while position < line.len() {
        if line[position].is_ascii_digit() {
            let before = line[..position]
                .iter()
                .rev()
                .take_while(|byte| byte.is_ascii_digit())
                .count();
            let after = line[position..]
                .iter()
                .take_while(|byte| byte.is_ascii_digit())
                .count();
            if before + after >= LONG_DIGIT_RUN {
                return true;
            }
        }
        position += LONG_DIGIT_RUN / 2;
    }
    false
}

fn two_digits(bytes: &[u8]) -> Option<i64> {
    match bytes {
        [high @ b'0'..=b'9', low @ b'0'..=b'9'] => {
            Some(i64::from(high - b'0') * 10 + i64::from(low - b'0'))
        }
        _ => None,
    }
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        _ => 28,
    }
}

/// Days from 1601-01-01 to the proleptic Gregorian date.
fn days_since_1601(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    // 584_694 = days from 0000-03-01 to 1601-01-01.
    era * 146_097 + day_of_era - 584_694
}

/// `filetime.event_timestamp_utc_ticks` on ASCII text: `(UTC 100 ns ticks, has offset)`, `None`
/// for "unparsed". Non-ASCII text and `24:00:00` (read differently across CPython versions) go to
/// Python.
fn event_ticks(text: &str) -> Result<Option<(i64, bool)>, Defer> {
    if !text.is_ascii() {
        return Err(Defer);
    }
    let bytes = strip_py_ascii(text).as_bytes();
    if bytes.len() < 19 {
        return Ok(None);
    }
    let shape = bytes[4] == b'-'
        && bytes[7] == b'-'
        && matches!(bytes[10], b'T' | b' ')
        && bytes[13] == b':'
        && bytes[16] == b':'
        && bytes[..4].iter().all(u8::is_ascii_digit);
    if !shape {
        return Ok(None);
    }
    let year = i64::from(bytes[0] - b'0') * 1000
        + i64::from(bytes[1] - b'0') * 100
        + i64::from(bytes[2] - b'0') * 10
        + i64::from(bytes[3] - b'0');
    let (Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        two_digits(&bytes[5..7]),
        two_digits(&bytes[8..10]),
        two_digits(&bytes[11..13]),
        two_digits(&bytes[14..16]),
        two_digits(&bytes[17..19]),
    ) else {
        return Ok(None);
    };
    let mut position = 19;
    let mut fraction: i64 = 0;
    if position < bytes.len() && matches!(bytes[position], b'.' | b',') {
        let digits = bytes[position + 1..]
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if digits == 0 {
            return Ok(None);
        }
        for index in 0..7 {
            let digit = if index < digits {
                i64::from(bytes[position + 1 + index] - b'0')
            } else {
                0
            };
            fraction = fraction * 10 + digit;
        }
        position += 1 + digits;
    }
    while position < bytes.len() && is_py_ascii_space(bytes[position]) {
        position += 1;
    }
    let mut offset_seconds: i64 = 0;
    let mut has_zone = false;
    if position < bytes.len() {
        match bytes[position] {
            b'Z' | b'z' => position += 1,
            sign @ (b'+' | b'-') => {
                let Some(hours) = bytes.get(position + 1..position + 3).and_then(two_digits) else {
                    return Ok(None);
                };
                position += 3;
                if bytes.get(position) == Some(&b':') {
                    position += 1;
                }
                let Some(minutes) = bytes.get(position..position + 2).and_then(two_digits) else {
                    return Ok(None);
                };
                position += 2;
                // `filetime._iso_offset_seconds`: an offset past 23:59 is "unparsed".
                if hours > 23 || minutes > 59 {
                    return Ok(None);
                }
                offset_seconds = (hours * 3600 + minutes * 60) * if sign == b'-' { -1 } else { 1 };
            }
            _ => return Ok(None),
        }
        has_zone = true;
    }
    if position != bytes.len() {
        return Ok(None);
    }
    // `datetime.fromisoformat(base)`.
    if hour == 24 {
        return Err(Defer);
    }
    if year < 1 || !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return Ok(None);
    }
    if hour > 23 || minute > 59 || second > 59 {
        return Ok(None);
    }
    let seconds = days_since_1601(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second
        - offset_seconds;
    let ticks = seconds * 10_000_000 + fraction;
    Ok(if ticks <= 0 {
        None
    } else {
        Some((ticks, has_zone))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supplemental_precision_without_offset_cannot_change_native_sort_order() {
        let projection = Projection {
            wanted: [("timestamp".into(), 0), ("timestamp_100ns".into(), 1)].into(),
            table: Table::new(),
            time_keys: 1,
        };
        for (record, expected) in [
            (
                br#"{"details":{"timestamp":"2024-01-01T00:00:00Z","timestamp_100ns":"2024-01-01T00:00:00.0000007"}}"#.as_slice(),
                133_485_408_000_000_000,
            ),
            (
                br#"{"details":{"timestamp":"2024-01-01T00:00:00Z","timestamp_100ns":"2024-01-01T09:00:00.0000007+09:00"}}"#.as_slice(),
                133_485_408_000_000_007,
            ),
        ] {
            assert!(matches!(projection.evaluate(record), Outcome::Integer(ticks) if ticks == expected));
        }
    }

    #[test]
    fn event_ticks_match_the_python_reader() {
        // Values printed by rapidtriage.core.filetime.event_timestamp_utc_ticks (CPython 3.12).
        let cases: [(&str, Option<(i64, bool)>); 19] = [
            (
                "2024-01-01T00:00:00.050489+00:00",
                Some((133_485_408_000_504_890, true)),
            ),
            (
                "2024-01-01T00:00:00.0504899Z",
                Some((133_485_408_000_504_899, true)),
            ),
            (
                "2024-01-01 09:00:00,5 +0900",
                Some((133_485_408_005_000_000, true)),
            ),
            (
                "2024-01-01T00:00:00",
                Some((133_485_408_000_000_000, false)),
            ),
            (
                "  2024-02-29T23:59:59.99999999z ",
                Some((133_537_247_999_999_999, true)),
            ),
            ("1601-01-01T00:00:00.0000001", Some((1, false))),
            ("1601-01-01T00:00:00", None),
            ("2023-02-29T00:00:00", None),
            ("2024-01-01T00:00:60", None),
            ("2024-01-01", None),
            ("2024-01-01T00:00:00.+00:00", None),
            ("2024-01-01T00:00:00 +09:0", None),
            ("0001-01-01T00:00:00Z", None),
            ("1600-12-31T23:59:59+00:00", None),
            (
                "9999-12-31T23:59:59.9999999-23:59",
                Some((2_650_468_607_399_999_999, true)),
            ),
            ("2024-01-01T00:00:00+24:00", None),
            ("2024-01-01T00:00:00+09:60", None),
            ("2024-01-01T24:00:00+24:00", None),
            (
                "2024-01-01T00:00:00\u{1f}+0900",
                Some((133_485_084_000_000_000, true)),
            ),
        ];
        for (text, expected) in cases {
            assert_eq!(event_ticks(text).ok().flatten(), expected, "{text}");
        }
        assert!(event_ticks("2024-01-01T24:00:00").is_err());
        assert!(event_ticks("２０２４-01-01T00:00:00").is_err());
    }
}
