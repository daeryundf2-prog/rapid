//! `expand_profile` restricted to the requested `details` members.

use std::borrow::Cow;
use std::collections::HashMap;

use serde::Deserialize;
use serde_json::value::RawValue;

use super::row::{DetailsKind, Row};
use super::Defer;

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
pub(super) struct Code {
    length: usize,
    // Only values the requested sort projects need to cross the Python boundary.
    values: Option<Vec<Owned>>,
}

#[derive(Deserialize)]
pub(super) struct TypeEntry {
    details: Option<Slots>,
    pub(super) codes: HashMap<usize, Code>,
    contexts: HashMap<String, Level>,
}

pub(super) type Table = HashMap<String, TypeEntry>;

/// A resolved `details` member as Python would see it after `expand_profile`.
pub(super) enum Scalar<'a> {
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
pub(super) struct Resolver<'a> {
    slots: &'a [Option<&'a RawValue>],
    details_is_object: bool,
    /// False when the expanded row has no `details` mapping (`sort_value` returns `None`).
    pub(super) details_is_mapping: bool,
    codes: Option<&'a HashMap<usize, Code>>,
    context: Option<&'a Slots>,
    type_level: Option<&'a Slots>,
}

impl<'a> Resolver<'a> {
    pub(super) fn new(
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
    pub(super) fn get(&self, slot: usize) -> Result<Scalar<'a>, Defer> {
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
