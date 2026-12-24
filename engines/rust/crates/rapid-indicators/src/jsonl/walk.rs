//! Traversal of one parsed row and its scalar candidates.

use std::borrow::Cow;

use super::policy::Policy;
use super::reply::{put_bytes, put_u32, put_u64, HIT, PYTHON_SCALAR};
use crate::json::Value;
use crate::scan;

/// Python `str(value)` for a JSON scalar; `None` for containers and null.
fn scalar_text<'v>(value: &'v Value) -> Option<&'v [u8]> {
    match value {
        Value::Str(text) => Some(text),
        Value::Int(b"-0") => Some(b"0"),
        Value::Int(digits) => Some(digits),
        Value::Bool(true) => Some(b"True"),
        Value::Bool(false) => Some(b"False"),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

fn member<'m, 'a>(members: &'m [(Cow<'a, [u8]>, Value<'a>)], key: &[u8]) -> Option<&'m Value<'a>> {
    members
        .iter()
        .find(|(name, _)| name.as_ref() == key)
        .map(|(_, value)| value)
}

fn has_key(value: &Value, key: &[u8]) -> bool {
    match value {
        Value::Object(members) => members
            .iter()
            .any(|(name, child)| name.as_ref() == key || has_key(child, key)),
        Value::Array(items) => items.iter().any(|child| has_key(child, key)),
        _ => false,
    }
}

type Members<'v> = [(Cow<'v, [u8]>, Value<'v>)];

/// One row's traversal. `Err(())` means "send the raw line to Python".
pub(super) struct Walker<'p> {
    pub(super) policy: &'p Policy,
    pub(super) index: u64,
    pub(super) pointer: Vec<u8>,
    pub(super) spans: Vec<[u32; 3]>,
    pub(super) out: Vec<u8>,
    pub(super) scalars: u64,
}

impl Walker<'_> {
    fn push_key(&mut self, key: &[u8]) {
        self.pointer.push(b'/');
        for &byte in key {
            match byte {
                b'~' => self.pointer.extend_from_slice(b"~0"),
                b'/' => self.pointer.extend_from_slice(b"~1"),
                _ => self.pointer.push(byte),
            }
        }
    }

    /// `context_from_mapping`: present, non-empty fields in policy order.
    fn context(&self, members: &[(Cow<[u8]>, Value)]) -> Result<Vec<u8>, ()> {
        let mut encoded = Vec::new();
        let mut count = 0;
        for (slot, key) in self.policy.context_keys.iter().enumerate() {
            let text = match member(members, key) {
                None | Some(Value::Null) => continue,
                // `str()` of a container is its repr: leave it to Python.
                Some(Value::Array(_) | Value::Object(_)) => return Err(()),
                Some(value) => scalar_text(value).ok_or(())?,
            };
            if text.is_empty() {
                continue;
            }
            put_u32(&mut encoded, slot as u32);
            put_bytes(&mut encoded, text)?;
            count += 1;
        }
        let mut framed = Vec::with_capacity(encoded.len() + 4);
        put_u32(&mut framed, count);
        framed.extend_from_slice(&encoded);
        Ok(framed)
    }

    /// `evidence_named`: the members are named by the evidence, so no name marks a tool field.
    fn object(&mut self, members: &[(Cow<[u8]>, Value)], evidence_named: bool) -> Result<(), ()> {
        let mut context: Option<Vec<u8>> = None;
        for (key, value) in members {
            let depth = self.pointer.len();
            self.push_key(key);
            match value {
                Value::Object(children) => {
                    if evidence_named || !self.policy.subtree(key) {
                        self.object(children, self.policy.evidence_named_map(key))?;
                    }
                }
                Value::Array(items) => {
                    if evidence_named || !self.policy.subtree(key) {
                        let scanned = evidence_named || !self.policy.leaf(key);
                        self.array(items, scanned.then_some(members), &mut context)?;
                    }
                }
                Value::Null => {}
                scalar => {
                    let text = scalar_text(scalar).ok_or(())?;
                    if (evidence_named || !self.policy.leaf(key)) && !text.is_empty() {
                        self.scalar(text, members, &mut context)?;
                    }
                }
            }
            self.pointer.truncate(depth);
        }
        Ok(())
    }

    /// Plain items belong to the field that holds the list: `scope` is that field's mapping, or
    /// `None` when the field is not scanned.
    fn array(
        &mut self,
        items: &[Value],
        scope: Option<&Members>,
        context: &mut Option<Vec<u8>>,
    ) -> Result<(), ()> {
        for (index, item) in items.iter().enumerate() {
            let depth = self.pointer.len();
            match item {
                Value::Object(children) => {
                    self.push_index(index);
                    self.object(children, false)?;
                }
                Value::Array(nested) => {
                    self.push_index(index);
                    self.array(nested, scope, context)?;
                }
                Value::Null => {}
                scalar => {
                    let text = scalar_text(scalar).ok_or(())?;
                    if let Some(members) = scope.filter(|_| !text.is_empty()) {
                        self.push_index(index);
                        self.scalar(text, members, context)?;
                    }
                }
            }
            self.pointer.truncate(depth);
        }
        Ok(())
    }

    fn push_index(&mut self, index: usize) {
        self.pointer
            .extend_from_slice(format!("/{index}").as_bytes());
    }

    fn scalar(
        &mut self,
        text: &[u8],
        members: &[(Cow<[u8]>, Value)],
        context: &mut Option<Vec<u8>>,
    ) -> Result<(), ()> {
        let tag = if text.is_ascii() {
            if text.len() > self.policy.max_scalar {
                return Ok(());
            }
            self.scalars += 1;
            self.spans.clear();
            scan::candidates(text, &mut self.spans);
            if self.spans.is_empty() {
                return Ok(());
            }
            HIT
        } else {
            if characters(text) > self.policy.max_scalar {
                return Ok(());
            }
            // Unicode classes and offsets stay with Python's regexes,
            // unless no candidate of any family can occur.
            if !may_match(text) {
                self.scalars += 1;
                return Ok(());
            }
            PYTHON_SCALAR
        };
        if context.is_none() {
            *context = Some(self.context(members)?);
        }
        self.hit(tag, text, context.as_deref().unwrap_or_default())
    }

    /// A `HIT` with spans, or a `PYTHON_SCALAR` that Python matches itself.
    fn hit(&mut self, tag: u8, text: &[u8], context: &[u8]) -> Result<(), ()> {
        self.out.push(tag);
        put_u64(&mut self.out, self.index);
        let pointer = std::mem::take(&mut self.pointer);
        let written = put_bytes(&mut self.out, &pointer);
        self.pointer = pointer;
        written?;
        put_bytes(&mut self.out, text)?;
        self.out.extend_from_slice(context);
        if tag == HIT {
            put_u32(&mut self.out, self.spans.len() as u32);
            for span in &self.spans {
                for value in span {
                    put_u32(&mut self.out, *value);
                }
            }
        }
        Ok(())
    }
}

/// Python `len()` of valid UTF-8: one per non-continuation byte.
fn characters(text: &[u8]) -> usize {
    text.iter().filter(|&&byte| byte & 0xc0 != 0x80).count()
}

/// Necessary conditions for any `URL_RE`, `IP_RE` or `HASH_RE` match, whatever
/// Unicode semantics apply: a literal `://`, three literal dots, or 32
/// consecutive ASCII hex digits (the hash class is not case-folded).
pub(super) fn may_match(text: &[u8]) -> bool {
    if text.windows(3).any(|window| window == b"://") {
        return true;
    }
    if text.iter().filter(|&&byte| byte == b'.').count() >= 3 {
        return true;
    }
    let mut run = 0;
    text.iter().any(|byte| {
        run = if byte.is_ascii_hexdigit() { run + 1 } else { 0 };
        run >= 32
    })
}

/// `str(row.get("artifact_type") or "")`, or `None` when that is a repr.
fn artifact_type<'v>(members: &'v [(Cow<[u8]>, Value)]) -> Option<&'v [u8]> {
    match member(members, b"artifact_type") {
        None | Some(Value::Null | Value::Bool(false)) => Some(b""),
        Some(Value::Int(b"0" | b"-0")) => Some(b""),
        Some(Value::Array(items)) if items.is_empty() => Some(b""),
        Some(Value::Object(members)) if members.is_empty() => Some(b""),
        Some(Value::Array(_) | Value::Object(_)) => None,
        Some(value) => scalar_text(value),
    }
}

pub(super) enum Row {
    /// Excluded type, or every candidate was emitted natively.
    Native(u64),
    /// Python must decode and scan this row.
    Python,
}

pub(super) fn scan_row(
    policy: &Policy,
    walker: &mut Walker,
    members: &[(Cow<[u8]>, Value)],
    line: &[u8],
) -> Row {
    // Every outcome, including an excluded row, starts from an empty reply.
    walker.out.clear();
    let Some(kind) = artifact_type(members) else {
        return Row::Python;
    };
    if policy.excluded_types.contains(kind) {
        return Row::Native(0);
    }
    if members
        .iter()
        .any(|(name, child)| name.as_ref() == b"ioc_hits" || has_key(child, b"ioc_hits"))
    {
        return Row::Python;
    }
    walker.scalars = 0;
    walker.pointer.clear();
    walker
        .pointer
        .extend_from_slice(format!("/artifacts/{}", walker.index).as_bytes());
    // Bound the reply: a row whose citations would dwarf its own text goes to Python.
    match walker.object(members, false) {
        Ok(()) if walker.out.len() <= 4 * line.len() + 65536 => Row::Native(walker.scalars),
        _ => Row::Python,
    }
}
