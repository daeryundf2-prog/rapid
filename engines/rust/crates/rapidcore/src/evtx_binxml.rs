// Chunk BinXML decoder for EVTX records — a line-for-line port of the Python
// `EvtxChunkDecoder` / `extract_evtx_event_fields` / `render_evtx_element_xml`
// in rapidtriage/artifacts/windows/eventlog.py (decoder version
// "evtx-chunk-binxml-decoder-v2").
//
// The Python decoder is the reference: every decoded value text, dict order,
// template/name cache effect, token budget and error message must match it so
// the rows built from either decoder are identical. Inputs where Rust cannot
// reproduce Python byte-for-byte (lone-surrogate character references,
// non-ASCII ANSI strings that Python decodes as cp949, element trees deep
// enough to approach Python's recursion limit) return `Unsupported`; the
// Python bridge then decodes that chunk with the Python decoder.

use std::sync::Arc;

mod decoder;
mod fields;
mod float_repr;
mod text;
mod values;
mod xml;

pub use decoder::ChunkDecoder;
pub use fields::{DecodedRecord, SequenceItem};
pub use float_repr::python_float_repr;
pub use text::{filetime_to_iso_100ns, sid_to_string};
pub use values::value_type_name;

pub const DECODER_VERSION: &str = "evtx-chunk-binxml-decoder-v2";

#[derive(Debug, Clone, PartialEq)]
pub enum DecodeError {
    /// Python `EvtxDecodeError(message)`.
    Decode(String),
    /// Python `IndexError(message)` (bytes index past the chunk end).
    Index(String),
    /// Not reproducible in Rust; decode with the Python decoder instead.
    Unsupported(&'static str),
}

type Res<T> = Result<T, DecodeError>;

fn decode_err<T>(message: String) -> Res<T> {
    Err(DecodeError::Decode(message))
}

/// Python-side `EvtxValue.raw` (only the shape that reaches rows matters:
/// `TimeCreated` is used as FILETIME when it is an int).
#[derive(Debug, Clone)]
pub enum Raw {
    None,
    Int(i64),
    UInt(u64),
    Float(f64),
    Bool(bool),
    Str(String),
    /// The raw value is the value text itself (strings, GUID/SID/SYSTEMTIME text).
    Text,
    List(Vec<String>),
    Nested(Arc<Vec<Item>>),
}

#[derive(Debug)]
pub struct Value {
    pub text: String,
    pub raw: Raw,
    pub value_type: u8,
}

type ValueRef = Arc<Value>;

fn value(text: String, raw: Raw, value_type: u8) -> ValueRef {
    Arc::new(Value {
        text,
        raw,
        value_type,
    })
}

#[derive(Debug, Clone)]
pub enum Item {
    Elem(Arc<Element>),
    Val(ValueRef),
}

#[derive(Debug)]
pub struct Element {
    pub name: Arc<str>,
    pub attrs: Vec<(Arc<str>, ValueRef)>,
    pub children: Vec<Item>,
    /// Its optional substitution is NULL: not rendered, but it keeps its place in the event data.
    pub omitted: bool,
}

impl Element {
    fn child(&self, name: &str) -> Option<&Element> {
        self.children.iter().find_map(|item| match item {
            Item::Elem(element) if &*element.name == name && !element.omitted => Some(&**element),
            _ => None,
        })
    }

    fn elements(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|item| match item {
            Item::Elem(element) => Some(&**element),
            Item::Val(_) => None,
        })
    }

    fn attr(&self, name: &str) -> Option<&ValueRef> {
        self.attrs
            .iter()
            .find(|(key, _)| &**key == name)
            .map(|(_, value)| value)
    }

    fn text_value(&self) -> ValueRef {
        let values: Vec<&ValueRef> = self
            .children
            .iter()
            .filter_map(|item| match item {
                Item::Val(value) => Some(value),
                Item::Elem(_) => None,
            })
            .collect();
        if values.len() == 1 {
            return Arc::clone(values[0]);
        }
        let text: String = values.iter().map(|item| item.text.as_str()).collect();
        value(text, Raw::None, if values.is_empty() { 0x00 } else { 0x01 })
    }
}
