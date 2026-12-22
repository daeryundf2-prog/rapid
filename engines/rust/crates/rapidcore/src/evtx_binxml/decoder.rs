//! The chunk decoder: token parser, template cache and template instantiation.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::Arc;

use super::fields::{extract_event_fields, DecodedRecord};
use super::text::{hex_upper, utf16_lossy};
use super::values::{fixed_size, value_from_bytes};
use super::xml::render_element_xml;
use super::{decode_err, value, DecodeError, Element, Item, Raw, Res, ValueRef};

const RECORD_HEADER_SIZE: i64 = 24;
const MAX_DEPTH: u32 = 12;
const MAX_TOKENS: u32 = 200_000;
const MAX_SUBSTITUTIONS: u32 = 4096;
/// Element nesting above this is handed to the Python decoder (whose own
/// recursion limit decides the outcome there).
const MAX_NESTING: u32 = 200;
const XML_PREVIEW_LIMIT: usize = 4000;

#[derive(Debug)]
enum TemplateNode {
    Elem(TemplateElement),
    Val(ValueRef),
    /// Substitution index and whether it is optional (its declared value type is not used for rendering).
    Sub(u16, bool),
    Instance(Arc<Vec<Item>>, i64, u32),
}

#[derive(Debug)]
struct TemplateElement {
    name: Arc<str>,
    attrs: Vec<(Arc<str>, Vec<TemplateNode>)>,
    children: Vec<TemplateNode>,
}

impl TemplateElement {
    fn new(name: Arc<str>) -> Self {
        Self {
            name,
            attrs: Vec::new(),
            children: Vec::new(),
        }
    }
}

/// Chunk offsets are already well spread; SipHash is wasted on them.
#[derive(Default)]
struct OffsetHasher(u64);

impl Hasher for OffsetHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 = (self.0.rotate_left(5) ^ u64::from(*byte)).wrapping_mul(0x517C_C1B7_2722_0A95);
        }
    }

    fn write_i64(&mut self, value: i64) {
        self.0 = (value as u64).wrapping_mul(0x517C_C1B7_2722_0A95);
    }
}

type OffsetMap<V> = HashMap<i64, V, BuildHasherDefault<OffsetHasher>>;

pub struct ChunkDecoder {
    chunk: Vec<u8>,
    names: OffsetMap<(Arc<str>, i64)>,
    templates: OffsetMap<(Arc<Vec<TemplateNode>>, i64)>,
    pub template_parse_count: u64,
    tokens: u32,
    nesting: u32,
}

fn entity_text(name: &str) -> String {
    match name {
        "amp" => "&".to_string(),
        "lt" => "<".to_string(),
        "gt" => ">".to_string(),
        "quot" => "\"".to_string(),
        "apos" => "'".to_string(),
        _ => format!("&{name};"),
    }
}

fn push_node(stack: &mut [TemplateElement], in_attr: bool, node: TemplateNode) {
    let top = stack.last_mut().expect("parse stack keeps its root");
    match top.attrs.last_mut() {
        Some((_, parts)) if in_attr => parts.push(node),
        _ => top.children.push(node),
    }
}

fn close_top(stack: &mut Vec<TemplateElement>) {
    if stack.len() > 1 {
        let element = stack.pop().expect("checked length");
        if let Some(parent) = stack.last_mut() {
            parent.children.push(TemplateNode::Elem(element));
        }
    }
}

impl ChunkDecoder {
    pub fn new(chunk: Vec<u8>) -> Self {
        Self {
            chunk,
            names: OffsetMap::default(),
            templates: OffsetMap::default(),
            template_parse_count: 0,
            tokens: 0,
            nesting: 0,
        }
    }

    fn len(&self) -> i64 {
        self.chunk.len() as i64
    }

    fn u16_at(&self, offset: i64) -> Res<i64> {
        if offset < 0 || offset + 2 > self.len() {
            return decode_err(format!("u16 out of bounds @{offset}"));
        }
        let index = offset as usize;
        Ok(i64::from(u16::from_le_bytes([
            self.chunk[index],
            self.chunk[index + 1],
        ])))
    }

    fn u32_at(&self, offset: i64) -> Res<i64> {
        if offset < 0 || offset + 4 > self.len() {
            return decode_err(format!("u32 out of bounds @{offset}"));
        }
        let index = offset as usize;
        Ok(i64::from(u32::from_le_bytes([
            self.chunk[index],
            self.chunk[index + 1],
            self.chunk[index + 2],
            self.chunk[index + 3],
        ])))
    }

    fn byte_at(&self, offset: i64) -> Res<u8> {
        if offset < 0 || offset >= self.len() {
            return Err(DecodeError::Index("index out of range".to_string()));
        }
        Ok(self.chunk[offset as usize])
    }

    fn name(&mut self, offset: i64) -> Res<(Arc<str>, i64)> {
        if let Some((name, length)) = self.names.get(&offset) {
            return Ok((Arc::clone(name), *length));
        }
        let count = self.u16_at(offset + 6)?;
        let start = offset + 8;
        let end = start + count * 2;
        if end + 2 > self.len() {
            return decode_err(format!("name out of bounds @{offset}"));
        }
        let name: Arc<str> = Arc::from(utf16_lossy(&self.chunk[start as usize..end as usize]));
        let length = 8 + count * 2 + 2;
        self.names.insert(offset, (Arc::clone(&name), length));
        Ok((name, length))
    }

    /// The name a token's offset field at `field` points to, and where the token goes on: a name
    /// stored right after the field belongs to the token.
    fn name_reference(&mut self, field: i64) -> Res<(Arc<str>, i64)> {
        let name_offset = self.u32_at(field)?;
        let after = field + 4;
        let (name, name_length) = self.name(name_offset)?;
        let inline = if name_offset == after { name_length } else { 0 };
        Ok((name, after + inline))
    }

    fn value(&mut self, offset: i64, size: i64, value_type: u8, depth: u32) -> Res<ValueRef> {
        let end = offset + size;
        if size < 0 || end > self.len() {
            return decode_err(format!("value out of bounds @{offset}+{size}"));
        }
        if value_type != 0x21 {
            return value_from_bytes(
                &self.chunk[offset as usize..end as usize],
                value_type,
                offset,
            );
        }
        if depth >= MAX_DEPTH {
            return decode_err("nested BinXml too deep".to_string());
        }
        let nested = match self.parse(offset, end, depth + 1, true, false) {
            Ok((nodes, _)) => self.instantiate(&nodes, &[], depth + 1, false),
            Err(error) => Err(error),
        };
        match nested {
            Ok(items) => Ok(value(
                String::new(),
                Raw::Nested(Arc::new(items)),
                value_type,
            )),
            Err(DecodeError::Decode(_)) => Ok(value(
                hex_upper(&self.chunk[offset as usize..end as usize]),
                Raw::None,
                value_type,
            )),
            Err(other) => Err(other),
        }
    }

    fn parse(
        &mut self,
        mut pos: i64,
        end: i64,
        depth: u32,
        stop_after_instance: bool,
        in_template: bool,
    ) -> Res<(Vec<TemplateNode>, i64)> {
        let end = end.min(self.len());
        let mut stack = vec![TemplateElement::new(Arc::from(""))];
        let mut in_attr = false;
        while pos < end {
            self.tokens += 1;
            if self.tokens > MAX_TOKENS {
                return decode_err("token budget exhausted".to_string());
            }
            let token = self.chunk[pos as usize];
            match token & 0x0F {
                0x00 => {
                    pos += 1;
                    break;
                }
                0x0F => pos += 4,
                0x01 => {
                    // WHY: MS-EVEN6 2.2.12 format: the dependency id is optional outside a template definition.
                    // When it is there it says "no dependency"; else these bytes are the low half of the length.
                    let has_dependency_id = in_template || self.u16_at(pos + 1)? == 0xFFFF;
                    let (name, mut after) =
                        self.name_reference(pos + if has_dependency_id { 7 } else { 5 })?;
                    if token & 0x40 != 0 {
                        after += 4;
                    }
                    stack.push(TemplateElement::new(name));
                    in_attr = false;
                    pos = after;
                }
                0x06 => {
                    let (name, after) = self.name_reference(pos + 1)?;
                    if let Some(top) = stack.last_mut() {
                        top.attrs.push((name, Vec::new()));
                    }
                    in_attr = true;
                    pos = after;
                }
                0x02 => {
                    in_attr = false;
                    pos += 1;
                }
                0x03 | 0x04 => {
                    in_attr = false;
                    close_top(&mut stack);
                    pos += 1;
                }
                0x05 => {
                    let value_type = if pos + 1 < end {
                        self.chunk[(pos + 1) as usize]
                    } else {
                        0
                    };
                    let (value_offset, size) = if value_type == 0x01 {
                        (pos + 4, self.u16_at(pos + 2)? * 2)
                    } else if let Some(size) = fixed_size(value_type) {
                        (pos + 2, size)
                    } else if value_type == 0x13 {
                        let subs = if pos + 3 < end {
                            i64::from(self.chunk[(pos + 3) as usize]) * 4
                        } else {
                            0
                        };
                        (pos + 2, 8 + subs)
                    } else {
                        (pos + 4, self.u16_at(pos + 2)?)
                    };
                    let item = self.value(value_offset, size, value_type, depth)?;
                    push_node(&mut stack, in_attr, TemplateNode::Val(item));
                    pos = value_offset + size;
                }
                0x07 => {
                    let count = self.u16_at(pos + 1)?;
                    let item = self.value(pos + 3, count * 2, 0x01, depth)?;
                    push_node(&mut stack, in_attr, TemplateNode::Val(item));
                    pos += 3 + count * 2;
                }
                0x08 => {
                    let code_point = self.u16_at(pos + 1)?;
                    let character = char::from_u32(code_point as u32)
                        .ok_or(DecodeError::Unsupported("surrogate-character-reference"))?;
                    let item = value(character.to_string(), Raw::Int(code_point), 0x01);
                    push_node(&mut stack, in_attr, TemplateNode::Val(item));
                    pos += 3;
                }
                0x09 => {
                    let (name, after) = self.name_reference(pos + 1)?;
                    let item = value(entity_text(&name), Raw::Str(name.to_string()), 0x01);
                    push_node(&mut stack, in_attr, TemplateNode::Val(item));
                    pos = after;
                }
                0x0A => (_, pos) = self.name_reference(pos + 1)?,
                0x0B => {
                    let count = self.u16_at(pos + 1)?;
                    pos += 3 + count * 2;
                }
                0x0C => {
                    let (instance, next) = self.template_instance(pos, depth)?;
                    push_node(&mut stack, in_attr, instance);
                    pos = next;
                    if stop_after_instance && stack.len() == 1 {
                        break;
                    }
                }
                // 0x0D normal / 0x0E optional substitution (every nibble is handled).
                kind => {
                    if pos + 4 > end {
                        return decode_err(format!("truncated substitution @{pos}"));
                    }
                    let index = self.u16_at(pos + 1)? as u16;
                    debug_assert!(kind == 0x0D || kind == 0x0E);
                    push_node(&mut stack, in_attr, TemplateNode::Sub(index, kind == 0x0E));
                    pos += 4;
                }
            }
        }
        while stack.len() > 1 {
            close_top(&mut stack);
        }
        let root = stack.pop().expect("parse stack keeps its root");
        Ok((root.children, pos))
    }

    fn template(&mut self, template_offset: i64, depth: u32) -> Res<(Arc<Vec<TemplateNode>>, i64)> {
        if let Some((nodes, length)) = self.templates.get(&template_offset) {
            return Ok((Arc::clone(nodes), *length));
        }
        let data_length = self.u32_at(template_offset + 20)?;
        let body = template_offset + 24;
        if data_length <= 0 || body + data_length > self.len() {
            return decode_err(format!("template out of bounds @{template_offset}"));
        }
        let (nodes, _) = self.parse(body, body + data_length, depth, false, true)?;
        let nodes = Arc::new(nodes);
        self.templates
            .insert(template_offset, (Arc::clone(&nodes), data_length));
        self.template_parse_count += 1;
        Ok((nodes, data_length))
    }

    fn template_instance(&mut self, pos: i64, depth: u32) -> Res<(TemplateNode, i64)> {
        let template_offset = self.u32_at(pos + 6)?;
        let mut cursor = pos + 10;
        let (nodes, data_length) = self.template(template_offset, depth)?;
        if template_offset == cursor {
            cursor = template_offset + 24 + data_length;
        }
        let count = self.u32_at(cursor)?;
        if count > i64::from(MAX_SUBSTITUTIONS) {
            return decode_err(format!("substitution count {count} @{cursor}"));
        }
        cursor += 4;
        let mut descriptors = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let size = self.u16_at(cursor)?;
            let value_type = self.byte_at(cursor + 2)?;
            descriptors.push((size, value_type));
            cursor += 4;
        }
        let mut values = Vec::with_capacity(descriptors.len());
        for (size, value_type) in descriptors {
            values.push(self.value(cursor, size, value_type, depth)?);
            cursor += size;
        }
        let items = self.instantiate(&nodes, &values, depth, false)?;
        Ok((
            TemplateNode::Instance(Arc::new(items), template_offset, count as u32),
            cursor,
        ))
    }

    fn instantiate(
        &mut self,
        nodes: &[TemplateNode],
        values: &[ValueRef],
        depth: u32,
        inner: bool,
    ) -> Res<Vec<Item>> {
        self.nesting += 1;
        let result = if self.nesting > MAX_NESTING {
            Err(DecodeError::Unsupported("element-nesting-too-deep"))
        } else {
            self.instantiate_nodes(nodes, values, depth, inner)
        };
        self.nesting -= 1;
        result
    }

    fn instantiate_nodes(
        &mut self,
        nodes: &[TemplateNode],
        values: &[ValueRef],
        depth: u32,
        inner: bool,
    ) -> Res<Vec<Item>> {
        let mut output = Vec::with_capacity(nodes.len());
        for node in nodes {
            if let TemplateNode::Elem(template) = node {
                let mut attrs = Vec::with_capacity(template.attrs.len());
                for (name, parts) in &template.attrs {
                    if let Some(attribute) = attribute_value(parts, values) {
                        attrs.push((Arc::clone(name), attribute));
                    }
                }
                // WHY: format of MS-EVEN6 2.2.12.1 and 3.1.4.7.2, as wevtapi renders it: a NULL optional substitution
                // leaves out the element around it. The dependency id alone does not, and the root of the record always stays.
                let omitted = (inner || depth > 0)
                    && template.children.iter().any(|part| match part {
                        TemplateNode::Sub(index, true) => values
                            .get(usize::from(*index))
                            .is_some_and(|found| found.value_type == 0x00),
                        _ => false,
                    });
                let children = if omitted {
                    Vec::new()
                } else {
                    self.instantiate(&template.children, values, depth, true)?
                };
                output.push(Item::Elem(Arc::new(Element {
                    name: Arc::clone(&template.name),
                    attrs,
                    children,
                    omitted,
                })));
            } else {
                resolve_into(node, values, &mut output);
            }
        }
        Ok(output)
    }

    /// Decode one record (`record_offset`/`record_size` chunk-relative).
    pub fn decode_record(
        &mut self,
        record_offset: i64,
        record_size: i64,
        render_xml: bool,
    ) -> Res<DecodedRecord> {
        self.tokens = 0;
        self.nesting = 0;
        let body_start = record_offset + RECORD_HEADER_SIZE;
        let body_end = record_offset + record_size - 4;
        let (nodes, _) = self.parse(body_start, body_end, 0, true, false)?;
        let mut template_offsets = Vec::new();
        let mut substitution_count = 0u64;
        for node in &nodes {
            if let TemplateNode::Instance(_, offset, count) = node {
                template_offsets.push(*offset);
                substitution_count += u64::from(*count);
            }
        }
        let items = self.instantiate(&nodes, &[], 0, false)?;
        let root = items
            .into_iter()
            .find_map(|item| match item {
                Item::Elem(element) => Some(element),
                Item::Val(_) => None,
            })
            .ok_or_else(|| DecodeError::Decode("record has no root element".to_string()))?;
        if tree_depth_exceeds(&root, MAX_NESTING) {
            return Err(DecodeError::Unsupported("element-nesting-too-deep"));
        }
        let mut decoded = extract_event_fields(&root);
        decoded.template_offsets = template_offsets;
        decoded.substitution_count = substitution_count;
        if render_xml {
            decoded.rendered_xml = Some(render_element_xml(&root, XML_PREVIEW_LIMIT));
        }
        Ok(decoded)
    }
}

fn attribute_value(parts: &[TemplateNode], values: &[ValueRef]) -> Option<ValueRef> {
    let mut items = Vec::new();
    for part in parts {
        resolve_into(part, values, &mut items);
    }
    let mut resolved = items.into_iter().map(|item| match item {
        Item::Val(found) => found,
        Item::Elem(element) => value(flatten_text(&element.children).join(" "), Raw::None, 0x01),
    });
    // Optional/NULL substitution: the attribute is not rendered.
    let first = resolved.next()?;
    let Some(second) = resolved.next() else {
        return Some(first);
    };
    let mut text = first.text.clone();
    text.push_str(&second.text);
    resolved.for_each(|item| text.push_str(&item.text));
    Some(value(text, Raw::None, 0x01))
}

fn resolve_into(node: &TemplateNode, values: &[ValueRef], output: &mut Vec<Item>) {
    match node {
        TemplateNode::Sub(index, _) => {
            let Some(found) = values.get(usize::from(*index)) else {
                return;
            };
            if found.value_type == 0x00 {
                return;
            }
            if found.value_type == 0x21 {
                if let Raw::Nested(items) = &found.raw {
                    output.extend(items.iter().cloned());
                    return;
                }
            }
            output.push(Item::Val(Arc::clone(found)));
        }
        TemplateNode::Instance(items, _, _) => output.extend(items.iter().cloned()),
        TemplateNode::Val(found) => output.push(Item::Val(Arc::clone(found))),
        // Python passes a template element through `_resolve` unchanged; it is
        // neither a value nor an element, so attribute resolution skips it.
        TemplateNode::Elem(_) => {}
    }
}

fn flatten_text(items: &[Item]) -> Vec<&str> {
    let mut texts = Vec::new();
    for item in items {
        match item {
            Item::Val(found) => {
                if !found.text.is_empty() {
                    texts.push(found.text.as_str());
                }
            }
            Item::Elem(element) => texts.extend(flatten_text(&element.children)),
        }
    }
    texts
}

fn tree_depth_exceeds(element: &Element, budget: u32) -> bool {
    if budget == 0 {
        return true;
    }
    element
        .elements()
        .any(|child| tree_depth_exceeds(child, budget - 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name_node(name: &str) -> Vec<u8> {
        let mut out = vec![0u8; 6];
        out.extend_from_slice(&(name.encode_utf16().count() as u16).to_le_bytes());
        for unit in name.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out.extend_from_slice(&[0, 0]);
        out
    }

    /// `<Event><System><Channel>Security</Channel></System><EventData>
    /// <Data Name="A">x</Data></EventData></Event>` as inline tokens.
    fn sample_chunk() -> (Vec<u8>, i64, i64) {
        let mut chunk = vec![0u8; 512];
        let record = chunk.len();
        chunk.extend_from_slice(b"**\0\0");
        chunk.extend_from_slice(&[0u8; 20]);
        chunk.extend_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
        let open = |chunk: &mut Vec<u8>, name: &str, attrs: bool| {
            let start = chunk.len() as u32;
            chunk.push(if attrs { 0x41 } else { 0x01 });
            chunk.extend_from_slice(&[0xFF, 0xFF, 0, 0, 0, 0]);
            chunk.extend_from_slice(&(start + 11).to_le_bytes());
            chunk.extend_from_slice(&name_node(name));
            if attrs {
                chunk.extend_from_slice(&[0, 0, 0, 0]);
            }
        };
        let text = |chunk: &mut Vec<u8>, value: &str| {
            chunk.extend_from_slice(&[0x05, 0x01]);
            chunk.extend_from_slice(&(value.encode_utf16().count() as u16).to_le_bytes());
            for unit in value.encode_utf16() {
                chunk.extend_from_slice(&unit.to_le_bytes());
            }
        };
        open(&mut chunk, "Event", false);
        chunk.push(0x02);
        open(&mut chunk, "System", false);
        chunk.push(0x02);
        open(&mut chunk, "Channel", false);
        chunk.push(0x02);
        text(&mut chunk, "Security");
        chunk.push(0x04);
        chunk.push(0x04);
        open(&mut chunk, "EventData", false);
        chunk.push(0x02);
        open(&mut chunk, "Data", true);
        let attr_start = chunk.len() as u32;
        chunk.push(0x06);
        chunk.extend_from_slice(&(attr_start + 5).to_le_bytes());
        chunk.extend_from_slice(&name_node("Name"));
        text(&mut chunk, "A");
        chunk.push(0x02);
        text(&mut chunk, "x<&");
        chunk.push(0x04);
        chunk.push(0x04);
        chunk.push(0x04);
        chunk.push(0x00);
        let size = (chunk.len() - record + 4) as u32;
        chunk.extend_from_slice(&size.to_le_bytes());
        chunk[record + 4..record + 8].copy_from_slice(&size.to_le_bytes());
        chunk.resize(65536, 0);
        (chunk, record as i64, i64::from(size))
    }

    #[test]
    fn decodes_inline_record() {
        let (chunk, offset, size) = sample_chunk();
        let mut decoder = ChunkDecoder::new(chunk);
        let decoded = decoder.decode_record(offset, size, true).unwrap();
        assert_eq!(
            decoded.system_fields,
            vec![("Channel", "Security".to_string())]
        );
        assert_eq!(decoded.event_data_sequence.len(), 1);
        assert_eq!(decoded.event_data_sequence[0].name, "A");
        assert_eq!(decoded.event_data_sequence[0].value, "x<&");
        assert_eq!(decoded.event_data_source, "EventData");
        assert_eq!(
            decoded.event_data_sequence[0].path,
            "Event/EventData/Data[A]"
        );
        assert_eq!(
            decoded.rendered_xml.as_deref(),
            Some("<Event><System><Channel>Security</Channel></System><EventData><Data Name=\"A\">x&lt;&amp;</Data></EventData></Event>")
        );
    }

    #[test]
    fn truncated_record_reports_python_error_text() {
        let (chunk, offset, _) = sample_chunk();
        let mut decoder = ChunkDecoder::new(chunk);
        // Body ends inside the first element header: u32 name offset read is
        // still in the chunk, so parsing stops without a root element.
        let error = decoder.decode_record(offset, 30, false).unwrap_err();
        assert_eq!(
            error,
            DecodeError::Decode("record has no root element".to_string())
        );
    }
}
