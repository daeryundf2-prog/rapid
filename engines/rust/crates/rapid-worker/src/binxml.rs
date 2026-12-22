//! BinXML token walk of one record payload into the JSON object model.

use crate::binxml_value::{
    binxml_value_type_name, decode_template_value, hex_bytes, read_binxml_value, truncated_value,
};
use crate::bytes::{read_u16_le, read_u32_le};

/// The walk over one payload: the nodes and warnings so far, the open elements and the attribute
/// waiting for its value.
#[derive(Default)]
struct ModelWalk {
    nodes: Vec<serde_json::Value>,
    warnings: Vec<String>,
    stack: Vec<String>,
    last_attribute: Option<(String, String)>,
}

impl ModelWalk {
    fn path(&self) -> String {
        self.stack.join("/")
    }

    fn child_path(&self, leaf: &str) -> String {
        if self.stack.is_empty() {
            leaf.to_string()
        } else {
            format!("{}/{leaf}", self.path())
        }
    }

    fn stop(&mut self, warning: String) -> Option<usize> {
        self.warnings.push(warning);
        None
    }

    fn template_instance(&mut self, payload: &[u8], offset: usize) -> Option<usize> {
        let Some((node, after_template)) = read_binxml_template_instance(payload, offset) else {
            return self.stop(format!("truncated-template-instance:{offset}"));
        };
        self.nodes.push(node);
        Some(after_template)
    }

    /// Handles any other token at `offset`: the offset of the next one, or `None` to end the walk.
    // WHY: nested template bodies recurse through the token loop; inlined there, this frame would
    // overflow the stack on a record that nests templates up to the chunk size.
    #[inline(never)]
    fn step(&mut self, payload: &[u8], offset: usize) -> Option<usize> {
        let token = payload[offset];
        match token & 0xbf {
            0x00 => None,
            0x0f => {
                if offset + 4 > payload.len() {
                    return self.stop(format!("truncated-fragment-header:{offset}"));
                }
                self.nodes.push(serde_json::json!({
                    "node_type": "fragment_header",
                    "offset": offset,
                    "major_version": payload[offset + 1],
                    "minor_version": payload[offset + 2],
                    "flags": payload[offset + 3]
                }));
                Some(offset + 4)
            }
            0x01 => {
                let length_offset = if start_element_has_dependency_id(payload, offset) {
                    offset + 3
                } else {
                    offset + 1
                };
                let (name, mut after_name) = read_binxml_name(payload, length_offset + 4);
                if name.is_empty() {
                    return self.stop(format!("truncated-start-element:{offset}"));
                }
                if token & 0x40 != 0 {
                    // WHY: format of MS-EVEN6 2.2.12: AttributeList starts with its DWORD byte length.
                    after_name += 4;
                    if after_name > payload.len() {
                        return self.stop(format!("truncated-attribute-list:{offset}"));
                    }
                }
                self.nodes.push(serde_json::json!({
                    "node_type": "start_element",
                    "offset": offset,
                    "name": name,
                    "path": self.child_path(&name)
                }));
                self.stack.push(name);
                Some(after_name)
            }
            0x06 => {
                let (name, after_name) = read_binxml_name(payload, offset + 1);
                if name.is_empty() {
                    return self.stop(format!("truncated-attribute:{offset}"));
                }
                let path = self.child_path(&format!("@{name}"));
                self.nodes.push(serde_json::json!({
                    "node_type": "attribute",
                    "offset": offset,
                    "name": name,
                    "path": path
                }));
                self.last_attribute = Some((name, path));
                Some(after_name)
            }
            0x02 => {
                self.nodes.push(serde_json::json!({
                    "node_type": "close_start_element",
                    "offset": offset,
                    "path": self.path()
                }));
                Some(offset + 1)
            }
            kind @ (0x03 | 0x04) => {
                let name = self.stack.pop().unwrap_or_default();
                self.nodes.push(serde_json::json!({
                    "node_type": if kind == 0x03 { "empty_element" } else { "end_element" },
                    "offset": offset,
                    "name": name,
                    "path": self.path()
                }));
                Some(offset + 1)
            }
            0x05 => {
                let decoded = read_binxml_value(payload, offset);
                let (attribute_name, path) = match self.last_attribute.take() {
                    Some((name, path)) => (serde_json::Value::String(name), path),
                    None => (serde_json::Value::Null, self.path()),
                };
                self.nodes.push(serde_json::json!({
                    "node_type": "value_text",
                    "offset": offset,
                    "path": path,
                    "attribute_name": attribute_name,
                    "text": decoded.text,
                    "value": decoded.json_value,
                    "value_type": decoded.value_type,
                    "raw_hex": decoded.raw_hex
                }));
                Some(decoded.end_offset)
            }
            0x0d => {
                if offset + 4 > payload.len() {
                    return self.stop(format!("truncated-substitution:{offset}"));
                }
                let substitution_type = payload[offset + 3];
                self.nodes.push(serde_json::json!({
                    "node_type": "substitution",
                    "offset": offset,
                    "path": self.path(),
                    "substitution_index": read_u16_le(payload, offset + 1),
                    "value_type": binxml_value_type_name(substitution_type),
                    "value_type_raw": format!("0x{substitution_type:02x}")
                }));
                Some(offset + 4)
            }
            _ => {
                self.warnings
                    .push(format!("unsupported-token:0x{token:02x}@{offset}"));
                Some(offset + 1)
            }
        }
    }
}

pub(crate) fn parse_binxml_object_model(payload: &[u8]) -> serde_json::Value {
    let Some(&first_byte) = payload.first() else {
        return serde_json::json!({
            "status": "not-decoded",
            "reason": "empty-record-payload",
            "tokens": [],
            "nodes": [],
            "warnings": []
        });
    };
    if first_byte != 0x0f {
        return serde_json::json!({
            "status": "not-decoded",
            "reason": "missing-fragment-header",
            "first_byte": first_byte,
            "tokens": [],
            "nodes": [],
            "warnings": []
        });
    }
    let mut token_count = 0usize;
    let mut tokens: Vec<serde_json::Value> = Vec::new();
    let mut walk = ModelWalk::default();
    let mut offset = 0usize;
    while offset < payload.len() && token_count < 1024 {
        let token = payload[offset];
        token_count += 1;
        if tokens.len() < 256 {
            tokens.push(serde_json::json!({
                "offset": offset,
                "token": token,
                "kind": binxml_token_kind(token)
            }));
        }
        let next = if token & 0xbf == 0x0c {
            walk.template_instance(payload, offset)
        } else {
            walk.step(payload, offset)
        };
        let Some(next) = next else {
            break;
        };
        offset = next;
    }
    let ModelWalk {
        mut nodes,
        warnings,
        ..
    } = walk;
    let extracted_fields = extract_binxml_fields(&nodes);
    let status = object_model_status(&nodes);
    nodes.truncate(256);
    serde_json::json!({
        "status": status,
        "token_count": token_count,
        "extracted_fields": extracted_fields,
        "tokens": tokens,
        "nodes": nodes,
        "warnings": warnings
    })
}

pub(crate) fn node_type(node: &serde_json::Value) -> Option<&str> {
    node.get("node_type").and_then(|value| value.as_str())
}

fn object_model_status(nodes: &[serde_json::Value]) -> &'static str {
    let has = |wanted: &str| nodes.iter().any(|node| node_type(node) == Some(wanted));
    if has("template_instance") {
        "template-instance-decoded"
    } else if has("value_text") {
        "object-model-decoded"
    } else if nodes.len() > 1 {
        "tokenized-no-values"
    } else {
        "not-decoded"
    }
}

pub(crate) fn binxml_model_status(model: &serde_json::Value) -> &str {
    model
        .get("status")
        .and_then(|value| value.as_str())
        .unwrap_or("not-decoded")
}

fn binxml_token_kind(token: u8) -> &'static str {
    match token & 0xbf {
        0x00 => "end-of-stream",
        0x01 => "start-element",
        0x02 => "close-start-element",
        0x03 => "empty-element",
        0x04 => "end-element",
        0x05 => "value-text",
        0x06 => "attribute",
        0x0c => "template-instance",
        0x0d => "substitution",
        0x0f => "fragment-header",
        _ => "unsupported",
    }
}

/// False for the MS-EVEN6 4.7 layout (outside a template): length, then a name matching its stored hash.
fn start_element_has_dependency_id(payload: &[u8], offset: usize) -> bool {
    if offset + 7 > payload.len()
        || offset
            .saturating_add(5)
            .saturating_add(read_u32_le(payload, offset + 1) as usize)
            > payload.len()
    {
        return true;
    }
    let (name, after_name) = read_binxml_name(payload, offset + 5);
    if name.is_empty() {
        return true;
    }
    let hash = payload[offset + 9..after_name - 2]
        .as_chunks::<2>()
        .0
        .iter()
        .fold(0u32, |hash, pair| {
            hash.wrapping_mul(65599)
                .wrapping_add(u32::from(u16::from_le_bytes(*pair)))
        });
    hash as u16 != read_u16_le(payload, offset + 5)
}

/// The MS-EVEN6 Name at `offset`: hash, character count, NUL-terminated UTF-16 text.
fn read_binxml_name(blob: &[u8], offset: usize) -> (String, usize) {
    if offset + 4 > blob.len() {
        return (String::new(), blob.len());
    }
    let start = offset + 4;
    let end = start + read_u16_le(blob, offset + 2) as usize * 2;
    if end + 2 > blob.len() {
        return (String::new(), blob.len());
    }
    let units: Vec<u16> = blob[start..end]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    (String::from_utf16_lossy(&units), end + 2)
}

/// The node of the template instance at `offset` and the offset after it.
fn read_binxml_template_instance(blob: &[u8], offset: usize) -> Option<(serde_json::Value, usize)> {
    if blob.get(offset + 1) != Some(&0xb0) {
        return None;
    }
    let template_id_start = offset + 2;
    let template_id_end = template_id_start + 16;
    let template_id = hex_bytes(blob.get(template_id_start..template_id_end)?);
    let mut cursor = template_id_end;
    let mut template_body = serde_json::Value::Null;
    let mut template_body_length = 0u32;
    if cursor + 4 <= blob.len() {
        let declared_template_length = read_u32_le(blob, cursor);
        let template_start = cursor + 4;
        let template_end = template_start.saturating_add(declared_template_length as usize);
        if declared_template_length > 0 && template_end <= blob.len() {
            template_body_length = declared_template_length;
            template_body = parse_binxml_object_model(&blob[template_start..template_end]);
            cursor = template_end;
        }
    }
    let value_count = if cursor + 4 <= blob.len() {
        let value = read_u32_le(blob, cursor);
        cursor += 4;
        value
    } else if cursor + 2 <= blob.len() {
        let value = read_u16_le(blob, cursor) as u32;
        cursor += 2;
        value
    } else {
        0
    };
    let mut value_specs = Vec::new();
    let mut values = Vec::new();
    for index in 0..usize::try_from(value_count).unwrap_or(0).min(256) {
        if cursor + 4 > blob.len() {
            break;
        }
        let value_size = read_u16_le(blob, cursor);
        let value_type = blob[cursor + 2];
        let value_start = cursor + 4;
        let value_end = value_start.saturating_add(value_size as usize);
        let decoded = if value_end <= blob.len() {
            decode_template_value(&blob[value_start..value_end], value_type)
        } else {
            truncated_value(blob.len())
        };
        value_specs.push(serde_json::json!({
            "index": index,
            "size": value_size,
            "value_type": binxml_value_type_name(value_type),
            "value_type_raw": format!("0x{value_type:02x}")
        }));
        values.push(serde_json::json!({
            "index": index,
            "value_type": decoded.value_type,
            "text": decoded.text,
            "value": decoded.json_value,
            "raw_hex": decoded.raw_hex
        }));
        cursor = value_end.min(blob.len());
    }
    Some((
        serde_json::json!({
            "node_type": "template_instance",
            "offset": offset,
            "template_id": template_id,
            "template_body_length": template_body_length,
            "template_body": template_body,
            "value_count": value_count,
            "value_specs": value_specs,
            "values": values,
            "decode_status": "template-body-and-values"
        }),
        cursor,
    ))
}

fn extract_binxml_fields(nodes: &[serde_json::Value]) -> serde_json::Value {
    let mut fields = serde_json::Map::new();
    let mut event_data = serde_json::Map::new();
    let mut substitutions = Vec::new();
    for node in nodes {
        let node_type = node_type(node).unwrap_or("");
        if node_type == "value_text" {
            let path = node
                .get("path")
                .and_then(|value| value.as_str())
                .unwrap_or("");
            let value = node.get("value").cloned().unwrap_or_else(|| {
                serde_json::Value::String(
                    node.get("text")
                        .and_then(|value| value.as_str())
                        .unwrap_or("")
                        .to_string(),
                )
            });
            promote_binxml_field(&mut fields, &mut event_data, path, value);
        } else if node_type == "substitution" {
            substitutions.push(node.clone());
        } else if node_type == "template_instance" {
            if let Some(template_fields) = node
                .get("template_body")
                .and_then(|value| value.get("extracted_fields"))
                .and_then(|value| value.as_object())
            {
                for (key, value) in template_fields {
                    fields.entry(key.clone()).or_insert_with(|| value.clone());
                }
            }
            if let Some(values) = node.get("values").and_then(|value| value.as_array()) {
                substitutions.extend_from_slice(values);
            }
        }
    }
    if !event_data.is_empty() {
        fields.insert(
            "event_data".to_string(),
            serde_json::Value::Object(event_data),
        );
    }
    substitutions.truncate(256);
    if !substitutions.is_empty() {
        fields.insert(
            "substitutions".to_string(),
            serde_json::Value::Array(substitutions),
        );
    }
    serde_json::Value::Object(fields)
}

fn promote_binxml_field(
    fields: &mut serde_json::Map<String, serde_json::Value>,
    event_data: &mut serde_json::Map<String, serde_json::Value>,
    path: &str,
    value: serde_json::Value,
) {
    let normalized = path.trim_matches('/');
    let key = match normalized {
        "Event/System/Provider/@Name" => "provider_name",
        "Event/System/EventID" => "event_id",
        "Event/System/Level" => "level",
        "Event/System/Channel" => "channel",
        "Event/System/Computer" => "computer",
        "Event/System/TimeCreated/@SystemTime" => "system_time",
        "Event/System/Execution/@ProcessID" => "process_id",
        "Event/System/Execution/@ThreadID" => "thread_id",
        "Event/System/Security/@UserID" => "user_sid",
        _ => "",
    };
    if !key.is_empty() {
        fields.insert(key.to_string(), value);
        return;
    }
    if let Some(name) = normalized.strip_prefix("Event/EventData/") {
        if !name.is_empty() {
            event_data.insert(name.to_string(), value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::render_evtx_message_preview;

    #[test]
    fn binxml_object_model_decodes_fragment_and_value_text() {
        let mut payload = vec![0x0f, 0x01, 0x01, 0x00, 0x05, 0x01];
        let text: Vec<u8> = "PowerShell"
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();
        payload.extend_from_slice(&(text.len() as u16).to_le_bytes());
        payload.extend_from_slice(&text);
        payload.push(0x00);

        let model = parse_binxml_object_model(&payload);

        assert_eq!(
            model["status"],
            serde_json::Value::from("object-model-decoded")
        );
        assert_eq!(
            model["nodes"][0]["node_type"],
            serde_json::Value::from("fragment_header")
        );
        assert_eq!(
            model["nodes"][1]["text"],
            serde_json::Value::from("PowerShell")
        );
        let rendering = render_evtx_message_preview(&model);
        assert_eq!(
            rendering["status"],
            serde_json::Value::from("builtin-preview")
        );
        assert_eq!(
            rendering["rendered_preview"],
            serde_json::Value::from("PowerShell")
        );
        assert_eq!(
            rendering["provider_message_resource_resolved"],
            serde_json::Value::from(false)
        );
    }

    #[test]
    fn binxml_object_model_decodes_template_instance_header() {
        let mut template_body = vec![0x0f, 0x01, 0x01, 0x00];
        template_body.extend_from_slice(&binxml_element(
            "EventData",
            &[binxml_element(
                "CommandLine",
                &[binxml_substitution(0, 0x01)],
            )],
        ));
        template_body.push(0x00);

        let mut payload = vec![0x0f, 0x01, 0x01, 0x00, 0x0c, 0xb0];
        payload.extend_from_slice(&[0x11; 16]);
        payload.extend_from_slice(&(template_body.len() as u32).to_le_bytes());
        payload.extend_from_slice(&template_body);
        payload.extend_from_slice(&1u32.to_le_bytes());
        let command: Vec<u8> = "Get-Process"
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();
        payload.extend_from_slice(&(command.len() as u16).to_le_bytes());
        payload.push(0x01);
        payload.push(0x00);
        payload.extend_from_slice(&command);

        let model = parse_binxml_object_model(&payload);

        assert_eq!(
            model["status"],
            serde_json::Value::from("template-instance-decoded")
        );
        assert_eq!(
            model["nodes"][1]["node_type"],
            serde_json::Value::from("template_instance")
        );
        assert_eq!(model["nodes"][1]["value_count"], serde_json::Value::from(1));
        assert_eq!(
            model["nodes"][1]["values"][0]["text"],
            serde_json::Value::from("Get-Process")
        );
    }

    #[test]
    fn binxml_object_model_promotes_event_system_and_eventdata_fields() {
        let mut payload = vec![0x0f, 0x01, 0x01, 0x00];
        payload.extend_from_slice(&binxml_element(
            "Event",
            &[
                binxml_element(
                    "System",
                    &[
                        binxml_element_with_attributes(
                            "Provider",
                            &[("Name", binxml_value_string("Microsoft-Windows-PowerShell"))],
                            &[],
                        ),
                        binxml_element("EventID", &[binxml_value_string("4104")]),
                        binxml_element("Channel", &[binxml_value_string("PowerShell/Operational")]),
                        binxml_element("Computer", &[binxml_value_string("WIN-01")]),
                        binxml_element_with_attributes(
                            "Execution",
                            &[
                                ("ProcessID", binxml_value_u32(4321)),
                                ("ThreadID", binxml_value_u32(8765)),
                            ],
                            &[],
                        ),
                    ],
                ),
                binxml_element(
                    "EventData",
                    &[binxml_element(
                        "CommandLine",
                        &[binxml_value_string("powershell -enc AAAA")],
                    )],
                ),
            ],
        ));
        payload.push(0x00);

        let model = parse_binxml_object_model(&payload);

        assert_eq!(
            model["extracted_fields"]["provider_name"],
            serde_json::Value::from("Microsoft-Windows-PowerShell")
        );
        assert_eq!(
            model["extracted_fields"]["event_id"],
            serde_json::Value::from("4104")
        );
        assert_eq!(
            model["extracted_fields"]["process_id"],
            serde_json::Value::from(4321)
        );
        assert_eq!(
            model["extracted_fields"]["event_data"]["CommandLine"],
            serde_json::Value::from("powershell -enc AAAA")
        );
        let rendering = render_evtx_message_preview(&model);
        assert_eq!(
            rendering["status"],
            serde_json::Value::from("rendered-builtin-template")
        );
        assert!(rendering["rendered_preview"]
            .as_str()
            .unwrap()
            .contains("powershell -enc AAAA"));
    }

    /// MS-EVEN6 2.2.12 and 4.7: outside a template there is no dependency id, and an attribute list
    /// starts with its byte length. The first element is `<Event>` of the 4.7 example.
    #[test]
    fn binxml_object_model_reads_the_layout_without_a_dependency_id() {
        let mut attribute = vec![0x06, 0x90, 0xd8];
        attribute.extend_from_slice(&binxml_name("AttrA")[2..]);
        attribute.extend_from_slice(&binxml_value_string("abc"));
        let mut element = vec![0xb7, 0x79];
        element.extend_from_slice(&binxml_name("Element3")[2..]);
        element.extend_from_slice(&(attribute.len() as u32).to_le_bytes());
        element.extend_from_slice(&attribute);
        element.push(0x03);
        let mut event = vec![0xba, 0x0c];
        event.extend_from_slice(&binxml_name("Event")[2..]);
        event.push(0x02);
        event.push(0x41);
        event.extend_from_slice(&(element.len() as u32).to_le_bytes());
        event.extend_from_slice(&element);
        event.push(0x04);
        let mut payload = vec![0x0f, 0x01, 0x01, 0x00, 0x01];
        payload.extend_from_slice(&(event.len() as u32).to_le_bytes());
        payload.extend_from_slice(&event);
        payload.push(0x00);

        let model = parse_binxml_object_model(&payload);

        assert_eq!(model["warnings"], serde_json::json!([]));
        let value = model["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|node| node_type(node) == Some("value_text"))
            .unwrap();
        assert_eq!(value["path"], "Event/Element3/@AttrA");
        assert_eq!(value["text"], "abc");
    }

    fn binxml_element(name: &str, children: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0x01, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00];
        out.extend_from_slice(&binxml_name(name));
        out.push(0x02);
        for child in children {
            out.extend_from_slice(child);
        }
        out.push(0x04);
        out
    }

    fn binxml_element_with_attributes(
        name: &str,
        attributes: &[(&str, Vec<u8>)],
        children: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut out = vec![0x41, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00];
        out.extend_from_slice(&binxml_name(name));
        let mut attribute_list = Vec::new();
        for (attribute_name, value) in attributes {
            attribute_list.push(0x06);
            attribute_list.extend_from_slice(&binxml_name(attribute_name));
            attribute_list.extend_from_slice(value);
        }
        out.extend_from_slice(&(attribute_list.len() as u32).to_le_bytes());
        out.extend_from_slice(&attribute_list);
        out.push(0x02);
        for child in children {
            out.extend_from_slice(child);
        }
        out.push(0x04);
        out
    }

    fn binxml_name(value: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(value.encode_utf16().count() as u16).to_le_bytes());
        for unit in value.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn binxml_value_string(value: &str) -> Vec<u8> {
        let mut out = vec![0x05, 0x01];
        out.extend_from_slice(&(value.encode_utf16().count() as u16).to_le_bytes());
        for unit in value.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }

    fn binxml_value_u32(value: u32) -> Vec<u8> {
        let mut out = vec![0x05, 0x08];
        out.extend_from_slice(&value.to_le_bytes());
        out
    }

    fn binxml_substitution(index: u16, value_type: u8) -> Vec<u8> {
        let mut out = vec![0x0d];
        out.extend_from_slice(&index.to_le_bytes());
        out.push(value_type);
        out
    }
}
