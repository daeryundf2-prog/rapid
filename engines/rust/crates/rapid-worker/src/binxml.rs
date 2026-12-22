//! BinXML token walk of one record payload into the JSON object model.

use crate::binxml_value::{
    binxml_value_type_name, decode_template_value, decoded_value, read_binxml_value,
};
use crate::bytes::{read_u16_le, read_u32_le};

#[derive(Debug, Clone, PartialEq)]
struct BinXmlToken {
    offset: usize,
    token: u8,
    kind: String,
}

pub(crate) fn parse_binxml_object_model(payload: &[u8]) -> serde_json::Value {
    if payload.is_empty() {
        return serde_json::json!({
            "status": "not-decoded",
            "reason": "empty-record-payload",
            "tokens": [],
            "nodes": [],
            "warnings": []
        });
    }
    if payload[0] != 0x0f {
        return serde_json::json!({
            "status": "not-decoded",
            "reason": "missing-fragment-header",
            "first_byte": payload[0],
            "tokens": [],
            "nodes": [],
            "warnings": []
        });
    }
    let mut tokens: Vec<BinXmlToken> = Vec::new();
    let mut nodes: Vec<serde_json::Value> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut offset = 0usize;
    let mut stack: Vec<String> = Vec::new();
    let mut last_attribute: Option<(String, String)> = None;
    while offset < payload.len() && tokens.len() < 1024 {
        let token = payload[offset];
        let kind = binxml_token_kind(token).to_string();
        tokens.push(BinXmlToken {
            offset,
            token,
            kind: kind.clone(),
        });
        match token & 0xbf {
            0x00 => {
                break;
            }
            0x0f => {
                if offset + 4 > payload.len() {
                    warnings.push(format!("truncated-fragment-header:{offset}"));
                    break;
                }
                nodes.push(serde_json::json!({
                    "node_type": "fragment_header",
                    "offset": offset,
                    "major_version": payload[offset + 1],
                    "minor_version": payload[offset + 2],
                    "flags": payload[offset + 3]
                }));
                offset += 4;
                continue;
            }
            0x01 => {
                let (name, after_name) = read_binxml_name(payload, offset + 7);
                if name.is_empty() {
                    warnings.push(format!("truncated-start-element:{offset}"));
                    break;
                }
                let path = if stack.is_empty() {
                    name.clone()
                } else {
                    format!("{}/{}", stack.join("/"), name)
                };
                nodes.push(serde_json::json!({
                    "node_type": "start_element",
                    "offset": offset,
                    "name": name,
                    "path": path
                }));
                stack.push(name);
                offset = after_name;
                continue;
            }
            0x06 => {
                let (name, after_name) = read_binxml_name(payload, offset + 1);
                if name.is_empty() {
                    warnings.push(format!("truncated-attribute:{offset}"));
                    break;
                }
                let path = if stack.is_empty() {
                    format!("@{name}")
                } else {
                    format!("{}/@{name}", stack.join("/"))
                };
                nodes.push(serde_json::json!({
                    "node_type": "attribute",
                    "offset": offset,
                    "name": name,
                    "path": path
                }));
                last_attribute = Some((name, path));
                offset = after_name;
                continue;
            }
            0x02 => {
                nodes.push(serde_json::json!({
                    "node_type": "close_start_element",
                    "offset": offset,
                    "path": stack.join("/")
                }));
                offset += 1;
                continue;
            }
            0x03 => {
                let name = stack.pop().unwrap_or_default();
                nodes.push(serde_json::json!({
                    "node_type": "empty_element",
                    "offset": offset,
                    "name": name,
                    "path": stack.join("/")
                }));
                offset += 1;
                continue;
            }
            0x04 => {
                let name = stack.pop().unwrap_or_default();
                nodes.push(serde_json::json!({
                    "node_type": "end_element",
                    "offset": offset,
                    "name": name,
                    "path": stack.join("/")
                }));
                offset += 1;
                continue;
            }
            0x05 => {
                let decoded = read_binxml_value(payload, offset);
                let mut path = stack.join("/");
                let mut attribute_name = serde_json::Value::Null;
                if let Some((name, attribute_path)) = last_attribute.take() {
                    path = attribute_path;
                    attribute_name = serde_json::Value::String(name);
                }
                nodes.push(serde_json::json!({
                    "node_type": "value_text",
                    "offset": offset,
                    "path": path,
                    "attribute_name": attribute_name,
                    "text": decoded.text,
                    "value": decoded.json_value,
                    "value_type": decoded.value_type,
                    "raw_hex": decoded.raw_hex
                }));
                offset = decoded.end_offset;
                continue;
            }
            0x0d => {
                if offset + 4 > payload.len() {
                    warnings.push(format!("truncated-substitution:{offset}"));
                    break;
                }
                let substitution_index = read_u16_le(payload, offset + 1);
                let substitution_type = payload[offset + 3];
                nodes.push(serde_json::json!({
                    "node_type": "substitution",
                    "offset": offset,
                    "path": stack.join("/"),
                    "substitution_index": substitution_index,
                    "value_type": binxml_value_type_name(substitution_type),
                    "value_type_raw": format!("0x{substitution_type:02x}")
                }));
                offset += 4;
                continue;
            }
            0x0c => {
                let (node, after_template) = read_binxml_template_instance(payload, offset);
                if let Some(value) = node {
                    nodes.push(value);
                    offset = after_template;
                    continue;
                }
                warnings.push(format!("truncated-template-instance:{offset}"));
                break;
            }
            _ => {
                warnings.push(format!("unsupported-token:0x{token:02x}@{offset}"));
                offset += 1;
            }
        }
    }
    let extracted_fields = extract_binxml_fields(&nodes);
    let status = if nodes.iter().any(|node| {
        node.get("node_type").and_then(|value| value.as_str()) == Some("template_instance")
    }) {
        "template-instance-decoded"
    } else if nodes
        .iter()
        .any(|node| node.get("node_type").and_then(|value| value.as_str()) == Some("value_text"))
    {
        "object-model-decoded"
    } else if nodes.len() > 1 {
        "tokenized-no-values"
    } else {
        "not-decoded"
    };
    serde_json::json!({
        "status": status,
        "token_count": tokens.len(),
        "extracted_fields": extracted_fields,
        "tokens": tokens.iter().take(256).map(|item| serde_json::json!({
            "offset": item.offset,
            "token": item.token,
            "kind": item.kind
        })).collect::<Vec<_>>(),
        "nodes": nodes.into_iter().take(256).collect::<Vec<_>>(),
        "warnings": warnings
    })
}

pub(crate) fn binxml_model_status(model: &serde_json::Value) -> String {
    model
        .get("status")
        .and_then(|value| value.as_str())
        .unwrap_or("not-decoded")
        .to_string()
}

pub(crate) fn binxml_token_kind(token: u8) -> &'static str {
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

pub(crate) fn read_binxml_name(blob: &[u8], offset: usize) -> (String, usize) {
    if offset + 4 > blob.len() {
        return (String::new(), blob.len());
    }
    let first = read_u16_le(blob, offset) as usize;
    let second = read_u16_le(blob, offset + 2) as usize;
    let (char_count, start) = if first == 0 && second > 0 {
        (second, offset + 4)
    } else {
        (first, offset + 2)
    };
    let end = start.saturating_add(char_count.saturating_mul(2));
    if end > blob.len() {
        return (String::new(), blob.len());
    }
    let mut units = Vec::with_capacity(char_count);
    let mut cursor = start;
    while cursor + 1 < end {
        units.push(u16::from_le_bytes([blob[cursor], blob[cursor + 1]]));
        cursor += 2;
    }
    let after_nul = if end + 2 <= blob.len() && blob[end] == 0 && blob[end + 1] == 0 {
        end + 2
    } else {
        end
    };
    (String::from_utf16_lossy(&units), after_nul)
}

pub(crate) fn read_binxml_template_instance(
    blob: &[u8],
    offset: usize,
) -> (Option<serde_json::Value>, usize) {
    let marker_offset = offset + 1;
    if marker_offset >= blob.len() || blob[marker_offset] != 0xb0 {
        return (None, offset + 1);
    }
    let template_id_start = marker_offset + 1;
    let template_id_end = template_id_start + 16;
    if template_id_end > blob.len() {
        return (None, blob.len());
    }
    let template_id = blob[template_id_start..template_id_end]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join("");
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
            decoded_value("truncated", "", serde_json::Value::Null, &[], blob.len())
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
        cursor = if value_end <= blob.len() {
            value_end
        } else {
            blob.len()
        };
    }
    (
        Some(serde_json::json!({
            "node_type": "template_instance",
            "offset": offset,
            "template_id": template_id,
            "template_body_length": template_body_length,
            "template_body": template_body,
            "value_count": value_count,
            "value_specs": value_specs,
            "values": values,
            "decode_status": "template-body-and-values"
        })),
        cursor,
    )
}

pub(crate) fn extract_binxml_fields(nodes: &[serde_json::Value]) -> serde_json::Value {
    let mut fields = serde_json::Map::new();
    let mut event_data = serde_json::Map::new();
    let mut substitutions = Vec::new();
    for node in nodes {
        let node_type = node
            .get("node_type")
            .and_then(|value| value.as_str())
            .unwrap_or("");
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
                for value in values {
                    substitutions.push(value.clone());
                }
            }
        }
    }
    if !event_data.is_empty() {
        fields.insert(
            "event_data".to_string(),
            serde_json::Value::Object(event_data),
        );
    }
    if !substitutions.is_empty() {
        fields.insert(
            "substitutions".to_string(),
            serde_json::Value::Array(substitutions.into_iter().take(256).collect()),
        );
    }
    serde_json::Value::Object(fields)
}

pub(crate) fn promote_binxml_field(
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
        for (attribute_name, value) in attributes {
            out.push(0x06);
            out.extend_from_slice(&binxml_name(attribute_name));
            out.extend_from_slice(value);
        }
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
