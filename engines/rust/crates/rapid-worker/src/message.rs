//! Message previews rendered from the decoded BinXML fields.

use crate::binxml::binxml_model_status;
use crate::binxml_value::json_scalar_to_text;

pub(crate) fn render_evtx_message_preview(binxml_model: &serde_json::Value) -> serde_json::Value {
    if let Some(rendered) = render_builtin_event_message(binxml_model) {
        return rendered;
    }
    let mut values = Vec::new();
    collect_binxml_preview_values(binxml_model, &mut values);
    let preview = values
        .iter()
        .filter(|value| !value.trim().is_empty())
        .take(8)
        .cloned()
        .collect::<Vec<_>>()
        .join(" | ");
    if preview.is_empty() {
        return serde_json::json!({
            "status": "unresolved-provider-template",
            "renderer": "rapid-worker-provider-message-preview",
            "provider_message_resource_resolved": false,
            "validation_required": true,
            "rendered_preview": "",
            "limitations": [
                "provider-message-resource-not-loaded",
                "binxml-values-insufficient-for-template-rendering"
            ]
        });
    }
    serde_json::json!({
        "status": "builtin-preview",
        "renderer": "rapid-worker-provider-message-preview",
        "provider_message_resource_resolved": false,
        "validation_required": true,
        "rendered_preview": preview,
        "value_count": values.len(),
        "limitations": [
            "provider-message-resource-not-loaded",
            "preview-is-not-report-grade-message"
        ]
    })
}

pub(crate) fn render_builtin_event_message(
    binxml_model: &serde_json::Value,
) -> Option<serde_json::Value> {
    let fields = binxml_model
        .get("extracted_fields")
        .and_then(|value| value.as_object())?;
    let event_id = fields.get("event_id").map(json_scalar_to_text)?;
    let provider = fields
        .get("provider_name")
        .map(json_scalar_to_text)
        .unwrap_or_default();
    let channel = fields
        .get("channel")
        .map(json_scalar_to_text)
        .unwrap_or_default();
    let computer = fields
        .get("computer")
        .map(json_scalar_to_text)
        .unwrap_or_default();
    let event_data = fields
        .get("event_data")
        .and_then(|value| value.as_object())
        .cloned()
        .unwrap_or_default();
    let substitutions = fields
        .get("substitutions")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default();
    let message = match event_id.as_str() {
        "4104" => format!(
            "PowerShell script block was recorded. Script={}.",
            first_event_value(
                &event_data,
                &substitutions,
                &["ScriptBlockText", "CommandLine", "Payload"]
            )
        ),
        "4624" => format!(
            "An account successfully logged on. User={}; logon_type={}; source={}.",
            first_event_value(
                &event_data,
                &substitutions,
                &["TargetUserName", "SubjectUserName", "User"]
            ),
            first_event_value(&event_data, &substitutions, &["LogonType"]),
            first_event_value(
                &event_data,
                &substitutions,
                &["IpAddress", "SourceAddress", "SourceIp"]
            )
        ),
        "4688" => format!(
            "A process was created. Process={}; command={}; parent={}.",
            first_event_value(
                &event_data,
                &substitutions,
                &["NewProcessName", "ProcessName", "Image"]
            ),
            first_event_value(
                &event_data,
                &substitutions,
                &["CommandLine", "ProcessCommandLine"]
            ),
            first_event_value(
                &event_data,
                &substitutions,
                &["ParentProcessName", "CreatorProcessName"]
            )
        ),
        "7045" => format!(
            "A service was installed. Service={}; image={}; account={}.",
            first_event_value(&event_data, &substitutions, &["ServiceName"]),
            first_event_value(
                &event_data,
                &substitutions,
                &["ServiceFileName", "ImagePath"]
            ),
            first_event_value(&event_data, &substitutions, &["AccountName", "User"])
        ),
        "1102" => "The audit log was cleared.".to_string(),
        _ => return None,
    };
    Some(serde_json::json!({
        "status": "rendered-builtin-template",
        "renderer": "rapid-worker-builtin-template",
        "provider_message_resource_resolved": false,
        "validation_required": true,
        "rendered_preview": message,
        "message": message,
        "event_id": event_id,
        "provider_name": provider,
        "channel": channel,
        "computer": computer,
        "provenance": {
            "renderer": "rapid-worker-builtin-template",
            "provider_message_resource_resolved": false,
            "native_binxml_status": binxml_model_status(binxml_model),
            "template_value_count": substitutions.len()
        },
        "limitations": [
            "provider-message-resource-not-loaded",
            "builtin-template-is-validation-required",
            "locale-specific-provider-message-not-resolved"
        ]
    }))
}

pub(crate) fn first_event_value(
    event_data: &serde_json::Map<String, serde_json::Value>,
    substitutions: &[serde_json::Value],
    keys: &[&str],
) -> String {
    for key in keys {
        if let Some(value) = event_data.get(*key) {
            let text = json_scalar_to_text(value);
            if !text.is_empty() {
                return text;
            }
        }
    }
    for substitution in substitutions {
        if let Some(text) = substitution.get("text").and_then(|value| value.as_str()) {
            if !text.is_empty() {
                return text.to_string();
            }
        }
    }
    String::new()
}

pub(crate) fn collect_binxml_preview_values(model: &serde_json::Value, output: &mut Vec<String>) {
    if let Some(fields) = model
        .get("extracted_fields")
        .and_then(|value| value.as_object())
    {
        for key in [
            "provider_name",
            "event_id",
            "channel",
            "computer",
            "system_time",
        ] {
            if let Some(value) = fields.get(key) {
                output.push(json_scalar_to_text(value));
            }
        }
        if let Some(event_data) = fields.get("event_data").and_then(|value| value.as_object()) {
            for value in event_data.values().take(32) {
                output.push(json_scalar_to_text(value));
            }
        }
        if let Some(substitutions) = fields
            .get("substitutions")
            .and_then(|value| value.as_array())
        {
            for value in substitutions.iter().take(32) {
                if let Some(text) = value.get("text").and_then(|text| text.as_str()) {
                    output.push(text.to_string());
                }
            }
        }
    }
    if let Some(nodes) = model.get("nodes").and_then(|value| value.as_array()) {
        for node in nodes {
            if node.get("node_type").and_then(|value| value.as_str()) == Some("value_text") {
                if let Some(text) = node.get("text").and_then(|value| value.as_str()) {
                    output.push(text.to_string());
                }
            }
            if let Some(template_body) = node.get("template_body") {
                collect_binxml_preview_values(template_body, output);
            }
            if let Some(values) = node.get("values").and_then(|value| value.as_array()) {
                for value in values {
                    if let Some(text) = value.get("text").and_then(|text| text.as_str()) {
                        output.push(text.to_string());
                    }
                }
            }
        }
    }
}
