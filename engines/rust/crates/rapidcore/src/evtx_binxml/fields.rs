//! System and EventData fields of a decoded event element.

use std::borrow::Cow;
use std::collections::HashSet;

use super::values::value_type_name;
use super::{Element, Raw, Value, ValueRef};

#[derive(Debug, Clone, PartialEq)]
pub struct SequenceItem {
    pub name: String,
    pub value: String,
    pub path: String,
    pub section: &'static str,
    pub value_type: Cow<'static, str>,
}

/// `decode_record` output (Python `decoded` dict without `root`). The
/// `event_data` dict is `event_data_sequence` as name -> value (names are
/// unique), so it is not stored twice.
#[derive(Debug)]
pub struct DecodedRecord {
    pub system_fields: Vec<(&'static str, String)>,
    pub system_raw: Vec<(&'static str, Raw)>,
    pub event_data_sequence: Vec<SequenceItem>,
    pub event_data_source: &'static str,
    pub root_name: String,
    pub template_offsets: Vec<i64>,
    pub substitution_count: u64,
    pub rendered_xml: Option<String>,
}

/// `EvtxValue.raw` as an owned value (strings carry their text).
fn owned_raw(found: &Value) -> Raw {
    match &found.raw {
        Raw::Text => Raw::Str(found.text.clone()),
        other => other.clone(),
    }
}

fn system_text_field(name: &str) -> Option<&'static str> {
    Some(match name {
        "EventID" => "EventID",
        "Version" => "Version",
        "Level" => "Level",
        "Task" => "Task",
        "Opcode" => "Opcode",
        "Keywords" => "Keywords",
        "EventRecordID" => "EventRecordID",
        "Channel" => "Channel",
        "Computer" => "Computer",
        "ProviderName" => "ProviderName",
        _ => return None,
    })
}

fn system_attribute_field(element: &str, attribute: &str) -> Option<&'static str> {
    Some(match (element, attribute) {
        ("Provider", "Name") => "ProviderName",
        ("Provider", "Guid") => "ProviderGuid",
        ("Provider", "EventSourceName") => "ProviderEventSourceName",
        ("EventID", "Qualifiers") => "EventIDQualifiers",
        ("TimeCreated", "SystemTime") => "TimeCreated",
        ("Correlation", "ActivityID") => "CorrelationActivityID",
        ("Correlation", "RelatedActivityID") => "CorrelationRelatedActivityID",
        ("Execution", "ProcessID") => "ProcessID",
        ("Execution", "ThreadID") => "ThreadID",
        ("Execution", "ProcessorID") => "ProcessorID",
        ("Execution", "SessionID") => "SessionID",
        ("Execution", "KernelTime") => "KernelTime",
        ("Execution", "UserTime") => "UserTime",
        ("Execution", "ProcessorTime") => "ProcessorTime",
        ("Security", "UserID") => "UserID",
        _ => return None,
    })
}

/// Insert-or-overwrite keeping first-insertion order (Python dict semantics).
fn dict_set<V>(entries: &mut Vec<(&'static str, V)>, key: &'static str, item: V) {
    match entries.iter_mut().find(|(existing, _)| *existing == key) {
        Some(entry) => entry.1 = item,
        None => entries.push((key, item)),
    }
}

fn leaf_fields(element: &Element, output: &mut Vec<(String, ValueRef)>) {
    let mut children = element.elements().peekable();
    if children.peek().is_none() {
        output.push((element.name.to_string(), element.text_value()));
        return;
    }
    for child in children {
        leaf_fields(child, output);
    }
}

/// Python `extract_evtx_event_fields`.
pub(super) fn extract_event_fields(event: &Element) -> DecodedRecord {
    let mut system_fields: Vec<(&'static str, String)> = Vec::new();
    let mut system_raw: Vec<(&'static str, Raw)> = Vec::new();
    if let Some(system) = event.child("System") {
        for element in system.elements() {
            if let Some(text_key) = system_text_field(&element.name) {
                let found = element.text_value();
                let present = system_fields.iter().any(|(key, _)| *key == text_key);
                if !found.text.is_empty() || !present {
                    dict_set(&mut system_fields, text_key, found.text.clone());
                    dict_set(&mut system_raw, text_key, owned_raw(&found));
                }
            }
            for (attribute, found) in &element.attrs {
                if let Some(key) = system_attribute_field(&element.name, attribute) {
                    dict_set(&mut system_fields, key, found.text.clone());
                    dict_set(&mut system_raw, key, owned_raw(found));
                }
            }
        }
    }
    // Unique EventData names (the `event_data` dict keys).
    let mut taken: HashSet<String> = HashSet::new();
    let mut sequence: Vec<SequenceItem> = Vec::new();
    let mut source: &'static str = "";
    for section_name in [
        "EventData",
        "UserData",
        "ProcessingErrorData",
        "DebugData",
        "BinaryEventData",
    ] {
        let Some(section) = event.child(section_name) else {
            continue;
        };
        if source.is_empty() {
            source = section_name;
        }
        let mut pairs: Vec<(String, ValueRef, String)> = Vec::new();
        if section_name == "EventData" {
            let mut unnamed = 0;
            for child in section.elements() {
                if &*child.name == "Data" {
                    let key = match child.attr("Name") {
                        Some(name) if !name.text.is_empty() => name.text.clone(),
                        _ => {
                            unnamed += 1;
                            format!("data_{unnamed}")
                        }
                    };
                    let path = format!("Event/EventData/Data[{key}]");
                    pairs.push((key, child.text_value(), path));
                } else {
                    let mut leaves = Vec::new();
                    leaf_fields(child, &mut leaves);
                    pairs.extend(leaves.into_iter().map(|(name, found)| {
                        let path = format!("Event/EventData/{name}");
                        (name, found, path)
                    }));
                }
            }
        } else {
            let mut leaves = Vec::new();
            for child in section.elements() {
                leaf_fields(child, &mut leaves);
            }
            if section.elements().next().is_none() {
                leaves.push((section_name.to_string(), section.text_value()));
            }
            pairs.extend(leaves.into_iter().map(|(name, found)| {
                let path = format!("Event/{section_name}/{name}");
                (name, found, path)
            }));
        }
        for (key, found, path) in pairs {
            let unique = if taken.contains(&key) {
                let mut index = 2;
                while taken.contains(&format!("{key}_{index}")) {
                    index += 1;
                }
                format!("{key}_{index}")
            } else {
                key
            };
            taken.insert(unique.clone());
            sequence.push(SequenceItem {
                name: unique,
                value: found.text.clone(),
                path,
                section: section_name,
                value_type: value_type_name(found.value_type),
            });
        }
    }
    DecodedRecord {
        system_fields,
        system_raw,
        // event_data is derived from the sequence (see DecodedRecord).
        event_data_sequence: sequence,
        event_data_source: source,
        root_name: event.name.to_string(),
        template_offsets: Vec::new(),
        substitution_count: 0,
        rendered_xml: None,
    }
}
