//! A spec-conformant record: names and the template body are chunk-relative, so only a chunk decoder reads it.

use serde_json::Value;
use std::fs;
use std::process::Command;

const RECORD: usize = 512;

fn name_node(name: &str) -> Vec<u8> {
    let mut out = vec![0u8; 6];
    out.extend((name.encode_utf16().count() as u16).to_le_bytes());
    out.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
    out.extend([0, 0]);
    out
}

/// `<name>` with its children appended by `content`; `out` starts at chunk offset `base`.
fn element(out: &mut Vec<u8>, base: usize, name: &str, content: impl FnOnce(&mut Vec<u8>)) {
    out.extend([0x01, 0xff, 0xff, 0, 0, 0, 0]);
    let name_offset = (base + out.len() + 4) as u32;
    out.extend(name_offset.to_le_bytes());
    out.extend(name_node(name));
    out.push(0x02);
    content(out);
    out.push(0x04);
}

fn evtx() -> Vec<u8> {
    // record header (24), fragment header (4), template instance header (10), template header (24)
    let template = RECORD + 24 + 4 + 10;
    let base = template + 24;
    let mut body = vec![0x0f, 1, 1, 0];
    element(&mut body, base, "Event", |event| {
        element(event, base, "System", |system| {
            element(system, base, "EventID", |id| id.extend([0x0d, 0, 0, 0x06]));
            element(system, base, "Level", |level| {
                level.extend([0x0d, 1, 0, 0x04])
            });
        });
    });
    body.push(0);
    let mut payload = vec![0x0f, 1, 1, 0, 0x0c, 1, 0, 0, 0, 0];
    payload.extend((template as u32).to_le_bytes());
    payload.extend([0u8; 20]);
    payload.extend((body.len() as u32).to_le_bytes());
    payload.extend(&body);
    // two values, descriptors first: UInt16 4624, UInt8 4
    payload.extend([2, 0, 0, 0, 2, 0, 0x06, 0, 1, 0, 0x04, 0]);
    payload.extend(4624u16.to_le_bytes());
    payload.push(4);

    let mut blob = vec![0u8; 4096 + 65536];
    blob[..8].copy_from_slice(b"ElfFile\0");
    blob[36..42].copy_from_slice(&[1, 0, 3, 0, 0, 0x10]);
    let size = (24 + payload.len() + 4) as u32;
    let chunk = &mut blob[4096..];
    chunk[..8].copy_from_slice(b"ElfChnk\0");
    chunk[44..48].copy_from_slice(&(RECORD as u32).to_le_bytes());
    chunk[48..52].copy_from_slice(&(RECORD as u32 + size).to_le_bytes());
    let record = &mut chunk[RECORD..RECORD + size as usize];
    record[..4].copy_from_slice(b"**\0\0");
    record[4..8].copy_from_slice(&size.to_le_bytes());
    record[8..16].copy_from_slice(&7u64.to_le_bytes());
    record[24..24 + payload.len()].copy_from_slice(&payload);
    record[size as usize - 4..].copy_from_slice(&size.to_le_bytes());
    blob
}

fn rows(kind: &str, source: &std::path::Path) -> Vec<Value> {
    let output = Command::new(env!("CARGO_BIN_EXE_rapid-worker"))
        .args(["parse", "--kind", kind, "--source"])
        .arg(source)
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn template_record_and_file_version_are_decoded() {
    let root = std::env::temp_dir().join(format!("rapid-worker-template-{}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let path = root.join("Security.evtx");
    fs::write(&path, evtx()).unwrap();

    let records = rows("evtx-records", &path);
    let inventory = rows("evtx-inventory", &path);
    fs::remove_dir_all(&root).ok();

    let fields = &records[1]["fields"];
    assert_eq!(fields["binxml_status"], "decoded");
    let extracted = &fields["binxml_model"]["extracted_fields"];
    assert_eq!(extracted["event_id"], "4624");
    assert_eq!(extracted["level"], "4");
    assert_eq!(inventory[0]["fields"]["major_version"], 3);
    assert_eq!(inventory[0]["fields"]["minor_version"], 1);
}
