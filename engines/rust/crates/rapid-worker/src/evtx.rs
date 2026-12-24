//! EVTX file, chunk and record headers, with the recovery labels of each record.

use std::fs;
use std::io::{Seek, SeekFrom};
use std::path::Path;

use rapidcore::evtx::read_block;
use rapidcore::evtx_binxml::ChunkDecoder;
use rapidcore::ArtifactRecordV1;

use crate::binxml::{binxml_model_status, parse_binxml_object_model};
use crate::bytes::{find_bytes, read_u32_le, read_u64_le};
use crate::inventory::{evtx_candidate_paths, warn_record_limit};
use crate::message::render_evtx_message_preview;
use crate::options::ParseOptions;

/// Emit the rapidcore::evtx structural scan as JSON (native_accel fallback path).
pub(crate) fn emit_evtx_scan(args: &[String]) -> Result<(), String> {
    let path = args
        .first()
        .ok_or_else(|| "evtx-scan requires a file path".to_string())?;
    let mut max_records = 100_000usize;
    let mut index = 1usize;
    while index < args.len() {
        if args[index] == "--max-records" && index + 1 < args.len() {
            max_records = args[index + 1]
                .parse()
                .map_err(|_| "invalid --max-records value".to_string())?;
            index += 2;
        } else {
            return Err(format!("unsupported evtx-scan argument: {}", args[index]));
        }
    }
    let result = rapidcore::evtx::scan_evtx(Path::new(path), max_records)?;
    println!(
        "{}",
        serde_json::to_string(&result).map_err(|err| err.to_string())?
    );
    Ok(())
}

pub(crate) fn emit_evtx_records(options: ParseOptions) -> Result<(), String> {
    let paths = evtx_candidate_paths(&options)?;
    let mut emitted = 0usize;
    for path in paths {
        if emitted >= options.max_records {
            break;
        }
        for item in parse_evtx_file_streaming(&path, options.max_records - emitted)? {
            let record = match item {
                EvtxParsedItem::Chunk(chunk) => ArtifactRecordV1::evtx_chunk(
                    options.case_id.clone(),
                    options.source_id.clone(),
                    options.source.clone(),
                    path.as_path(),
                    chunk.offset,
                    chunk.index,
                    chunk.first_record_number,
                    chunk.last_record_number,
                    chunk.first_record_id,
                    chunk.last_record_id,
                    chunk.last_record_offset,
                    chunk.free_space_offset,
                    chunk.signature_valid,
                ),
                EvtxParsedItem::Record(record_header) => ArtifactRecordV1::evtx_record_header(
                    options.case_id.clone(),
                    options.source_id.clone(),
                    options.source.clone(),
                    path.as_path(),
                    record_header.offset,
                    record_header.declared_size,
                    record_header.trailing_size,
                    record_header.record_id,
                    record_header.timestamp_filetime,
                    record_header.chunk_offset,
                    record_header.chunk_index,
                    record_header.binxml_status,
                    record_header.binxml_model,
                    record_header.message_rendering,
                    record_header.recovery_status,
                    record_header.allocation_status,
                    record_header.caution_labels,
                ),
            };
            println!("{}", record.to_json_line().map_err(|err| err.to_string())?);
            emitted += 1;
            if emitted >= options.max_records {
                warn_record_limit(options.max_records);
                return Ok(());
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct EvtxChunkHeader {
    offset: u64,
    index: u64,
    signature_valid: bool,
    first_record_number: u64,
    last_record_number: u64,
    first_record_id: u64,
    last_record_id: u64,
    last_record_offset: u32,
    free_space_offset: u32,
}

#[derive(Debug, Clone, PartialEq)]
struct EvtxRecordHeader {
    offset: u64,
    declared_size: u32,
    trailing_size: u32,
    record_id: u64,
    timestamp_filetime: u64,
    chunk_offset: Option<u64>,
    chunk_index: Option<u64>,
    binxml_status: String,
    binxml_model: serde_json::Value,
    message_rendering: serde_json::Value,
    recovery_status: String,
    allocation_status: String,
    caution_labels: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
enum EvtxParsedItem {
    Chunk(EvtxChunkHeader),
    Record(EvtxRecordHeader),
}

fn parse_evtx_file_streaming(path: &Path, max_items: usize) -> Result<Vec<EvtxParsedItem>, String> {
    const FILE_HEADER_SIZE: u64 = 4096;
    const CHUNK_SIZE: usize = 65536;
    let mut file =
        fs::File::open(path).map_err(|err| format!("failed to open {}: {err}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|err| format!("failed to stat {}: {err}", path.display()))?;
    if metadata.len() <= FILE_HEADER_SIZE {
        return Ok(Vec::new());
    }
    file.seek(SeekFrom::Start(FILE_HEADER_SIZE))
        .map_err(|err| format!("failed to seek {}: {err}", path.display()))?;
    let mut items = Vec::new();
    let mut chunk_index = 0u64;
    let mut absolute_offset = FILE_HEADER_SIZE;
    let mut chunk_blob = Vec::with_capacity(CHUNK_SIZE);
    loop {
        read_block(&mut file, CHUNK_SIZE, &mut chunk_blob)
            .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
        let bytes_read = chunk_blob.len();
        if bytes_read == 0 {
            break;
        }
        if let Some(chunk) = parse_evtx_chunk_header_at(&chunk_blob, absolute_offset, chunk_index) {
            items.push(EvtxParsedItem::Chunk(chunk.clone()));
            if items.len() >= max_items {
                break;
            }
            for record in parse_evtx_record_headers_in_chunk(&chunk_blob, &chunk) {
                items.push(EvtxParsedItem::Record(record));
                if items.len() >= max_items {
                    break;
                }
            }
            if items.len() >= max_items {
                break;
            }
        }
        if bytes_read < CHUNK_SIZE {
            break;
        }
        chunk_index += 1;
        absolute_offset += CHUNK_SIZE as u64;
    }
    Ok(items)
}

fn parse_evtx_chunk_header_at(
    blob: &[u8],
    absolute_offset: u64,
    index: u64,
) -> Option<EvtxChunkHeader> {
    const CHUNK_SIGNATURE: &[u8; 8] = b"ElfChnk\0";
    if blob.len() < CHUNK_SIGNATURE.len() || &blob[0..CHUNK_SIGNATURE.len()] != CHUNK_SIGNATURE {
        return None;
    }
    let (last_record_offset, free_space_offset) = rapidcore::evtx::chunk_record_offsets(blob);
    Some(EvtxChunkHeader {
        offset: absolute_offset,
        index,
        signature_valid: true,
        first_record_number: read_u64_le(blob, 8),
        last_record_number: read_u64_le(blob, 16),
        first_record_id: read_u64_le(blob, 24),
        last_record_id: read_u64_le(blob, 32),
        last_record_offset,
        free_space_offset,
    })
}

/// Field model of one record from the chunk BinXML decoder (`rapidcore::evtx_binxml`): template
/// bodies and names are referenced by chunk offset, so a record cannot be decoded on its own.
fn decode_chunk_record(
    decoder: &mut ChunkDecoder,
    offset: usize,
    declared_size: u32,
) -> Option<serde_json::Value> {
    let decoded = decoder
        .decode_record(offset as i64, i64::from(declared_size), false)
        .ok()?;
    let mut fields = serde_json::Map::new();
    for (name, value) in decoded.system_fields {
        let key = match name {
            "ProviderName" => "provider_name",
            "EventID" => "event_id",
            "Level" => "level",
            "Channel" => "channel",
            "Computer" => "computer",
            "TimeCreated" => "system_time",
            "ProcessID" => "process_id",
            "ThreadID" => "thread_id",
            "UserID" => "user_sid",
            _ => continue,
        };
        fields.insert(key.to_string(), value.into());
    }
    let event_data: serde_json::Map<String, serde_json::Value> = decoded
        .event_data_sequence
        .into_iter()
        .map(|item| (item.name, item.value.into()))
        .collect();
    if !event_data.is_empty() {
        fields.insert("event_data".to_string(), event_data.into());
    }
    Some(serde_json::json!({
        "status": "decoded",
        "token_count": 0,
        "extracted_fields": fields,
        "tokens": [],
        "nodes": [],
        "warnings": []
    }))
}

fn parse_evtx_record_headers_in_chunk(
    blob: &[u8],
    chunk: &EvtxChunkHeader,
) -> Vec<EvtxRecordHeader> {
    const RECORD_MAGIC: &[u8; 4] = b"**\0\0";
    const RECORD_HEADER_SIZE: usize = 24;
    const MAX_RECORD_SIZE: u32 = 16 * 1024 * 1024;
    let mut output = Vec::new();
    let mut offset = 0usize;
    let mut decoder = ChunkDecoder::new(blob.to_vec());
    while offset + RECORD_HEADER_SIZE <= blob.len() {
        let Some(relative) = find_bytes(&blob[offset..], RECORD_MAGIC) else {
            break;
        };
        offset += relative;
        let declared_size = read_u32_le(blob, offset + 4);
        if declared_size < RECORD_HEADER_SIZE as u32 || declared_size > MAX_RECORD_SIZE {
            offset += RECORD_MAGIC.len();
            continue;
        }
        let end = offset.saturating_add(declared_size as usize);
        if end > blob.len() {
            offset += RECORD_MAGIC.len();
            continue;
        }
        let trailing_size = read_u32_le(blob, end - 4);
        let payload = blob
            .get(offset + RECORD_HEADER_SIZE..end - 4)
            .unwrap_or_default();
        let binxml_model = decode_chunk_record(&mut decoder, offset, declared_size)
            .unwrap_or_else(|| parse_binxml_object_model(payload));
        let message_rendering = render_evtx_message_preview(&binxml_model);
        let absolute_record_offset = chunk.offset as usize + offset;
        let allocation_status = evtx_allocation_status(absolute_record_offset, chunk);
        let recovery_status =
            evtx_recovery_status(trailing_size == declared_size, &allocation_status);
        let caution_labels =
            evtx_caution_labels(&recovery_status, &allocation_status, &binxml_model);
        output.push(EvtxRecordHeader {
            offset: absolute_record_offset as u64,
            declared_size,
            trailing_size,
            record_id: read_u64_le(blob, offset + 8),
            timestamp_filetime: read_u64_le(blob, offset + 16),
            chunk_offset: Some(chunk.offset),
            chunk_index: Some(chunk.index),
            binxml_status: binxml_model_status(&binxml_model).to_string(),
            binxml_model,
            message_rendering,
            recovery_status,
            allocation_status,
            caution_labels,
        });
        offset = end;
    }
    output
}

fn evtx_allocation_status(record_offset: usize, chunk: &EvtxChunkHeader) -> String {
    let relative = record_offset.saturating_sub(chunk.offset as usize) as u32;
    if chunk.free_space_offset > 0 && relative >= chunk.free_space_offset {
        return "slack-or-deleted-record-candidate".to_string();
    }
    if chunk.last_record_offset > 0 && relative > chunk.last_record_offset {
        return "after-last-record-candidate".to_string();
    }
    "allocated-or-live-record".to_string()
}

fn evtx_recovery_status(trailing_size_valid: bool, allocation_status: &str) -> String {
    if !trailing_size_valid {
        return "corrupt-record-candidate".to_string();
    }
    if allocation_status == "slack-or-deleted-record-candidate"
        || allocation_status == "after-last-record-candidate"
    {
        return "slack-or-deleted-record-candidate".to_string();
    }
    "recoverable-record-header".to_string()
}

fn evtx_caution_labels(
    recovery_status: &str,
    allocation_status: &str,
    binxml_model: &serde_json::Value,
) -> Vec<String> {
    let mut labels = vec!["do-not-report-without-binxml-validation".to_string()];
    if recovery_status != "recoverable-record-header" {
        labels.push("do-not-report-without-independent-validation".to_string());
        labels.push(recovery_status.to_string());
    }
    if allocation_status != "allocated-or-live-record" {
        labels.push(allocation_status.to_string());
    }
    if binxml_model_status(binxml_model) == "not-decoded" {
        labels.push("binxml-not-decoded".to_string());
    }
    labels.sort();
    labels.dedup();
    labels
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    fn parse_first_chunk(blob: &[u8]) -> (EvtxChunkHeader, Vec<EvtxRecordHeader>) {
        let chunk = parse_evtx_chunk_header_at(&blob[4096..], 4096, 0).unwrap();
        let records = parse_evtx_record_headers_in_chunk(&blob[4096..], &chunk);
        (chunk, records)
    }

    #[test]
    fn evtx_header_reader_extracts_version_and_next_record_id() {
        let root = env::temp_dir().join(format!("rapid-worker-evtx-test-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("System.evtx");
        let mut header = vec![0u8; 4096];
        header[0..8].copy_from_slice(b"ElfFile\0");
        header[24..32].copy_from_slice(&42u64.to_le_bytes());
        header[36..38].copy_from_slice(&1u16.to_le_bytes());
        header[38..40].copy_from_slice(&3u16.to_le_bytes());
        header[40..42].copy_from_slice(&4096u16.to_le_bytes());
        fs::write(&path, header).unwrap();

        let parsed = rapidcore::evtx::read_evtx_file_header(&path).unwrap();

        assert!(parsed.signature_valid);
        assert_eq!(parsed.major_version, 3);
        assert_eq!(parsed.minor_version, 1);
        assert_eq!(parsed.next_record_identifier, 42);
        fs::remove_file(path).ok();
        fs::remove_dir(root).ok();
    }

    #[test]
    fn evtx_record_parser_extracts_chunk_and_record_headers() {
        let mut blob = vec![0u8; 4096 + 65536];
        blob[0..8].copy_from_slice(b"ElfFile\0");
        let chunk_offset = 4096;
        blob[chunk_offset..chunk_offset + 8].copy_from_slice(b"ElfChnk\0");
        blob[chunk_offset + 8..chunk_offset + 16].copy_from_slice(&1u64.to_le_bytes());
        blob[chunk_offset + 16..chunk_offset + 24].copy_from_slice(&1u64.to_le_bytes());
        blob[chunk_offset + 24..chunk_offset + 32].copy_from_slice(&300u64.to_le_bytes());
        blob[chunk_offset + 32..chunk_offset + 40].copy_from_slice(&300u64.to_le_bytes());
        blob[chunk_offset + 40..chunk_offset + 44].copy_from_slice(&512u32.to_le_bytes());
        blob[chunk_offset + 44..chunk_offset + 48].copy_from_slice(&600u32.to_le_bytes());
        let record_offset = chunk_offset + 512;
        let record_size = 32u32;
        blob[record_offset..record_offset + 4].copy_from_slice(b"**\0\0");
        blob[record_offset + 4..record_offset + 8].copy_from_slice(&record_size.to_le_bytes());
        blob[record_offset + 8..record_offset + 16].copy_from_slice(&300u64.to_le_bytes());
        blob[record_offset + 16..record_offset + 24].copy_from_slice(&132456789u64.to_le_bytes());
        blob[record_offset + 28..record_offset + 32].copy_from_slice(&record_size.to_le_bytes());

        let (chunk, records) = parse_first_chunk(&blob);

        assert_eq!(chunk.free_space_offset, 600);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].record_id, 300);
        assert_eq!(records[0].declared_size, 32);
        assert_eq!(records[0].trailing_size, 32);
        assert_eq!(records[0].chunk_offset, Some(4096));
        assert_eq!(records[0].chunk_index, Some(0));
        assert_eq!(records[0].binxml_status, "not-decoded");
        assert_eq!(records[0].allocation_status, "allocated-or-live-record");
        assert_eq!(records[0].recovery_status, "recoverable-record-header");
    }

    #[test]
    fn evtx_streaming_parser_reads_chunks_without_whole_file_scan() {
        let root = env::temp_dir().join(format!(
            "rapid-worker-evtx-streaming-test-{}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("System.evtx");
        let mut blob = vec![0u8; 4096 + 65536];
        blob[0..8].copy_from_slice(b"ElfFile\0");
        let chunk_offset = 4096;
        blob[chunk_offset..chunk_offset + 8].copy_from_slice(b"ElfChnk\0");
        blob[chunk_offset + 24..chunk_offset + 32].copy_from_slice(&400u64.to_le_bytes());
        blob[chunk_offset + 32..chunk_offset + 40].copy_from_slice(&400u64.to_le_bytes());
        blob[chunk_offset + 40..chunk_offset + 44].copy_from_slice(&512u32.to_le_bytes());
        blob[chunk_offset + 44..chunk_offset + 48].copy_from_slice(&700u32.to_le_bytes());
        let record_offset = chunk_offset + 512;
        let record_size = 32u32;
        blob[record_offset..record_offset + 4].copy_from_slice(b"**\0\0");
        blob[record_offset + 4..record_offset + 8].copy_from_slice(&record_size.to_le_bytes());
        blob[record_offset + 8..record_offset + 16].copy_from_slice(&400u64.to_le_bytes());
        blob[record_offset + 16..record_offset + 24].copy_from_slice(&132456789u64.to_le_bytes());
        blob[record_offset + 28..record_offset + 32].copy_from_slice(&record_size.to_le_bytes());
        fs::write(&path, blob).unwrap();

        let limited = parse_evtx_file_streaming(&path, 1).unwrap();
        let full = parse_evtx_file_streaming(&path, 10).unwrap();

        assert_eq!(limited.len(), 1);
        assert!(matches!(limited[0], EvtxParsedItem::Chunk(_)));
        assert_eq!(full.len(), 2);
        assert!(matches!(full[1], EvtxParsedItem::Record(_)));
        fs::remove_file(path).ok();
        fs::remove_dir(root).ok();
    }

    /// Chunk header per libyal libevtx "Windows XML Event Log (EVTX) format",
    /// section "Chunk header": 40 header size, 44 last event record offset,
    /// 48 free space offset. The last live record must not read as slack.
    #[test]
    fn evtx_record_parser_keeps_last_live_record_allocated() {
        let mut blob = vec![0u8; 4096 + 65536];
        let chunk_offset = 4096;
        blob[chunk_offset..chunk_offset + 8].copy_from_slice(b"ElfChnk\0");
        blob[chunk_offset + 40..chunk_offset + 44].copy_from_slice(&128u32.to_le_bytes());
        blob[chunk_offset + 44..chunk_offset + 48].copy_from_slice(&576u32.to_le_bytes());
        blob[chunk_offset + 48..chunk_offset + 52].copy_from_slice(&640u32.to_le_bytes());
        for (relative, record_id) in [(512usize, 1u64), (576, 2), (1024, 9)] {
            let record = chunk_offset + relative;
            blob[record..record + 4].copy_from_slice(b"**\0\0");
            blob[record + 4..record + 8].copy_from_slice(&64u32.to_le_bytes());
            blob[record + 8..record + 16].copy_from_slice(&record_id.to_le_bytes());
            blob[record + 60..record + 64].copy_from_slice(&64u32.to_le_bytes());
        }

        let (chunk, records) = parse_first_chunk(&blob);

        assert_eq!(chunk.last_record_offset, 576);
        assert_eq!(chunk.free_space_offset, 640);
        let statuses: Vec<(u64, &str)> = records
            .iter()
            .map(|record| (record.record_id, record.allocation_status.as_str()))
            .collect();
        assert_eq!(
            statuses,
            vec![
                (1, "allocated-or-live-record"),
                (2, "allocated-or-live-record"),
                (9, "slack-or-deleted-record-candidate"),
            ]
        );
    }

    #[test]
    fn evtx_record_parser_labels_slack_and_corrupt_candidates() {
        let mut blob = vec![0u8; 4096 + 65536];
        let chunk_offset = 4096;
        blob[chunk_offset..chunk_offset + 8].copy_from_slice(b"ElfChnk\0");
        blob[chunk_offset + 40..chunk_offset + 44].copy_from_slice(&512u32.to_le_bytes());
        blob[chunk_offset + 44..chunk_offset + 48].copy_from_slice(&600u32.to_le_bytes());
        let record_offset = chunk_offset + 700;
        let record_size = 32u32;
        blob[record_offset..record_offset + 4].copy_from_slice(b"**\0\0");
        blob[record_offset + 4..record_offset + 8].copy_from_slice(&record_size.to_le_bytes());
        blob[record_offset + 8..record_offset + 16].copy_from_slice(&301u64.to_le_bytes());
        blob[record_offset + 16..record_offset + 24].copy_from_slice(&132456789u64.to_le_bytes());
        blob[record_offset + 28..record_offset + 32].copy_from_slice(&31u32.to_le_bytes());

        let (_, records) = parse_first_chunk(&blob);

        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].allocation_status,
            "slack-or-deleted-record-candidate"
        );
        assert_eq!(records[0].recovery_status, "corrupt-record-candidate");
        assert!(records[0]
            .caution_labels
            .contains(&"do-not-report-without-independent-validation".to_string()));
    }
}
