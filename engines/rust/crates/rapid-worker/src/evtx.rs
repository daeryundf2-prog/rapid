//! EVTX file, chunk and record headers, with the recovery labels of each record.

use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use rapidcore::ArtifactRecordV1;

use crate::binxml::{binxml_model_status, parse_binxml_object_model};
use crate::bytes::{find_bytes, read_u16_le, read_u32_le, read_u64_le};
use crate::inventory::evtx_candidate_paths;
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
            match item {
                EvtxParsedItem::Chunk(chunk) => {
                    let record = ArtifactRecordV1::evtx_chunk(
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
                    );
                    println!("{}", record.to_json_line().map_err(|err| err.to_string())?);
                }
                EvtxParsedItem::Record(record_header) => {
                    let record = ArtifactRecordV1::evtx_record_header(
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
                    );
                    println!("{}", record.to_json_line().map_err(|err| err.to_string())?);
                }
            }
            emitted += 1;
            if emitted >= options.max_records {
                return Ok(());
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct EvtxHeader {
    pub(crate) signature_valid: bool,
    pub(crate) major_version: u16,
    pub(crate) minor_version: u16,
    pub(crate) next_record_identifier: u64,
}

pub(crate) fn read_evtx_header(path: &Path) -> Result<EvtxHeader, String> {
    let mut file =
        fs::File::open(path).map_err(|err| format!("failed to open {}: {err}", path.display()))?;
    let mut header = [0u8; 4096];
    let bytes_read = file
        .read(&mut header)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    Ok(EvtxHeader {
        signature_valid: bytes_read >= 8 && &header[0..8] == b"ElfFile\0",
        minor_version: read_u16_le(&header, 38),
        major_version: read_u16_le(&header, 40),
        next_record_identifier: read_u64_le(&header, 24),
    })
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

#[cfg(test)]
fn parse_evtx_chunks(blob: &[u8]) -> Vec<EvtxChunkHeader> {
    const FILE_HEADER_SIZE: usize = 4096;
    const CHUNK_SIZE: usize = 65536;
    const CHUNK_SIGNATURE: &[u8; 8] = b"ElfChnk\0";
    let mut output = Vec::new();
    if blob.len() < FILE_HEADER_SIZE + CHUNK_SIGNATURE.len() {
        return output;
    }
    let mut offset = FILE_HEADER_SIZE;
    let mut index = 0u64;
    while offset + CHUNK_SIGNATURE.len() <= blob.len() {
        if &blob[offset..offset + CHUNK_SIGNATURE.len()] == CHUNK_SIGNATURE {
            let (last_record_offset, free_space_offset) =
                rapidcore::evtx::chunk_record_offsets(&blob[offset..]);
            output.push(EvtxChunkHeader {
                offset: offset as u64,
                index,
                signature_valid: true,
                first_record_number: read_u64_le(blob, offset + 8),
                last_record_number: read_u64_le(blob, offset + 16),
                first_record_id: read_u64_le(blob, offset + 24),
                last_record_id: read_u64_le(blob, offset + 32),
                last_record_offset,
                free_space_offset,
            });
            index += 1;
            offset += CHUNK_SIZE;
            continue;
        }
        offset += 1;
    }
    output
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
    loop {
        let mut chunk_blob = vec![0u8; CHUNK_SIZE];
        let bytes_read = file
            .read(&mut chunk_blob)
            .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
        if bytes_read == 0 {
            break;
        }
        chunk_blob.truncate(bytes_read);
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

fn parse_evtx_record_headers_in_chunk(
    blob: &[u8],
    chunk: &EvtxChunkHeader,
) -> Vec<EvtxRecordHeader> {
    const RECORD_MAGIC: &[u8; 4] = b"**\0\0";
    const RECORD_HEADER_SIZE: usize = 24;
    const MAX_RECORD_SIZE: u32 = 16 * 1024 * 1024;
    let mut output = Vec::new();
    let mut offset = 0usize;
    while offset + RECORD_HEADER_SIZE <= blob.len() {
        let relative = match find_bytes(&blob[offset..], RECORD_MAGIC) {
            Some(value) => value,
            None => break,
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
        let payload_start = offset + RECORD_HEADER_SIZE;
        let payload_end = end.saturating_sub(4);
        let payload = if payload_start <= payload_end {
            &blob[payload_start..payload_end]
        } else {
            &[]
        };
        let binxml_model = parse_binxml_object_model(payload);
        let message_rendering = render_evtx_message_preview(&binxml_model);
        let absolute_record_offset = chunk.offset as usize + offset;
        let allocation_status = evtx_allocation_status(absolute_record_offset, Some(chunk));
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
            binxml_status: binxml_model_status(&binxml_model),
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

#[cfg(test)]
fn parse_evtx_record_headers(blob: &[u8]) -> Vec<EvtxRecordHeader> {
    const RECORD_MAGIC: &[u8; 4] = b"**\0\0";
    const RECORD_HEADER_SIZE: usize = 24;
    const MAX_RECORD_SIZE: u32 = 16 * 1024 * 1024;
    let chunks = parse_evtx_chunks(blob);
    let mut output = Vec::new();
    let mut offset = 0usize;
    while offset + RECORD_HEADER_SIZE <= blob.len() {
        let relative = match find_bytes(&blob[offset..], RECORD_MAGIC) {
            Some(value) => value,
            None => break,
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
        let payload_start = offset + RECORD_HEADER_SIZE;
        let payload_end = end.saturating_sub(4);
        let payload = if payload_start <= payload_end {
            &blob[payload_start..payload_end]
        } else {
            &[]
        };
        let binxml_model = parse_binxml_object_model(payload);
        let message_rendering = render_evtx_message_preview(&binxml_model);
        let chunk = chunk_for_record(offset, &chunks);
        let allocation_status = evtx_allocation_status(offset, chunk);
        let recovery_status =
            evtx_recovery_status(trailing_size == declared_size, &allocation_status);
        let caution_labels =
            evtx_caution_labels(&recovery_status, &allocation_status, &binxml_model);
        output.push(EvtxRecordHeader {
            offset: offset as u64,
            declared_size,
            trailing_size,
            record_id: read_u64_le(blob, offset + 8),
            timestamp_filetime: read_u64_le(blob, offset + 16),
            chunk_offset: evtx_chunk_offset_for_record(offset),
            chunk_index: evtx_chunk_index_for_record(offset),
            binxml_status: binxml_model_status(&binxml_model),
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

#[cfg(test)]
fn chunk_for_record(record_offset: usize, chunks: &[EvtxChunkHeader]) -> Option<&EvtxChunkHeader> {
    chunks.iter().find(|chunk| {
        let start = chunk.offset as usize;
        let end = start.saturating_add(65536);
        record_offset >= start && record_offset < end
    })
}

fn evtx_allocation_status(record_offset: usize, chunk: Option<&EvtxChunkHeader>) -> String {
    let Some(chunk) = chunk else {
        return "unknown-no-valid-chunk-header".to_string();
    };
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
fn evtx_chunk_offset_for_record(record_offset: usize) -> Option<u64> {
    const FILE_HEADER_SIZE: usize = 4096;
    const CHUNK_SIZE: usize = 65536;
    if record_offset < FILE_HEADER_SIZE {
        return None;
    }
    let relative = record_offset - FILE_HEADER_SIZE;
    Some((FILE_HEADER_SIZE + (relative / CHUNK_SIZE) * CHUNK_SIZE) as u64)
}

#[cfg(test)]
fn evtx_chunk_index_for_record(record_offset: usize) -> Option<u64> {
    const FILE_HEADER_SIZE: usize = 4096;
    const CHUNK_SIZE: usize = 65536;
    if record_offset < FILE_HEADER_SIZE {
        return None;
    }
    Some(((record_offset - FILE_HEADER_SIZE) / CHUNK_SIZE) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    #[test]
    fn evtx_header_reader_extracts_version_and_next_record_id() {
        let root = env::temp_dir().join(format!("rapid-worker-evtx-test-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("System.evtx");
        let mut header = vec![0u8; 4096];
        header[0..8].copy_from_slice(b"ElfFile\0");
        header[24..32].copy_from_slice(&42u64.to_le_bytes());
        header[38..40].copy_from_slice(&1u16.to_le_bytes());
        header[40..42].copy_from_slice(&3u16.to_le_bytes());
        fs::write(&path, header).unwrap();

        let parsed = read_evtx_header(&path).unwrap();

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

        let chunks = parse_evtx_chunks(&blob);
        let records = parse_evtx_record_headers(&blob);

        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].free_space_offset, 600);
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

        let chunks = parse_evtx_chunks(&blob);
        let records = parse_evtx_record_headers(&blob);

        assert_eq!(chunks[0].last_record_offset, 576);
        assert_eq!(chunks[0].free_space_offset, 640);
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

        let records = parse_evtx_record_headers(&blob);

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
