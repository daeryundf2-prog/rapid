//! File and EVTX file inventory records of a source tree.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use rapidcore::ArtifactRecordV1;

use crate::options::ParseOptions;

pub(crate) fn emit_file_inventory(options: ParseOptions) -> Result<(), String> {
    let root = PathBuf::from(&options.source);
    let root_metadata = fs::symlink_metadata(&root)
        .map_err(|err| format!("source is not accessible: {}: {err}", root.display()))?;
    if !root_metadata.is_dir() && !root_metadata.is_file() {
        return Err(format!(
            "source must be a regular file or directory: {}",
            root.display()
        ));
    }
    let mut stack = vec![root.clone()];
    let mut emitted = 0usize;
    while let Some(path) = stack.pop() {
        let metadata = match fs::symlink_metadata(&path) {
            Ok(value) => value,
            Err(err) => {
                warn_unreadable(&path, &err);
                continue;
            }
        };
        if metadata.is_dir() {
            push_children(&mut stack, &path);
            continue;
        }
        if !metadata.is_file() {
            continue;
        }
        emitted += 1;
        let modified = metadata
            .modified()
            .ok()
            .and_then(|value| value.duration_since(UNIX_EPOCH).ok())
            .map(|value| value.as_secs());
        let record = ArtifactRecordV1::file_inventory(
            options.case_id.clone(),
            options.source_id.clone(),
            options.source.clone(),
            path.as_path(),
            metadata.len(),
            modified,
        );
        println!("{}", record.to_json_line().map_err(|err| err.to_string())?);
        if emitted >= options.max_records {
            warn_record_limit(options.max_records);
            break;
        }
    }
    Ok(())
}

/// Pushes a directory's entries so that they pop in path order; one that cannot be listed is named on
/// stderr (kept in the run result) and adds none.
fn push_children(stack: &mut Vec<PathBuf>, directory: &Path) {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(err) => {
            warn_unreadable(directory, &err);
            return;
        }
    };
    let first = stack.len();
    stack.extend(entries.flatten().map(|entry| entry.path()));
    stack[first..].sort_by(|left, right| right.cmp(left));
}

fn warn_unreadable(path: &Path, err: &std::io::Error) {
    eprintln!("unreadable, not listed: {}: {err}", path.display());
}

pub(crate) fn warn_record_limit(max_records: usize) {
    eprintln!("record limit reached (--max-records {max_records}): later records may be missing");
}

pub(crate) fn emit_evtx_inventory(options: ParseOptions) -> Result<(), String> {
    let candidates = evtx_candidate_paths(&options)?;
    let limit_reached = candidates.len() >= options.max_records;
    for path in candidates.into_iter().take(options.max_records) {
        let metadata = fs::symlink_metadata(&path)
            .map_err(|err| format!("failed to read metadata for {}: {err}", path.display()))?;
        if !metadata.is_file() {
            continue;
        }
        let header = rapidcore::evtx::read_evtx_file_header(&path)?;
        let record = ArtifactRecordV1::evtx_inventory(
            options.case_id.clone(),
            options.source_id.clone(),
            options.source.clone(),
            path.as_path(),
            metadata.len(),
            header.signature_valid,
            header.major_version,
            header.minor_version,
            header.next_record_identifier,
        );
        println!("{}", record.to_json_line().map_err(|err| err.to_string())?);
    }
    if limit_reached {
        warn_record_limit(options.max_records);
    }
    Ok(())
}

pub(crate) fn evtx_candidate_paths(options: &ParseOptions) -> Result<Vec<PathBuf>, String> {
    let root = PathBuf::from(&options.source);
    let root_metadata = fs::symlink_metadata(&root)
        .map_err(|err| format!("source is not accessible: {}: {err}", root.display()))?;
    if root_metadata.is_file() {
        return Ok(vec![root]);
    }
    if !root_metadata.is_dir() {
        return Err(format!(
            "source must be a regular file or directory: {}",
            root.display()
        ));
    }
    let mut candidates = collect_evtx_paths(root, options.max_records);
    candidates.sort();
    Ok(candidates)
}

fn collect_evtx_paths(root: PathBuf, max_records: usize) -> Vec<PathBuf> {
    let mut output = Vec::new();
    let mut stack = vec![root];
    while let Some(path) = stack.pop() {
        if output.len() >= max_records {
            break;
        }
        let metadata = match fs::symlink_metadata(&path) {
            Ok(value) => value,
            Err(err) => {
                warn_unreadable(&path, &err);
                continue;
            }
        };
        if metadata.is_dir() {
            push_children(&mut stack, &path);
            continue;
        }
        if metadata.is_file()
            && path
                .extension()
                .and_then(|value| value.to_str())
                .unwrap_or("")
                .eq_ignore_ascii_case("evtx")
        {
            output.push(path);
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_inventory_rejects_missing_source() {
        let options = ParseOptions {
            kind: "file-inventory".to_string(),
            source: "/definitely/missing/rapidforensic/source".to_string(),
            case_id: "CASE".to_string(),
            source_id: "SOURCE".to_string(),
            max_records: 10,
        };

        let error = emit_file_inventory(options).unwrap_err();

        assert!(error.contains("source is not accessible"));
    }
}
