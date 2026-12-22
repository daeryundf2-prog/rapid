//! File and EVTX file inventory records of a source tree.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use rapidcore::ArtifactRecordV1;

use crate::evtx::read_evtx_header;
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
            Err(_) => continue,
        };
        if metadata.is_dir() {
            if let Ok(entries) = fs::read_dir(&path) {
                let mut children: Vec<PathBuf> =
                    entries.flatten().map(|entry| entry.path()).collect();
                children.sort();
                for child in children.into_iter().rev() {
                    stack.push(child);
                }
            }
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
            break;
        }
    }
    Ok(())
}

pub(crate) fn emit_evtx_inventory(options: ParseOptions) -> Result<(), String> {
    let root = PathBuf::from(&options.source);
    let root_metadata = fs::symlink_metadata(&root)
        .map_err(|err| format!("source is not accessible: {}: {err}", root.display()))?;
    let mut candidates: Vec<PathBuf> = Vec::new();
    if root_metadata.is_file() {
        candidates.push(root.clone());
    } else if root_metadata.is_dir() {
        collect_evtx_paths(&root, &mut candidates, options.max_records)?;
    } else {
        return Err(format!(
            "source must be a regular file or directory: {}",
            root.display()
        ));
    }
    candidates.sort();
    let mut emitted = 0usize;
    for path in candidates.into_iter().take(options.max_records) {
        let metadata = fs::symlink_metadata(&path)
            .map_err(|err| format!("failed to read metadata for {}: {err}", path.display()))?;
        if !metadata.is_file() {
            continue;
        }
        let header = read_evtx_header(&path)?;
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
        emitted += 1;
        if emitted >= options.max_records {
            break;
        }
    }
    Ok(())
}

pub(crate) fn evtx_candidate_paths(options: &ParseOptions) -> Result<Vec<PathBuf>, String> {
    let root = PathBuf::from(&options.source);
    let root_metadata = fs::symlink_metadata(&root)
        .map_err(|err| format!("source is not accessible: {}: {err}", root.display()))?;
    let mut candidates: Vec<PathBuf> = Vec::new();
    if root_metadata.is_file() {
        candidates.push(root.clone());
    } else if root_metadata.is_dir() {
        collect_evtx_paths(&root, &mut candidates, options.max_records)?;
    } else {
        return Err(format!(
            "source must be a regular file or directory: {}",
            root.display()
        ));
    }
    candidates.sort();
    Ok(candidates)
}

pub(crate) fn collect_evtx_paths(
    root: &Path,
    output: &mut Vec<PathBuf>,
    max_records: usize,
) -> Result<(), String> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        if output.len() >= max_records {
            break;
        }
        let metadata = match fs::symlink_metadata(&path) {
            Ok(value) => value,
            Err(_) => continue,
        };
        if metadata.is_dir() {
            let mut children: Vec<PathBuf> = match fs::read_dir(&path) {
                Ok(entries) => entries.flatten().map(|entry| entry.path()).collect(),
                Err(_) => continue,
            };
            children.sort();
            for child in children.into_iter().rev() {
                stack.push(child);
            }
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
    Ok(())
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
