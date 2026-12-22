//! Data runs of a nonresident attribute, decoded from a bounded preview.

use crate::bytes::int_from;
use crate::dict;
use crate::value::Value;

pub(super) const RUNLIST_PREVIEW_BYTE_LIMIT: usize = 256;
const RUNLIST_PREVIEW_RUN_LIMIT: usize = 64;

fn signed_le(blob: &[u8]) -> i128 {
    if blob.is_empty() {
        return 0;
    }
    let unsigned = blob
        .iter()
        .rev()
        .fold(0i128, |acc, byte| (acc << 8) | i128::from(*byte));
    let bits = blob.len() * 8;
    if blob[blob.len() - 1] & 0x80 != 0 {
        unsigned - (1i128 << bits)
    } else {
        unsigned
    }
}

pub(super) struct Runlist {
    pub(super) status: &'static str,
    pub(super) runs: Vec<Value>,
    pub(super) warnings: Vec<String>,
    pub(super) terminator_offset: Option<usize>,
    pub(super) consumed_bytes: usize,
    pub(super) preview_bytes: usize,
}

/// `decode_mft_runlist` without `preview_sha256`.
pub(super) fn decode_mft_runlist(blob: &[u8]) -> Runlist {
    let preview = &blob[..blob.len().min(RUNLIST_PREVIEW_BYTE_LIMIT)];
    let mut runs = Vec::new();
    let mut warnings = Vec::new();
    let mut offset = 0usize;
    let mut absolute_lcn: i128 = 0;
    let mut terminator_offset = None;
    while offset < preview.len() && runs.len() < RUNLIST_PREVIEW_RUN_LIMIT {
        let header = preview[offset];
        if header == 0 {
            terminator_offset = Some(offset);
            offset += 1;
            break;
        }
        let length_size = usize::from(header & 0x0F);
        let lcn_delta_size = usize::from((header >> 4) & 0x0F);
        let value_offset = offset + 1;
        let value_end = value_offset + length_size + lcn_delta_size;
        if length_size == 0 {
            warnings.push(format!("missing-run-length-field:{offset}"));
            break;
        }
        if length_size > 8 || lcn_delta_size > 8 {
            warnings.push(format!("oversized-run-field:{offset}"));
            break;
        }
        if value_end > preview.len() {
            warnings.push(format!("run-overruns-preview:{offset}"));
            break;
        }
        let cluster_count = int_from(preview, value_offset, length_size);
        let sparse = lcn_delta_size == 0;
        let lcn_delta = if sparse {
            0
        } else {
            signed_le(&preview[value_offset + length_size..value_end])
        };
        if !sparse {
            absolute_lcn += lcn_delta;
        }
        if cluster_count == 0 {
            warnings.push(format!("zero-cluster-run:{offset}"));
        }
        if !sparse && absolute_lcn < 0 {
            warnings.push(format!("negative-absolute-lcn:{offset}"));
        }
        runs.push(dict! {
            "run_index" => runs.len(),
            "header_offset" => offset,
            "header_byte" => header,
            "length_field_size" => length_size,
            "lcn_delta_field_size" => lcn_delta_size,
            "cluster_count" => cluster_count,
            "lcn_delta" => lcn_delta,
            "absolute_lcn" => if sparse { None } else { Some(absolute_lcn) },
            "sparse" => sparse,
            "valid" => cluster_count > 0 && (sparse || absolute_lcn >= 0),
        });
        offset = value_end;
    }
    if runs.len() >= RUNLIST_PREVIEW_RUN_LIMIT && terminator_offset.is_none() {
        warnings.push("run-limit-reached".to_string());
    }
    if terminator_offset.is_none() && offset >= preview.len() && !preview.is_empty() {
        warnings.push("runlist-terminator-not-seen-in-preview".to_string());
    }
    let status = if preview.is_empty() {
        "missing"
    } else if !runs.is_empty() && warnings.is_empty() {
        "decoded-preview"
    } else if !runs.is_empty() {
        "decoded-preview-with-warnings"
    } else {
        "invalid-preview"
    };
    Runlist {
        status,
        runs,
        warnings,
        terminator_offset,
        consumed_bytes: offset,
        preview_bytes: preview.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runlist_decodes_signed_deltas_and_sparse_runs() {
        let decoded =
            decode_mft_runlist(&[0x21, 0x10, 0x00, 0x01, 0x11, 0x05, 0xFF, 0x01, 0x04, 0x00]);
        assert_eq!(decoded.status, "decoded-preview");
        assert_eq!(decoded.runs.len(), 3);
        assert_eq!(decoded.runs[1].get("absolute_lcn"), Some(&Value::Int(255)));
        assert_eq!(decoded.runs[2].get("absolute_lcn"), Some(&Value::None));
        assert_eq!(decoded.terminator_offset, Some(9));
    }
}
