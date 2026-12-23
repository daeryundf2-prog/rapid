//! The candidate dict of one free cell.

use pyo3::prelude::*;
use pyo3::types::PyDict;

use crate::hive::HIVE_BIN_BASE_OFFSET;
use crate::scan::{self, FreeCell, FreeCellKind};
use crate::text;

pub(super) fn free_cell_row<'py>(py: Python<'py>, cell: &FreeCell) -> PyResult<Bound<'py, PyDict>> {
    let row = PyDict::new_bound(py);
    match &cell.kind {
        FreeCellKind::Key(key) => {
            row.set_item("cell_kind", "key-node")?;
            row.set_item("cell_signature", "nk")?;
            row.set_item("cell_offset", cell.cell_offset)?;
            row.set_item("cell_size", cell.cell_size)?;
            row.set_item("allocation_status", "free-or-deleted-candidate")?;
            row.set_item("flags", key.flags)?;
            row.set_item("name", &key.name)?;
            row.set_item("name_encoding", key.name_encoding)?;
            row.set_item("last_written_at", &key.last_written_at)?;
            row.set_item(
                "parent_cell_offset",
                scan::relative_to_file_offset(key.parent_cell_relative_offset),
            )?;
            row.set_item(
                "parent_cell_relative_offset",
                key.parent_cell_relative_offset,
            )?;
            row.set_item(
                "subkey_count",
                u64::from(key.stable_subkey_count) + u64::from(key.volatile_subkey_count),
            )?;
            row.set_item("stable_subkey_count", key.stable_subkey_count)?;
            row.set_item("volatile_subkey_count", key.volatile_subkey_count)?;
            row.set_item("stable_subkey_list_offset", 0)?;
            row.set_item("volatile_subkey_list_offset", 0)?;
            row.set_item("value_count", key.value_count)?;
            row.set_item(
                "value_list_offset",
                scan::relative_to_file_offset(key.value_list_relative_offset),
            )?;
            row.set_item("value_list_relative_offset", key.value_list_relative_offset)?;
        }
        FreeCellKind::Value(value) => {
            let inline = value.data_raw_size & 0x8000_0000 != 0;
            row.set_item("cell_kind", "value")?;
            row.set_item("cell_signature", "vk")?;
            row.set_item("cell_offset", cell.cell_offset)?;
            row.set_item("cell_size", cell.cell_size)?;
            row.set_item("allocation_status", "free-or-deleted-candidate")?;
            row.set_item("flags", value.flags)?;
            row.set_item("name", &value.name)?;
            row.set_item("name_encoding", value.name_encoding)?;
            row.set_item("value_type", text::value_type_name(value.value_type))?;
            row.set_item("value_data_size", value.data_raw_size & 0x7FFF_FFFF)?;
            row.set_item(
                "value_data_offset",
                if inline {
                    u64::from(value.data_relative_offset)
                } else {
                    scan::relative_to_file_offset(value.data_relative_offset)
                },
            )?;
            row.set_item("value_data_relative_offset", value.data_relative_offset)?;
            row.set_item("value_data_inline", inline)?;
            row.set_item("value_data_raw_size", value.data_raw_size)?;
        }
    }
    row.set_item(
        "cell_relative_offset",
        cell.cell_offset - HIVE_BIN_BASE_OFFSET as u64,
    )?;
    row.set_item(
        "cell_scan_method",
        if cell.merged {
            "merged-free-cell"
        } else {
            "hbin-walk"
        },
    )?;
    row.set_item("hbin_offset", cell.hbin_offset)?;
    row.set_item("cell_index", cell.cell_index)?;
    Ok(row)
}
