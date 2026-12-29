"""Volume Shadow Snapshot (VSS) discovery: catalog parsing and the rows it writes.

Format references checked against libyal libvshadow "Volume Shadow Snapshot (VSS)
format" 0.0.17 and the libvshadow sources; the fixtures in ``tests/vss_fixtures``
build the byte layouts independently of the parser.

The point of these tests: a broken, missing or empty catalog must produce **no**
shadow copy row at all (a wrong shadow copy list is worse than an empty screen),
and every empty field must carry the reason it is empty.
"""

from __future__ import annotations

import datetime as dt
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.windows.vss import (
    CATALOG_TYPE,
    SHADOW_COPY_TYPE,
    collect_vss_shadow_copies,
)
from rapidtriage.core.artifact_domains import artifact_type_domain
from rapidtriage.core.files import register_run_output_dir, unregister_run_output_dir
from rapidtriage.core.timeline import iter_artifact_detail_events
from rapidtriage.core.triage_rules.catalog import load_catalog
from rapidtriage.core.vss_store import (
    BLOCK_BYTES,
    MAX_SHADOW_COPIES,
    VSS_IDENTIFIER,
    parse_vss_catalog,
    parse_vss_store_information,
    parse_vss_volume_header,
    read_catalog,
)
from tests import vss_fixtures as fx

PROVIDER = "windows-filesystem"


def write_volume(
    root: Path,
    *,
    stores: list[tuple[str, dt.datetime | None]] | None = None,
    catalog: bytes | None = None,
    store_files: list[str] | None = None,
    boot: bytes | None = None,
    directory: str = "System Volume Information",
) -> Path:
    """An extracted volume root with a ``System Volume Information`` folder."""
    svi = root / directory
    svi.mkdir(parents=True, exist_ok=True)
    if catalog is not None:
        (svi / fx.CATALOG_FILE_NAME).write_bytes(catalog)
    elif stores is not None:
        (svi / fx.CATALOG_FILE_NAME).write_bytes(fx.catalog_file(stores))
    for identifier in store_files or []:
        (svi / fx.store_file_name(identifier)).write_bytes(
            fx.store_file(copy_identifier=identifier, copy_set_identifier=fx.STORE_B)
        )
    if boot is not None:
        (root / "$Boot").write_bytes(boot)
    return root


def rows_of(root: Path) -> list:
    return list(collect_vss_shadow_copies(root, PROVIDER))


def by_type(rows: list, artifact_type: str) -> list:
    return [row for row in rows if row.artifact_type == artifact_type]


class CatalogParsingTests(unittest.TestCase):
    def test_identifier_matches_the_published_vss_guid(self) -> None:
        self.assertEqual(str(VSS_IDENTIFIER), "3808876b-c176-4e48-b7ae-04046e6cc752")

    def test_two_shadow_copies_with_creation_times(self) -> None:
        result = parse_vss_catalog(fx.catalog_file([(fx.STORE_A, fx.CREATED_A), (fx.STORE_B, fx.CREATED_B)]))
        self.assertEqual(result.status, "parsed")
        self.assertEqual([entry.store_identifier for entry in result.shadow_copies], [fx.STORE_A, fx.STORE_B])
        self.assertEqual(
            [entry.payload()["shadow_copy_created_at"] for entry in result.shadow_copies],
            ["2024-03-01T09:30:15.0000000Z", "2024-05-20T22:05:00.0000000Z"],
        )
        # The type 0x03 entry supplies the store's volume offsets.
        first = result.shadow_copies[0].payload()
        self.assertTrue(first["store_entry_present"])
        self.assertEqual(first["store_header_offset"], 0x200000)
        self.assertEqual(result.unused_entry_count, 1)
        self.assertFalse(result.truncated)

    def test_unlinked_catalog_block_adds_no_shadow_copies(self) -> None:
        active = fx.catalog_file([(fx.STORE_A, fx.CREATED_A)])
        detached = fx.catalog_file([(fx.STORE_B, fx.CREATED_B)])
        result = parse_vss_catalog(active + detached)
        self.assertEqual(result.block_count, 1)
        self.assertEqual([entry.store_identifier for entry in result.shadow_copies], [fx.STORE_A])

    def test_catalog_follows_volume_offset_past_an_unlinked_block(self) -> None:
        active = fx.catalog_block([], next_offset=2 * BLOCK_BYTES)
        detached = fx.catalog_block([fx.catalog_entry_type_2(fx.STORE_A, volume_size=1, created=fx.CREATED_A)], index=1)
        linked = fx.catalog_block([fx.catalog_entry_type_2(fx.STORE_B, volume_size=1, created=fx.CREATED_B)], index=2)
        result = parse_vss_catalog(active + detached + linked)
        self.assertEqual(result.block_count, 2)
        self.assertEqual(
            [entry.catalog_entry_offset for entry in result.shadow_copies], [2 * BLOCK_BYTES + fx.RECORD_BYTES]
        )

    def test_read_cap_inside_linked_block_keeps_only_complete_link_targets(self) -> None:
        blocks = fx.catalog_file_blocks([
            [fx.catalog_entry_type_2(fx.STORE_A, volume_size=1, created=fx.CREATED_A)],
            [fx.catalog_entry_type_2(fx.STORE_B, volume_size=1, created=fx.CREATED_B)],
        ])
        limit = BLOCK_BYTES + 2 * fx.RECORD_BYTES
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / fx.CATALOG_FILE_NAME
            path.write_bytes(blocks)
            result, read_bytes, file_size = read_catalog(path, max_bytes=limit)
        self.assertEqual([entry.store_identifier for entry in result.shadow_copies], [fx.STORE_A])
        self.assertEqual(result.block_count, 1)
        self.assertEqual(result.status, "truncated-linked-block")
        self.assertTrue(result.truncated)
        self.assertEqual(result.truncated_reason, f"catalog-read-limit-{limit}")
        self.assertEqual((read_bytes, file_size), (limit, 2 * BLOCK_BYTES))

    def test_catalog_link_lookup_reports_the_block_scan_limit(self) -> None:
        active = fx.catalog_block([], next_offset=2 * BLOCK_BYTES)
        linked = fx.catalog_block([fx.catalog_entry_type_2(fx.STORE_B, volume_size=1, created=fx.CREATED_B)], index=2)
        with patch("rapidtriage.core.vss_store.MAX_CATALOG_BLOCKS", 1):
            result = parse_vss_catalog(active + fx.catalog_block([], index=1) + linked)
        self.assertEqual(result.status, "unresolved-catalog-link")
        self.assertEqual(result.shadow_copies, [])
        self.assertTrue(result.truncated)
        self.assertEqual(result.truncated_reason, "catalog-block-limit-1")

    def test_catalog_entries_without_type_3_say_so(self) -> None:
        result = parse_vss_catalog(fx.catalog_file([(fx.STORE_A, fx.CREATED_A)], with_type_3=False))
        payload = result.shadow_copies[0].payload()
        self.assertFalse(payload["store_entry_present"])
        self.assertEqual(payload["store_location_status"], "no-catalog-entry-type-3")
        self.assertNotIn("store_header_offset", payload)

    def test_several_catalog_blocks_are_walked(self) -> None:
        blocks = [
            [fx.catalog_entry_type_2(fx.STORE_A, volume_size=1024, created=fx.CREATED_A)],
            [fx.catalog_entry_type_2(fx.STORE_B, volume_size=1024, created=fx.CREATED_B)],
        ]
        result = parse_vss_catalog(fx.catalog_file_blocks(blocks))
        self.assertEqual(result.block_count, 2)
        self.assertEqual([entry.store_identifier for entry in result.shadow_copies], [fx.STORE_A, fx.STORE_B])

    def test_zero_creation_time_is_reported_not_invented(self) -> None:
        result = parse_vss_catalog(fx.catalog_file([(fx.STORE_A, None)]))
        payload = result.shadow_copies[0].payload()
        self.assertEqual(payload["shadow_copy_created_at"], "")
        self.assertEqual(payload["creation_time_status"], "empty-filetime")
        self.assertEqual(payload["creation_filetime"], 0)

    def test_implausible_creation_time_is_not_shown_as_a_date(self) -> None:
        entry = bytearray(fx.catalog_entry_type_2(fx.STORE_A, volume_size=1024, created=fx.CREATED_A))
        entry[48:56] = (1).to_bytes(8, "little")  # 1601-01-01 + 100 ns: not a shadow copy time
        result = parse_vss_catalog(fx.catalog_block([bytes(entry)]))
        payload = result.shadow_copies[0].payload()
        self.assertEqual(payload["shadow_copy_created_at"], "")
        self.assertEqual(payload["creation_time_status"], "implausible-filetime")

    def test_non_catalog_input_yields_nothing(self) -> None:
        self.assertEqual(parse_vss_catalog(b"").status, "empty-file")
        self.assertEqual(parse_vss_catalog(b"\x01" * BLOCK_BYTES).status, "not-a-vss-catalog")
        self.assertEqual(parse_vss_catalog(b"\x00" * BLOCK_BYTES).status, "content-all-zero")
        self.assertEqual(parse_vss_catalog(b"\x00" * BLOCK_BYTES).shadow_copies, [])

    def test_second_block_corruption_keeps_the_first_block_and_says_why(self) -> None:
        good = fx.catalog_file([(fx.STORE_A, fx.CREATED_A)])
        result = parse_vss_catalog(good + b"\xff" * BLOCK_BYTES)
        self.assertEqual(result.status, "corrupt-block-header")
        self.assertEqual([entry.store_identifier for entry in result.shadow_copies], [fx.STORE_A])
        self.assertEqual(result.block_count, 1)

    def test_wrong_block_record_type_stops_the_walk(self) -> None:
        block = bytearray(fx.catalog_file([(fx.STORE_A, fx.CREATED_A)]))
        block[20:24] = (9).to_bytes(4, "little")
        result = parse_vss_catalog(bytes(block))
        self.assertEqual(result.status, "unexpected-block-record-type")
        self.assertEqual(result.shadow_copies, [])

    def test_unknown_entry_type_stops_the_block(self) -> None:
        entry = bytearray(128)
        entry[0:8] = (7).to_bytes(8, "little")
        data = fx.catalog_block([fx.catalog_entry_type_2(fx.STORE_A, volume_size=1, created=fx.CREATED_A), bytes(entry)])
        result = parse_vss_catalog(data)
        self.assertEqual(result.status, "unknown-catalog-entry-type-7")
        self.assertEqual(len(result.shadow_copies), 1)

    def test_truncated_last_block_is_marked(self) -> None:
        data = fx.catalog_file([(fx.STORE_A, fx.CREATED_A)])[: BLOCK_BYTES // 2]
        result = parse_vss_catalog(data)
        self.assertEqual(result.status, "truncated-last-block")
        self.assertEqual(len(result.shadow_copies), 1)

    def test_shadow_copy_limit_marks_the_result_truncated(self) -> None:
        entries = [
            fx.catalog_entry_type_2(f"{index:08x}-0000-0000-0000-000000000000", volume_size=1, created=fx.CREATED_A)
            for index in range(1, 12)
        ]
        result = parse_vss_catalog(fx.catalog_block(entries), max_shadow_copies=5)
        self.assertEqual(len(result.shadow_copies), 5)
        self.assertTrue(result.truncated)
        self.assertEqual(result.truncated_reason, "shadow-copy-limit-5")
        self.assertTrue(result.summary()["scan_truncated"])

    def test_default_shadow_copy_limit_is_bounded(self) -> None:
        self.assertGreater(MAX_SHADOW_COPIES, 0)


class StoreInformationTests(unittest.TestCase):
    def test_store_names_cannot_extend_past_information_size(self):
        block = bytearray(fx.store_file(copy_identifier=fx.STORE_A, copy_set_identifier=fx.STORE_B))
        for length in (64, 72, 999999):
            block[48:56] = fx.u64(length)
            fields = parse_vss_store_information(bytes(block))
            self.assertEqual(fields["store_information_status"], "truncated-store-information")
            if length <= 72:
                self.assertFalse(fields["operating_machine"] or fields["service_machine"])
        block[48:56] = fx.u64(0)  # no size stated: no limit but the block
        fields = parse_vss_store_information(bytes(block))
        self.assertEqual((fields["store_information_status"], fields["operating_machine"]), ("parsed", "DESKTOP-증거"))

    def test_machine_names_and_flags_of_a_store_header(self) -> None:
        block = fx.store_file(
            copy_identifier=fx.STORE_A,
            copy_set_identifier=fx.STORE_B,
            blocks=1,
            operating_machine="원본-PC",
            service_machine="백업-서버",
        )[:BLOCK_BYTES]
        fields = parse_vss_store_information(block)
        self.assertEqual(fields["store_information_status"], "parsed")
        self.assertEqual(fields["shadow_copy_identifier"], fx.STORE_A)
        self.assertEqual(fields["shadow_copy_set_identifier"], fx.STORE_B)
        self.assertEqual(fields["operating_machine"], "원본-PC")
        self.assertEqual(fields["service_machine"], "백업-서버")

    def test_empty_operating_machine_does_not_hide_the_service_machine(self) -> None:
        block = fx.store_file(
            copy_identifier=fx.STORE_A,
            copy_set_identifier=fx.STORE_B,
            blocks=1,
            operating_machine="",
            service_machine="백업-서버",
        )[:BLOCK_BYTES]
        fields = parse_vss_store_information(block)
        self.assertEqual(fields["operating_machine"], "")
        self.assertEqual(fields["service_machine"], "백업-서버")

    def test_a_block_that_is_not_a_store_header_is_refused(self) -> None:
        self.assertEqual(
            parse_vss_store_information(bytes(BLOCK_BYTES))["store_information_status"], "no-vss-identifier"
        )
        self.assertEqual(
            parse_vss_store_information(fx.store_block_header(3).ljust(BLOCK_BYTES, b"\x00"))[
                "store_information_status"
            ],
            "not-a-store-header",
        )


class VolumeHeaderTests(unittest.TestCase):
    def test_volume_header_of_a_boot_file(self) -> None:
        fields = parse_vss_volume_header(fx.boot_file_with_vss_header(catalog_offset=0x30000))
        self.assertEqual(fields["vss_volume_header_status"], "parsed")
        self.assertEqual(fields["vss_catalog_offset"], 0x30000)
        self.assertEqual(fields["vss_version"], 1)
        self.assertEqual(fields["vss_volume_identifier"], "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")

    def test_boot_without_vss_header_is_not_decoded(self) -> None:
        fields = parse_vss_volume_header(b"\x00" * 8192)
        self.assertEqual(fields, {"vss_volume_header_status": "no-vss-identifier"})

    def test_short_boot_is_truncated(self) -> None:
        self.assertEqual(parse_vss_volume_header(b"\x00" * 512)["vss_volume_header_status"], "truncated")


class CollectorTests(unittest.TestCase):
    def test_shadow_copy_offsets_locate_catalog_entry_and_store_header(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = write_volume(Path(temp), stores=[(fx.STORE_A, fx.CREATED_A)])
            svi = root / "System Volume Information"
            store = svi / fx.store_file_name(fx.STORE_A)
            store.write_bytes(
                fx.store_file(copy_identifier=fx.STORE_A, copy_set_identifier=fx.STORE_B, header_block_index=1)
            )
            (row,) = by_type(rows_of(root), SHADOW_COPY_TYPE)
            details = row.details
            catalog = svi / fx.CATALOG_FILE_NAME
            self.assertEqual(Path(row.path), catalog.resolve())
            self.assertEqual(Path(details["source_path"]), catalog.resolve())
            offset = details["source_offset"]
            self.assertEqual(catalog.read_bytes()[offset:offset + 8], fx.u64(2))
            self.assertEqual(Path(details["store_file_path"]), store.resolve())
            store_offset = details["store_header_file_offset"]
            self.assertEqual(store.read_bytes()[store_offset + 20:store_offset + 24], fx.u32(4))

    def test_rows_for_a_volume_with_two_shadow_copies(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = write_volume(
                Path(temp) / "C",
                stores=[(fx.STORE_A, fx.CREATED_A), (fx.STORE_B, fx.CREATED_B)],
                store_files=[fx.STORE_A, fx.STORE_B],
                boot=fx.boot_file_with_vss_header(),
            )
            rows = rows_of(root)
        catalog = by_type(rows, CATALOG_TYPE)
        copies = by_type(rows, SHADOW_COPY_TYPE)
        self.assertEqual(len(catalog), 1)
        self.assertEqual(len(copies), 2)
        summary = catalog[0].details
        self.assertEqual(summary["catalog_parse_status"], "parsed")
        self.assertEqual(summary["shadow_copy_count"], 2)
        self.assertEqual(summary["store_file_count"], 2)
        self.assertEqual(summary["missing_store_file_count"], 0)
        self.assertEqual(summary["orphan_store_file_count"], 0)
        self.assertFalse(summary["scan_truncated"])
        self.assertEqual(summary["vss_volume_header_status"], "parsed")
        self.assertEqual(summary["risk_flags"], ["vss-shadow-copies-present"])
        first = copies[0].details
        self.assertEqual(first["shadow_copy_created_at"], "2024-03-01T09:30:15.0000000Z")
        self.assertEqual(first["timestamp"], first["shadow_copy_created_at"])
        self.assertEqual(first["timestamp_kind"], "created")
        self.assertEqual(first["store_identifier"], fx.STORE_A)
        self.assertEqual(first["shadow_copy_index"], 1)
        self.assertEqual(first["shadow_copy_total"], 2)
        self.assertTrue(first["store_file_present"])
        self.assertEqual(first["store_information_status"], "parsed")
        self.assertEqual(first["operating_machine"], "DESKTOP-증거")
        self.assertEqual(first["service_machine"], "DESKTOP-증거")
        self.assertEqual(first["snapshot_context_name"], "VSS_CTX_CLIENT_ACCESSIBLE")
        self.assertIn("VSS_VOLSNAP_ATTR_PERSISTENT", first["store_attribute_flag_names"])
        # Discovery only: the row states that previous file contents are not reconstructed.
        self.assertEqual(first["block_remap_status"], "block-remap-not-implemented")
        self.assertEqual(first["shadow_copy_contents_status"], "discovery-only")

    def test_no_shadow_copy_row_without_a_catalog_entry(self) -> None:
        """A store file alone is not evidence of a shadow copy: only the catalog row is written."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "C"
            svi = root / "System Volume Information"
            svi.mkdir(parents=True)
            (svi / fx.store_file_name(fx.STORE_A)).write_bytes(
                fx.store_file(copy_identifier=fx.STORE_A, copy_set_identifier=fx.STORE_B)
            )
            rows = rows_of(root)
        self.assertEqual(by_type(rows, SHADOW_COPY_TYPE), [])
        details = by_type(rows, CATALOG_TYPE)[0].details
        self.assertEqual(details["catalog_parse_status"], "catalog-file-not-found")
        self.assertIsNone(details["shadow_copy_count"])
        self.assertEqual(details["orphan_store_file_count"], 1)
        self.assertEqual(details["orphan_store_identifiers"], [fx.STORE_A])
        self.assertEqual(details["vss_volume_header_status"], "boot-file-not-found")
        self.assertNotIn("risk_flags", {key: value for key, value in details.items() if value})

    def test_corrupt_catalog_writes_no_shadow_copy_row(self) -> None:
        """CFReDS 2015 PC image: one shadow copy, but the catalog file has $DATA initialized size 0 (istat), so its
        extracted copy is 65,536 zeros. The number of shadow copies is unknown then, not 0."""
        with tempfile.TemporaryDirectory() as temp:
            root = write_volume(Path(temp) / "C", catalog=b"\x11" * BLOCK_BYTES)
            rows = rows_of(root)
        self.assertEqual(by_type(rows, SHADOW_COPY_TYPE), [])
        details = by_type(rows, CATALOG_TYPE)[0].details
        self.assertEqual(details["catalog_parse_status"], "not-a-vss-catalog")
        self.assertIsNone(details["shadow_copy_count"])
        self.assertIn("쉐도 복사본 수 확인 불가", details["raw_preview"])

    def test_empty_catalog_says_there_are_no_shadow_copies(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = write_volume(Path(temp) / "C", catalog=fx.catalog_block([]))
            rows = rows_of(root)
        self.assertEqual(by_type(rows, SHADOW_COPY_TYPE), [])
        self.assertEqual(by_type(rows, CATALOG_TYPE)[0].details["catalog_parse_status"], "no-shadow-copies")

    def test_catalog_entry_without_a_store_file_keeps_the_row_and_says_why(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = write_volume(Path(temp) / "C", stores=[(fx.STORE_A, fx.CREATED_A)])
            rows = rows_of(root)
        copy = by_type(rows, SHADOW_COPY_TYPE)[0].details
        self.assertFalse(copy["store_file_present"])
        self.assertEqual(copy["store_file_path"], "")
        self.assertEqual(copy["store_information_status"], "store-file-not-found")
        catalog = by_type(rows, CATALOG_TYPE)[0].details
        self.assertEqual(catalog["missing_store_identifiers"], [fx.STORE_A])

    def test_store_file_without_a_store_header_in_range(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "C"
            svi = root / "System Volume Information"
            svi.mkdir(parents=True)
            (svi / fx.CATALOG_FILE_NAME).write_bytes(fx.catalog_file([(fx.STORE_A, fx.CREATED_A)]))
            (svi / fx.store_file_name(fx.STORE_A)).write_bytes(b"\x01" * BLOCK_BYTES * 2)
            rows = rows_of(root)
        copy = by_type(rows, SHADOW_COPY_TYPE)[0].details
        self.assertTrue(copy["store_file_present"])
        self.assertEqual(copy["store_information_status"], "store-header-not-found")
        self.assertNotIn("shadow_copy_identifier", copy)

    def test_shadow_copy_limit_is_disclosed_on_the_catalog_row(self) -> None:
        entries = [
            fx.catalog_entry_type_2(f"{index:08x}-0000-0000-0000-000000000000", volume_size=1, created=fx.CREATED_A)
            for index in range(1, MAX_SHADOW_COPIES + 3)
        ]
        blocks = [entries[offset : offset + 127] for offset in range(0, len(entries), 127)]
        with tempfile.TemporaryDirectory() as temp:
            root = write_volume(Path(temp) / "C", catalog=fx.catalog_file_blocks(blocks))
            rows = rows_of(root)
        details = by_type(rows, CATALOG_TYPE)[0].details
        self.assertTrue(details["scan_truncated"])
        self.assertEqual(details["scan_truncated_reason"], f"shadow-copy-limit-{MAX_SHADOW_COPIES}")
        self.assertEqual(details["shadow_copy_count"], MAX_SHADOW_COPIES)
        self.assertEqual(len(by_type(rows, SHADOW_COPY_TYPE)), MAX_SHADOW_COPIES)

    def test_no_vss_files_means_no_rows(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "C"
            (root / "Windows").mkdir(parents=True)
            (root / "Windows" / "notepad.exe").write_bytes(b"MZ")
            self.assertEqual(rows_of(root), [])

    def test_metadata_outside_system_volume_information_is_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = write_volume(Path(temp) / "C", stores=[(fx.STORE_A, fx.CREATED_A)], directory="vss-export")
            rows = rows_of(root)
        self.assertFalse(by_type(rows, CATALOG_TYPE)[0].details["in_system_volume_information"])


class BootOnlyVolumeTests(unittest.TestCase):
    """An image extraction that kept ``$Boot`` but not ``System Volume Information``."""

    def test_vss_enabled_volume_without_the_catalog_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "fs"
            (root / "Windows").mkdir(parents=True)
            (root / "$Boot").write_bytes(fx.boot_file_with_vss_header(catalog_offset=0x5000))
            rows = rows_of(root)
        self.assertEqual(by_type(rows, SHADOW_COPY_TYPE), [])
        details = by_type(rows, CATALOG_TYPE)[0].details
        self.assertEqual(details["catalog_parse_status"], "catalog-not-read-from-image")
        self.assertEqual(details["vss_catalog_offset"], 0x5000)
        self.assertIsNone(details["shadow_copy_count"])
        self.assertEqual(details["risk_flags"], ["vss-catalog-not-collected"])
        self.assertEqual(details["vss_volume_header_status"], "parsed")

    def test_vss_enabled_volume_with_no_stored_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "fs"
            root.mkdir(parents=True)
            (root / "$Boot").write_bytes(fx.boot_file_with_vss_header(catalog_offset=0))
            rows = rows_of(root)
        details = by_type(rows, CATALOG_TYPE)[0].details
        self.assertEqual(details["catalog_parse_status"], "vss-enabled-no-catalog")
        self.assertNotIn("vss-catalog-not-collected", details["risk_flags"])

    def test_same_volume_with_different_catalog_locations(self):
        with tempfile.TemporaryDirectory() as tmp:
            for folder, offset in (("A", 0), ("B", 65536)):
                root = Path(tmp) / folder
                root.mkdir()
                (root / "$Boot").write_bytes(fx.boot_file_with_vss_header(catalog_offset=offset))
            rows = by_type(rows_of(Path(tmp)), CATALOG_TYPE)
            self.assertEqual([row.details["vss_catalog_offset"] for row in rows], [0, 65536])

    def test_boot_without_a_vss_volume_header_writes_no_row(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "fs"
            root.mkdir(parents=True)
            (root / "$Boot").write_bytes(bytes(8192))
            self.assertEqual(rows_of(root), [])

    def test_a_volume_with_metadata_files_does_not_get_a_second_header_row(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = write_volume(
                Path(temp) / "C",
                stores=[(fx.STORE_A, fx.CREATED_A)],
                boot=fx.boot_file_with_vss_header(),
            )
            rows = rows_of(root)
        self.assertEqual(len(by_type(rows, CATALOG_TYPE)), 1)

    def test_boot_extracted_by_the_ntfs_meta_analysis_reaches_the_row(self) -> None:
        """The E01 path: ``ntfs-meta`` pulls ``$Boot`` out of the image, VSS is read from it."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "evidence"
            output = root / "rapidtriage-run-case"
            (root / "Users").mkdir(parents=True)
            folder = output / "analyses" / "20261019T000000-aaaa" / "ntfs"
            folder.mkdir(parents=True)
            (folder / "$Boot").write_bytes(fx.boot_file_with_vss_header(catalog_offset=0x7000))
            (output / "rapidtriage-run-summary.json").write_text("{}", encoding="utf-8")
            self.assertEqual(rows_of(root), [])  # only an active run's output is read
            register_run_output_dir(output)
            self.addCleanup(unregister_run_output_dir, output)
            rows = rows_of(root)
            self.assertEqual(len(by_type(rows, CATALOG_TYPE)), 1)
            details = by_type(rows, CATALOG_TYPE)[0].details
            self.assertEqual(details["catalog_parse_status"], "catalog-not-read-from-image")
            self.assertEqual(details["vss_catalog_offset"], 0x7000)


class ConsoleWiringTests(unittest.TestCase):
    def test_rows_land_in_the_filesystem_domain(self) -> None:
        for artifact_type in (SHADOW_COPY_TYPE, CATALOG_TYPE):
            self.assertEqual(artifact_type_domain(PROVIDER, artifact_type), "filesystem")

    def test_every_core_column_reads_a_key_the_collector_writes(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = write_volume(
                Path(temp) / "C",
                stores=[(fx.STORE_A, fx.CREATED_A)],
                store_files=[fx.STORE_A],
                boot=fx.boot_file_with_vss_header(),
            )
            rows = rows_of(root)
        catalog = load_catalog()
        families = {family["id"]: family for family in catalog.payload()["families"]}
        for artifact_type, family_id in ((SHADOW_COPY_TYPE, "vss-shadow-copy"), (CATALOG_TYPE, "vss-store-catalog")):
            details = by_type(rows, artifact_type)[0].details
            family = families[family_id]
            self.assertEqual(family["types"], [artifact_type])
            self.assertLessEqual(len(family["core_columns"]), 10)
            for column in family["core_columns"]:
                self.assertIn(column["key"], details, f"{family_id}: {column['key']}")

    def test_shadow_copy_creation_time_is_a_timeline_event(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = write_volume(Path(temp) / "C", stores=[(fx.STORE_A, fx.CREATED_A)])
            rows = rows_of(root)
        details = by_type(rows, SHADOW_COPY_TYPE)[0].details
        events = list(iter_artifact_detail_events(SHADOW_COPY_TYPE, details))
        self.assertEqual([event["timestamp_kind"] for event in events], ["created"])
        self.assertEqual(events[0]["timestamp"], "2024-03-01T09:30:15.0000000Z")
        self.assertEqual(events[0]["event_type"], "artifact-vss-shadow-copy-created")

    def test_a_shadow_copy_without_a_time_emits_no_event(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = write_volume(Path(temp) / "C", stores=[(fx.STORE_A, None)])
            rows = rows_of(root)
        details = by_type(rows, SHADOW_COPY_TYPE)[0].details
        self.assertEqual(list(iter_artifact_detail_events(SHADOW_COPY_TYPE, details)), [])
        self.assertIn("vss-creation-time-undecoded", details["risk_flags"])


if __name__ == "__main__":
    unittest.main()
