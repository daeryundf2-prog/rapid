"""Known-answer properties over small, generated, well-formed parser inputs.

A 16-bit example value controls record fields, layouts and payload sizes. Each
expected value comes from the fixture parameters before any decoding takes place.
"""

from __future__ import annotations

import hashlib
import unittest
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from rapidtriage.artifacts.windows.ese_native import EseDatabase
from rapidtriage.artifacts.windows.eventlog import (
    EvtxChunkDecoder,
    EvtxRecordSlot,
    iter_evtx_chunk_record_slots,
)
from rapidtriage.artifacts.windows.prefetch import prefetch_header_hints
from rapidtriage.artifacts.windows.recent_files import parse_lnk_metadata_from_bytes
from rapidtriage.artifacts.windows.registry import NativeRegistryHive
from rapidtriage.artifacts.windows.thumbcache import parse_thumbcache_file
from rapidtriage.core.carving import STATUS_REJECTED
from tests import carving_r3_fixtures
from tests.evtx_engine_corpus import Chunk, Event, add_event, filetime, wstr
from tests.registry_hive_gen import REG_DWORD, GenKey, GenValue, RegfBuilder
from tests.test_parser_quality_prefetch_lnk import build_lnk, link_info_local
from tests.test_r3_prefetch_decoding import VOLUME, build_pf
from tests.test_rapidtriage_carving_r3 import carve
from tests.test_rapidtriage_thumbcache_entries import (
    build_cache_entry,
    build_cache_file,
    png_bytes,
)
from tests.windows_artifact_fixtures import build_minimal_ese_database_with_lv

check = unittest.TestCase()
EPOCH = datetime(2024, 1, 1, tzinfo=timezone.utc)


def evtx(value: int) -> None:
    label = f"sample-{value}"
    chunk = Chunk()
    event = Event(
        record_id=value + 1,
        when=filetime(EPOCH),
        event_id=value,
        channel="Application",
        provider="Synthetic",
        computer="example.invalid",
        data=[("Label", wstr(label))],
    )
    if not add_event(chunk, event):
        raise RuntimeError("Single synthetic event did not fit in a chunk")
    data = chunk.finish()
    records = iter_evtx_chunk_record_slots(data, active=True)
    check.assertIsInstance(records, Iterable, "live records")
    slots = list(records)
    check.assertEqual(len(slots), 1, "live event count")
    slot = slots[0]
    check.assertIsInstance(slot, EvtxRecordSlot, "live record slot")
    check.assertEqual(slot.parseable, True, "live record structure")
    record = EvtxChunkDecoder(data).decode_record(
        slot.relative_offset, slot.declared_size
    )
    check.assertIsInstance(record, Mapping, "decoded event")
    system = record.get("system_fields")
    check.assertIsInstance(system, Mapping, "system_fields")
    check.assertEqual(system.get("EventID"), str(value))
    check.assertEqual(system.get("EventRecordID"), str(value + 1))
    check.assertEqual(record.get("event_data"), {"Label": label})


def ese(value: int) -> None:
    payload = value.to_bytes(2, "little") * (2 + value % 64)
    split = 1 + value % (len(payload) - 1)
    data = build_minimal_ese_database_with_lv(
        lv_chunks=[payload[:split], payload[split:]]
    )
    db = EseDatabase(data)
    tables = getattr(db, "tables", None)
    check.assertIsInstance(tables, list, "catalog tables")
    check.assertEqual([getattr(table, "name", None) for table in tables], ["TestTable"])
    records = db.iter_table_rows(tables[0])
    check.assertIsInstance(records, Iterable, "table rows")
    rows = list(records)
    check.assertEqual(len(rows), 1, "catalog table row count")
    check.assertIsInstance(rows[0], tuple, "decoded ESE row")
    check.assertEqual(len(rows[0]), 3, "node, fields and markers")
    _, row, markers = rows[0]
    check.assertEqual(markers, [])
    check.assertEqual(row, {"Counter": 42, "Label": "hello", "Blob": payload})


def registry(value: int) -> None:
    label = f"Sample-{value}"
    field = GenValue("Counter", REG_DWORD, value.to_bytes(4, "little"))
    data = RegfBuilder().build(GenKey("Root", children=[GenKey(label, values=[field])]))
    hive = NativeRegistryHive.from_bytes(data)
    check.assertIsInstance(hive, NativeRegistryHive, "generated hive")
    with hive:
        key = hive.open_key(label)
        check.assertIsNotNone(key, "sample key")
        counter = hive.value(key, "Counter")
        check.assertIsNotNone(counter, "counter value")
        check.assertEqual(hive.value_data(counter), value, "decoded DWORD")


def lnk(value: int) -> None:
    name = f"sample-{value}.txt"
    directory = "C:\\Samples\\"
    link_info = link_info_local(value, "SAMPLE", directory, name)
    moment = EPOCH.replace(microsecond=value)
    metadata = parse_lnk_metadata_from_bytes(
        build_lnk(link_info, created=moment, accessed=moment, modified=moment)
    )
    check.assertIsInstance(metadata, Mapping, "link metadata")
    check.assertEqual(metadata.get("target_path"), directory + name)
    check.assertEqual(metadata.get("volume_serial_number"), f"{value:08X}")
    check.assertEqual(metadata.get("target_created_at"), moment.isoformat())


def prefetch(value: int) -> None:
    version = (23, 30, 31)[value % 3]
    executable = f"SAMPLE{value}.EXE"
    reference = f"{VOLUME}\\SAMPLES\\{executable}"
    data = build_pf(
        version=version,
        executable=executable,
        paths=[reference],
        run_times=[EPOCH],
        run_count=value + 1,
        volumes=[(VOLUME, value, EPOCH, [])],
        trace_chains=1,
    )
    with TemporaryDirectory() as folder:
        path = Path(folder) / f"{executable}-1A2B3C4D.pf"
        path.write_bytes(data)
        row = prefetch_header_hints(path)
    check.assertIsInstance(row, Mapping, "prefetch header")
    check.assertEqual(row.get("header_executable_name"), executable)
    check.assertEqual(row.get("run_count"), value + 1)
    references = row.get("referenced_files")
    check.assertIsInstance(references, list, "referenced_files")
    check.assertEqual(len(references), 1, "file reference count")
    check.assertIsInstance(references[0], Mapping, "referenced file")
    check.assertEqual(references[0].get("path"), reference)
    check.assertEqual(row.get("last_run_times"), [EPOCH.isoformat()])


def thumbcache(value: int) -> None:
    size = (1 + (value & 7), 1 + ((value >> 3) & 7))
    pixels = png_bytes((value & 255, value >> 8, 0), size)
    label = f"sample-{value}"
    entry_hash = value + 1
    version = (21, 30, 31, 32)[value % 4]
    data = build_cache_entry(
        entry_hash=entry_hash, identifier=label, data=pixels, format_version=version
    )
    with TemporaryDirectory() as folder:
        path = Path(folder) / "thumbcache_256.db"
        path.write_bytes(build_cache_file([data], format_version=version))
        result = parse_thumbcache_file(path)
    check.assertIsInstance(result, Mapping, "thumbnail cache")
    rows = result.get("entries")
    check.assertIsInstance(rows, list, "thumbnail entries")
    check.assertEqual(len(rows), 1, "thumbnail entry count")
    row = rows[0]
    check.assertIsInstance(row, Mapping, "thumbnail entry")
    check.assertEqual(row.get("entry_hash"), f"{entry_hash:016x}")
    check.assertEqual(row.get("identifier_string"), label)
    check.assertEqual((row.get("width"), row.get("height")), size)
    check.assertEqual(row.get("data_sha256"), hashlib.sha256(pixels).hexdigest())


def carving(value: int) -> None:
    offset = 1 + (value >> 8)
    payload = carving_r3_fixtures.wav(data_bytes=128 + 2 * (value & 255))
    data = carving_r3_fixtures.slack(payload, gap=offset)
    rows = carve(data, ("wav",))
    check.assertIsInstance(rows, list, "carving candidates")
    hits = []
    for row in rows:
        check.assertIsInstance(row, Mapping, "carving candidate")
        check.assertIn("status", row)
        if row["status"] != STATUS_REJECTED:
            hits.append((row.get("kind"), row.get("offset"), row.get("size")))
    check.assertEqual(hits, [("wav", offset, len(payload))])


TARGETS = {
    "evtx": evtx,
    "ese": ese,
    "registry": registry,
    "lnk": lnk,
    "prefetch": prefetch,
    "thumbcache": thumbcache,
    "carving": carving,
}
