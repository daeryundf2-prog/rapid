"""Perf parity (resolve_win): ShellBags resolves the hive path once per hive and WebCache
resolves the INetCache base directories once per database; output must stay byte-identical
to the per-row ``resolve()`` code, including symlink-escape and missing-file cases."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows import browser_webcache, shellbags
from rapidtriage.artifacts.windows.browser_webcache import (
    content_base_dirs,
    decode_webcache,
    map_container_row,
    resolve_content_file,
    safe_component,
)
from rapidtriage.artifacts.windows.shellbags import collect_native_shellbag_hive
from tests.browser_cache_fixtures import sample_webcache
from tests.test_parser_quality_registry import (
    REG_BINARY,
    HiveWriter,
    Key,
    mru_list_ex,
    shell_directory,
    shell_volume,
)

# WHY: The copied pre-change ShellBag functions provide the reference artifact paths for parity checks.
OLD_SHELLBAGS_SOURCE = r'''
def collect_native_shellbag_hive(path: Path, *, context: object = None) -> Iterable[ArtifactRecord]:
    """Walk every Shell/ShellNoRoam BagMRU tree of a user hive and decode each slot."""
    from .registry import (
        NativeRegistryHive,
        RegistryCollectionContext,
        registry_hive_mount,
        registry_transaction_disclosure,
    )
    from .registry_engine import registry_engine_row_fields, with_registry_engine_fields

    hive = NativeRegistryHive.open(path)
    if hive is None:
        return
    try:
        source_hashes = file_hashes(path)
        transaction_log_evidence = registry_transaction_log_evidence(path, hive_metadata=hive.header)
        disclosure = registry_transaction_disclosure(transaction_log_evidence)
        mount = registry_hive_mount(
            path,
            hive,
            context if isinstance(context, RegistryCollectionContext) else RegistryCollectionContext(None),
        )
        roots: list[tuple[tuple[str, ...], object]] = []
        bags_key_count = 0
        for components, key in hive.iter_keys():
            name = str(key.name or "").casefold()
            parent_name = components[-2].casefold() if len(components) >= 2 else str(hive.root.name or "").casefold()
            if parent_name in SHELLBAG_BAGMRU_PARENT_NAMES:
                if name == "bagmru":
                    roots.append((components, key))
                elif name == "bags":
                    bags_key_count += sum(1 for _ in hive.iter_keys(key)) - 1
        entry_count = 0
        kind_counts: Counter[str] = Counter()
        reconciliation: Counter[str] = Counter()
        for components, root_key in roots:
            for record in with_registry_engine_fields(
                iter_bagmru_entries(
                    path,
                    hive,
                    root_key,
                    components,
                    mount=mount,
                    source_hashes=source_hashes,
                    transaction_disclosure=disclosure,
                    reconciliation=reconciliation,
                ),
                hive.engine_status,
            ):
                if not record.details.get("bagmru_root"):
                    entry_count += 1
                    kind_counts[str(record.details.get("item_kind") or "")] += 1
                yield record
        yield ArtifactRecord(
            provider="windows-shellbags",
            artifact_type="shellbag-hive-summary",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "windows-shellbags-native-hive",
                "parser_version": PARSER_VERSION,
                "coverage_status": "native-bagmru-full-walk",
                "reportability": "triage",
                "label": "ShellBags 하이브 요약",
                "source_path": str(path.resolve()),
                "source_format": "registry-hive",
                "source_hashes": dict(source_hashes),
                "hive_name": path.name,
                "hive_mount": mount["mount"],
                "user_sid": mount["user_sid"],
                "bagmru_roots": [mount["mount"] + "\\" + "\\".join(parts) for parts, _ in roots],
                "shellbag_entry_count": entry_count,
                "item_kind_counts": dict(sorted(kind_counts.items())),
                "bagmru_slot_reconciliation": {
                    "numbered_value_count": reconciliation["numbered-value"],
                    "child_key_count": reconciliation["child-key"],
                    "value_and_child_key_count": reconciliation["value-and-child-key"],
                    "value_without_child_key_count": reconciliation["value-without-child-key"],
                    "child_key_without_value_count": reconciliation["child-key-without-value"],
                    "mru_slot_without_value_or_key_count": reconciliation["mru-slot-without-value-or-key"],
                    "note": "번호 값과 자식 키의 합집합을 모두 항목으로 냅니다. 자식 키가 없는 번호 값은 슬롯·MRU 순위·셸 항목만 있고 최종 수정 시각은 미상입니다.",
                },
                "bags_view_settings_key_count_excluded": bags_key_count,
                "bags_exclusion_note": "Bags\\* 하위 키는 폴더 보기 설정(창 크기·정렬)이라 증거 행에서 제외하고 개수만 기록합니다.",
                "row_cap": None,
                "transaction_log_status": disclosure["status"],
                "transaction_log_disclosure": disclosure["message_ko"],
                "walk_errors": dict(hive.errors),
                "raw_preview": f"{path.name}: BagMRU {entry_count}개",
                **registry_engine_row_fields(hive.engine_status),
            },
        )
    finally:
        hive.close()


def iter_bagmru_entries(
    path: Path,
    hive: object,
    root_key: object,
    root_components: tuple[str, ...],
    *,
    mount: Mapping[str, str],
    source_hashes: Mapping[str, str],
    transaction_disclosure: Mapping[str, str],
    reconciliation: Counter[str],
) -> Iterable[ArtifactRecord]:
    mount_prefix = str(mount.get("mount") or path.name)
    root_relative = "\\".join(root_components)
    source_key_path = root_relative
    yield _shellbag_entry_record(
        path,
        source_hashes,
        mount=mount,
        transaction_disclosure=transaction_disclosure,
        source_key_path=source_key_path,
        node_key_path=source_key_path,
        full_key_path=f"{mount_prefix}\\{root_relative}",
        key=root_key,
        node_slot=_node_slot(hive, root_key),
        shell_path="",
        slot_name="",
        depth=0,
        bagmru_root=True,
        decoded={},
        mru_position=None,
        item_value=None,
        parent_items=[],
    )
    stack: list[tuple[object, str, int, str, list[dict[str, object]]]] = [(root_key, "", 0, root_relative, [])]
    visited: set[int] = set()
    while stack:
        node, parent_shell_path, depth, node_relative, parent_items = stack.pop()
        offset = int(getattr(node, "offset", 0) or 0)
        if offset in visited:
            continue
        visited.add(offset)
        values = RegistryValueMap((str(value.name), value) for value in hive.values(node))  # type: ignore[attr-defined]
        mru_value = values.get("MRUListEx")
        order = parse_mru_list_ex(hive.value_bytes(mru_value)) if mru_value is not None else []  # type: ignore[attr-defined]
        positions = {slot: position for position, slot in enumerate(order)}
        child_keys = hive.subkeys(node)  # type: ignore[attr-defined]
        child_slots = {str(child.name) for child in child_keys}
        slot_values = {name: value for name, value in values.items() if name.isdecimal()}
        reconciliation["numbered-value"] += len(slot_values)
        reconciliation["child-key"] += len(child_keys)
        reconciliation["mru-slot-without-value-or-key"] += sum(
            1 for slot in order if str(slot) not in slot_values and str(slot) not in child_slots
        )
        # The union of numbered values and child keys: a value whose child key is gone still records
        # the folder (slot, shell item, MRU rank); a child key without its value keeps its timestamp.
        slots: list[tuple[str, object, object]] = [
            (str(child.name), child, values.get(str(child.name))) for child in child_keys
        ]
        slots += [
            (name, None, value)
            for name, value in sorted(slot_values.items(), key=lambda item: int(item[0]))
            if name not in child_slots
        ]
        children = []
        for slot_name, child, item_value in slots:
            if child is None:
                status = "value-without-child-key"
            else:
                status = "value-and-child-key" if item_value is not None else "child-key-without-value"
            reconciliation[status] += 1
            raw = hive.value_bytes(item_value) if item_value is not None else b""  # type: ignore[attr-defined]
            items = split_shell_item_list(raw)
            decoded = decode_shell_item_entry(items[0]) if items else {}
            item_name = str(decoded.get("name") or "") or f"<슬롯 {slot_name}>"
            shell_path = join_shell_path([parent_shell_path, item_name])
            slot_number = int(slot_name) if slot_name.isdecimal() else None
            child_relative = f"{node_relative}\\{slot_name}"
            # Without a child key the slot exists only as a value of this node's key.
            record_relative = child_relative if child is not None else node_relative
            record = _shellbag_entry_record(
                path,
                source_hashes,
                mount=mount,
                transaction_disclosure=transaction_disclosure,
                source_key_path=source_key_path,
                node_key_path=record_relative,
                full_key_path=f"{mount_prefix}\\{record_relative}",
                key=child,
                node_slot=_node_slot(hive, child) if child is not None else None,
                shell_path=shell_path,
                slot_name=slot_name,
                depth=depth + 1,
                bagmru_root=False,
                decoded=decoded,
                mru_position=positions.get(slot_number) if slot_number is not None else None,
                item_value=item_value,
                parent_items=parent_items,
            )
            record.details["slot_reconciliation"] = status
            record.details["slot_child_key_present"] = child is not None
            if child is None:
                record.details["key_last_written_note"] = "자식 키 없음 — 이 슬롯의 최종 수정 시각은 미상입니다."
            yield record
            if child is not None:
                children.append((child, shell_path, depth + 1, child_relative, [*parent_items, decoded]))
        stack.extend(reversed(children))


def _node_slot(hive: object, key: object) -> int | None:
    value = hive.value(key, "NodeSlot")  # type: ignore[attr-defined]
    if value is None:
        return None
    data = hive.value_data(value)  # type: ignore[attr-defined]
    return data if isinstance(data, int) else None


def _shellbag_entry_record(
    path: Path,
    source_hashes: Mapping[str, str],
    *,
    mount: Mapping[str, str],
    transaction_disclosure: Mapping[str, str],
    source_key_path: str,
    node_key_path: str,
    full_key_path: str,
    key: object,
    node_slot: int | None,
    shell_path: str,
    slot_name: str,
    depth: int,
    bagmru_root: bool,
    decoded: Mapping[str, object],
    mru_position: int | None,
    item_value: object,
    parent_items: Sequence[Mapping[str, object]],
) -> ArtifactRecord:
    key_last_written_at = str(getattr(key, "last_written_at", "") or "")
    volume = next(
        (str(item.get("name") or "") for item in [*parent_items, decoded] if item.get("item_kind") == "volume"),
        "",
    )
    network = next(
        (str(item.get("name") or "") for item in [*parent_items, decoded] if item.get("item_kind") == "network"),
        "",
    )
    decoded_ok = bagmru_root or (
        bool(decoded) and str(decoded.get("decode_method") or "") not in {"unresolved", "unsupported-type", "truncated"}
    )
    details: dict[str, object] = {
        "parser": "windows-shellbags-native-hive",
        "parser_version": PARSER_VERSION,
        "coverage_status": "native-bagmru-shellitem-decode",
        "reportability": "review",
        "label": "ShellBags 루트" if bagmru_root else "ShellBags 폴더 기록",
        "source_path": str(path.resolve()),
        "source_format": "registry-hive",
        "source_hashes": dict(source_hashes),
        "hive_name": path.name,
        "hive_hint": hive_hint_from_path(path),
        "hive_mount": str(mount.get("mount") or ""),
        "user_sid": str(mount.get("user_sid") or ""),
        "user_hive_scope": "ntuser" if path.name.upper() == "NTUSER.DAT" else "usrclass",
        "candidate_source": "native-bagmru-decode",
        "source_key_path": source_key_path,
        "node_key_path": node_key_path,
        "key_path": full_key_path,
        "shellbag_section": "bagmru",
        "shell_path": shell_path,
        "slot_name": slot_name,
        "node_slot": node_slot,
        "mru_position": mru_position,
        "mru_position_note": "MRUListEx 순서(0 = 해당 폴더에서 가장 최근)",
        "bagmru_root": bagmru_root,
        "depth": depth,
        "item_kind": str(decoded.get("item_kind") or ("root-key" if bagmru_root else "")),
        "item_name": str(decoded.get("name") or ""),
        "volume": volume,
        "network_location": network,
        "shellitem": dict(decoded),
        "shellitem_value_cell_offset": (HIVE_BIN_BASE_OFFSET + int(getattr(item_value, "offset", 0) or 0))
        if item_value is not None
        else 0,
        "key_cell_offset": HIVE_BIN_BASE_OFFSET + int(getattr(key, "offset", 0) or 0) if key is not None else 0,
        "key_last_written_at": key_last_written_at,
        "timestamp": key_last_written_at,
        "timestamp_label": "last_written",
        "timestamp_semantics": "BagMRU 노드 키 최종 수정 시각(해당 폴더의 하위 목록·보기 기록 갱신)",
        "item_modified_at": str(decoded.get("modified_at") or ""),
        "item_created_at": str(decoded.get("created_at") or ""),
        "item_accessed_at": str(decoded.get("accessed_at") or ""),
        "item_time_note": "셸 항목 내부 FAT 시각(2초 단위, UTC) — 탐색 당시 폴더의 MAC 값",
        "transaction_log_status": transaction_disclosure.get("status", ""),
        "transaction_log_disclosure": transaction_disclosure.get("message_ko", ""),
        "validation_checks": {
            "key_cell_parsed": key is not None,
            "shellitem_value_present": bagmru_root or item_value is not None,
            "shellitem_decoded": decoded_ok,
        },
        "commercial_grade_ready": False,
        "commercial_grade_blockers": list(SHELLBAG_BLOCKERS),
        "raw_preview": shell_path or full_key_path,
    }
    return ArtifactRecord(
        provider="windows-shellbags",
        artifact_type="shellbag-entry",
        path=str(path.resolve()),
        supported=True,
        details=details,
    )
'''


def drain_rows(generator: object) -> object:
    """The return value of a row generator that yields no rows (no log changes in these fixtures)."""
    try:
        next(generator)  # type: ignore[call-overload]
    except StopIteration as stop:
        return stop.value
    raise AssertionError("unexpected row from the transaction-log reader")


def _old_shellbags_namespace() -> dict[str, object]:
    namespace = dict(vars(shellbags))
    # WHY: the pre-change module computed the hive digest through a separate open and read the logs as a plain call.
    namespace["file_hashes"] = lambda path: {"sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    namespace["registry_transaction_log_evidence"] = lambda path, *, hive_metadata: drain_rows(
        shellbags.registry_transaction_log_evidence(shellbags.WindowsShellbagsProvider.name, path, hive_metadata=hive_metadata)
    )
    exec(compile(OLD_SHELLBAGS_SOURCE, "<old-shellbags>", "exec"), namespace)  # noqa: S102
    return namespace


old_collect_native_shellbag_hive = _old_shellbags_namespace()["collect_native_shellbag_hive"]


def old_resolve_content_file(webcache_path: Path, secure_dirs: str, directory_index: object, file_name: str) -> Path | None:
    """Verbatim pre-change ``resolve_content_file`` (base dirs resolved on every row)."""
    if not file_name or isinstance(directory_index, bool) or not isinstance(directory_index, int) or directory_index < 0:
        return None
    if len(secure_dirs) < (directory_index + 1) * 8:
        return None
    name = secure_dirs[directory_index * 8 : (directory_index + 1) * 8]
    if not safe_component(name) or not safe_component(file_name):
        return None
    local = webcache_path.parent.parent
    for base in (local / "INetCache" / "IE", local / "Temporary Internet Files" / "Content.IE5"):
        candidate = base / name / file_name
        try:
            resolved_base = base.resolve()
            resolved = candidate.resolve()
            if not resolved.is_relative_to(resolved_base) or resolved == resolved_base:
                continue
            if resolved.is_file():
                return candidate
        except (OSError, ValueError, RuntimeError):
            continue
    return None


def dump(value: object) -> str:
    if isinstance(value, list):
        value = [dataclasses.asdict(item) if dataclasses.is_dataclass(item) else item for item in value]
    return json.dumps(value, sort_keys=True, default=str)


def shellbag_hive(*, folders: int = 3, bagmru: bool = True) -> bytes:
    root = Key("ROOT")
    if bagmru:
        node = root.path(r"Software\Microsoft\Windows\Shell\BagMRU")
        node.value("0", REG_BINARY, shell_volume("C") + b"\x00\x00")
        node.value("1", REG_BINARY, shell_volume("D") + b"\x00\x00")
        node.value("MRUListEx", REG_BINARY, mru_list_ex([1, 0, 4]))
        child = node.key("0")
        import datetime as dt

        moment = dt.datetime(2024, 1, 2, 3, 4, 6, tzinfo=dt.timezone.utc)
        for index in range(folders):
            child.value(str(index), REG_BINARY, shell_directory(f"폴더{index}", modified=moment, created=moment, accessed=moment) + b"\x00\x00")
            if index % 2 == 0:
                child.key(str(index))
        child.value("MRUListEx", REG_BINARY, mru_list_ex(list(range(folders))))
        node.key("3")
        root.path(r"Software\Microsoft\Windows\Shell\Bags\1\Shell")
    else:
        root.path(r"Software\Microsoft\Windows\CurrentVersion\Run").value("x", REG_BINARY, b"\x00")
    return HiveWriter().build(root)


class ShellbagsResolveOnceParityTests(unittest.TestCase):
    def assert_parity(self, path: Path) -> list[object]:
        new = list(collect_native_shellbag_hive(path))
        old = list(old_collect_native_shellbag_hive(path))
        self.assertEqual(dump(new), dump(old))
        return new

    def test_plain_hive_matches_old(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "Users" / "alice" / "NTUSER.DAT"
            path.parent.mkdir(parents=True)
            path.write_bytes(shellbag_hive())
            records = self.assert_parity(path)
            self.assertGreater(len(records), 5)
            self.assertEqual({record.path for record in records}, {str(path.resolve())})

    def test_symlinked_directory_and_file_resolve_to_real_target(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            real = Path(temp) / "evidence" / "Users" / "bob"
            real.mkdir(parents=True)
            target = real / "UsrClass.dat"
            target.write_bytes(shellbag_hive(folders=5))
            linked_dir = Path(temp) / "mount"
            linked_dir.symlink_to(Path(temp) / "evidence", target_is_directory=True)
            linked_file = Path(temp) / "ntuser.dat"
            linked_file.symlink_to(target)
            for path in (linked_dir / "Users" / "bob" / "UsrClass.dat", linked_file, Path(temp) / "mount" / ".." / "evidence" / "Users" / "bob" / "UsrClass.dat"):
                records = self.assert_parity(path)
                self.assertTrue(records)
                self.assertEqual({record.details["source_path"] for record in records}, {str(target.resolve())})

    def test_hive_without_bagmru_and_missing_hive(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "NTUSER.DAT"
            path.write_bytes(shellbag_hive(bagmru=False))
            records = self.assert_parity(path)
            self.assertEqual([record.artifact_type for record in records], ["shellbag-hive-summary"])
            self.assertEqual(self.assert_parity(Path(temp) / "missing" / "NTUSER.DAT"), [])


def _link_cache_directory(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError as exc:
        if getattr(exc, "winerror", None) != 1314:
            raise
        import _winapi

        _winapi.CreateJunction(str(target), str(link))


class WebcacheBaseResolveOnceParityTests(unittest.TestCase):
    CASES = (
        ("ABCD1234WXYZ5678", 0, "ok[1].gif"),
        ("ABCD1234WXYZ5678", 1, "ok[1].gif"),
        ("ABCD1234WXYZ5678", 0, "OK[1].GIF"),
        ("abcd1234WXYZ5678", 0, "ok[1].gif"),
        ("ABCD1234WXYZ5678", 0, "missing[1].js"),
        ("ABCD1234WXYZ5678", 0, "escape[1].txt"),
        ("ABCD1234WXYZ5678", 0, "inside[1].gif"),
        ("ABCD1234WXYZ5678", 0, "subdir"),
        ("ESCAPE00", 0, "secret.txt"),
        ("LEGACY00", 0, "old[1].htm"),
        ("ABCD1234", 0, "..\\..\\..\\..\\examiner-secret.txt"),
        ("ABCD1234", 0, "../../../../examiner-secret.txt"),
        ("ABCD1234", 0, ".."),
        ("../../..", 0, "examiner-secret.txt"),
        ("ABCD1234", 2, "ok[1].gif"),
        ("ABCD1234", -1, "ok[1].gif"),
        ("ABCD1234", True, "ok[1].gif"),
        ("ABCD1234", "0", "ok[1].gif"),
        ("ABCD1234", 0, ""),
    )

    def layout(self, root: Path, *, ie: str) -> Path:
        webcache = root / "Users" / "alice" / "AppData" / "Local" / "Microsoft" / "Windows" / "WebCache" / "WebCacheV01.dat"
        webcache.parent.mkdir(parents=True)
        local = webcache.parent.parent
        outside = root / "examiner-secret.txt"
        outside.write_text("not evidence", encoding="utf-8")
        (root / "outside-dir").mkdir()
        (root / "outside-dir" / "secret.txt").write_text("not evidence", encoding="utf-8")
        if ie == "dir":
            base = local / "INetCache" / "IE"
            base.mkdir(parents=True)
        elif ie == "symlink":
            real = root / "relocated-ie"
            real.mkdir()
            (local / "INetCache").mkdir(parents=True)
            (local / "INetCache" / "IE").symlink_to(real, target_is_directory=True)
            base = real
        elif ie == "loop":
            (local / "INetCache").mkdir(parents=True)
            (local / "INetCache" / "IE").symlink_to(local / "INetCache" / "IE")
            base = None
        else:
            base = None
        if base is not None:
            (base / "ABCD1234").mkdir()
            (base / "ABCD1234" / "ok[1].gif").write_bytes(b"GIF89a")
            (base / "ABCD1234" / "subdir").mkdir()
            (base / "ABCD1234" / "escape[1].txt").symlink_to(outside)
            (base / "ABCD1234" / "inside[1].gif").symlink_to(base / "ABCD1234" / "ok[1].gif")
            (base / "ESCAPE00").symlink_to(root / "outside-dir", target_is_directory=True)
        legacy = local / "Temporary Internet Files" / "Content.IE5" / "LEGACY00"
        legacy.mkdir(parents=True)
        (legacy / "old[1].htm").write_text("<html/>", encoding="utf-8")
        return webcache

    def test_content_row_hash_follows_retargeted_base(self) -> None:
        self.assert_retargeted_content_hashes()

    def assert_retargeted_content_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            database = root / "WebCache" / "WebCacheV01.dat"
            link = root / "INetCache" / "IE"
            link.parent.mkdir()
            row = {"SecureDirectory": 0, "Filename": "sample.bin"}
            for version in ("first", "second"):
                folder = root / version / "ABCD1234"
                folder.mkdir(parents=True)
                (folder / "sample.bin").write_bytes(version.encode())
            _link_cache_directory(link, root / "first")
            bases = content_base_dirs(database)
            for version in ("first", "second"):
                if version == "second":
                    if link.is_symlink():
                        link.unlink()
                    else:
                        link.rmdir()
                    _link_cache_directory(link, root / version)
                *_, fields = map_container_row(
                    database, "browser-cache-entry", "Content", row, secure_dirs="ABCD1234", base_dirs=bases
                )
                self.assertEqual(fields["body_status"], "hashed", version)
                self.assertEqual(fields["body_sha256"], hashlib.sha256(version.encode()).hexdigest(), version)

    def test_content_hash_when_symlink_privilege_is_missing(self) -> None:
        denied = PermissionError("synthetic symlink privilege denial")
        denied.winerror = 1314
        with mock.patch.object(Path, "symlink_to", side_effect=denied):
            if sys.platform == "win32":
                self.assert_retargeted_content_hashes()
            else:
                # WHY: A POSIX directory symlink lets the hash assertions read both sets of target bytes.
                winapi = mock.Mock()
                winapi.CreateJunction.side_effect = lambda target, link: os.symlink(target, link, target_is_directory=True)
                with mock.patch.dict(sys.modules, {"_winapi": winapi}):
                    self.assert_retargeted_content_hashes()
                self.assertEqual(winapi.CreateJunction.call_count, 2)

    def test_resolve_content_file_matches_old(self) -> None:
        for ie in ("dir", "symlink", "loop", "missing"):
            with self.subTest(ie=ie), tempfile.TemporaryDirectory() as temp:
                webcache = self.layout(Path(temp), ie=ie)
                memo = content_base_dirs(webcache)
                for secure_dirs, index, file_name in self.CASES:
                    old = old_resolve_content_file(webcache, secure_dirs, index, file_name)
                    self.assertEqual(dump(resolve_content_file(webcache, secure_dirs, index, file_name)), dump(old), (ie, secure_dirs, index, file_name))
                    self.assertEqual(dump(resolve_content_file(webcache, secure_dirs, index, file_name, base_dirs=memo)), dump(old), (ie, secure_dirs, index, file_name))
                for secure_dirs, index, file_name in (("ABCD1234", 0, "escape[1].txt"), ("ESCAPE00", 0, "secret.txt"), ("ABCD1234", 0, "subdir")):
                    self.assertIsNone(resolve_content_file(webcache, secure_dirs, index, file_name, base_dirs=memo))
                if ie in ("dir", "symlink"):
                    self.assertIsNotNone(resolve_content_file(webcache, "ABCD1234", 0, "ok[1].gif", base_dirs=memo))
                self.assertIsNotNone(resolve_content_file(webcache, "LEGACY00", 0, "old[1].htm", base_dirs=memo))

    def test_map_container_row_and_decode_match_old(self) -> None:
        old_patch = mock.patch.object(browser_webcache, "resolve_content_file", lambda *args, **_kwargs: old_resolve_content_file(*args))
        with tempfile.TemporaryDirectory() as temp:
            webcache = self.layout(Path(temp), ie="dir")
            blob, _expected = sample_webcache()
            webcache.write_bytes(blob)
            cached = webcache.parent.parent / "INetCache" / "IE" / "WXYZ5678" / "logo[1].gif"
            cached.parent.mkdir(parents=True)
            cached.write_bytes(b"GIF89a" + b"\x00" * 28)
            rows = [
                {"Url": "https://a.example/x", "Filename": file_name, "SecureDirectory": index, "FileSize": 6}
                for secure_dirs, index, file_name in self.CASES
            ]
            memo = content_base_dirs(webcache)
            new_rows = [map_container_row(webcache, "browser-cache-entry", "Content", row, secure_dirs="ABCD1234ESCAPE00", base_dirs=memo) for row in rows]
            new_decoded = decode_webcache(webcache)
            with old_patch:
                old_rows = [map_container_row(webcache, "browser-cache-entry", "Content", row, secure_dirs="ABCD1234ESCAPE00") for row in rows]
                old_decoded = decode_webcache(webcache)
            self.assertEqual(dump(new_rows), dump(old_rows))
            self.assertEqual(dump(new_decoded.rows), dump(old_decoded.rows))
            self.assertEqual(dump(new_decoded.summary()), dump(old_decoded.summary()))
            self.assertTrue(any(fields.get("body_sha256") for _t, _ts, _k, fields, *_rest in new_decoded.rows))
            os.unlink(cached)
            self.assertEqual(dump(decode_webcache(webcache).rows), dump(_old_decode(webcache, old_patch)))


def _old_decode(webcache: Path, old_patch: object) -> list[object]:
    with old_patch:  # type: ignore[attr-defined]
        return decode_webcache(webcache).rows


if __name__ == "__main__":
    unittest.main()
