"""The evidence of a run as a report names it: the image or folder the analyst chose, never the extraction folder."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path

from ..artifacts.windows.registry.timezone import TIME_ZONE_KO_LABELS
from .evidence_display import EvidenceDisplay
from .pc_info import ACCOUNT_KIND, REGISTRY_KIND, read_pc_info
from .report_markdown import LINE_BREAK, markdown_code, markdown_text
from .report_run_record import HASH_STATUS_TEXT, UNKNOWN, mapping, rows
from .report_text import SOURCE_KIND_LABELS
from .report_times import time_cell
from .run_summary_file import path_there, recorded_path_here
from .windows_versions import windows_os_name

PC_KINDS = {REGISTRY_KIND: "레지스트리", ACCOUNT_KIND: "계정"}
IMAGE_OUTPUT_NAMES = ("e01", "disk_image", "virtual_disk", "archive_image")
FILESYSTEM_NAMES = {
    "ntfs": "NTFS",
    "exfat": "exFAT",
    "fat": "FAT",
    "fat12": "FAT12",
    "fat16": "FAT16",
    "fat32": "FAT32",
    "ext": "ext",
    "apfs": "APFS",
    "hfs": "HFS+",
    "hfs+": "HFS+",
    "xfs": "XFS",
    "iso9660": "ISO 9660",
    "udf": "UDF",
    "bitlocker": "BitLocker(암호화)",
    "luks": "LUKS(암호화)",
    "refs": "ReFS",
    "btrfs": "Btrfs",
    "lvm": "LVM",
}
# WHY: folder names the shell cannot take apart from the image it names; the digest is of the file named beside it.
_NO_IMAGE_HASH = "폴더 입력이라 이미지 해시가 없습니다."
# WHY: an E01 registered in a case has digests of its media or none; "computed" without one is what earlier versions
# stored when nobody could read the media.
_MEDIA_UNREAD_STATUSES = ("media-not-hashed", "computed", "failed")
_STORED_HASH_NOTE = "이미징 도구가 E01 안에 적어 둔 디스크 내용의 해시입니다. 이미지 파일 자체의 해시와는 다른 값입니다."
_SIZE_UNITS = ("바이트", "KB", "MB", "GB", "TB")


def size_text(size: object) -> str:
    """``6.8 MB (7,086,080바이트)``."""
    if not isinstance(size, int) or isinstance(size, bool):
        return ""
    value, unit = float(size), 0
    while value >= 1024 and unit < len(_SIZE_UNITS) - 1:
        value, unit = value / 1024, unit + 1
    exact = f"{size:,}바이트"
    return exact if not unit else f"{value:,.1f} {_SIZE_UNITS[unit]} ({exact})"


def partition_rows(payload: Mapping[str, object]) -> list[Mapping[str, object]]:
    """The partition table of an image output, whichever of its three places holds it."""
    for value in (
        mapping(payload.get("partition_selection")).get("partition_browser_rows"),
        mapping(payload.get("partition_browser")).get("rows"),
        payload.get("partition_table"),
    ):
        if value:
            return rows(value)
    return []


def image_output(run_summary: Mapping[str, object]) -> Mapping[str, object]:
    """The run's own record of the image it extracted; empty for a folder or when the file is gone."""
    outputs = mapping(run_summary.get("outputs"))
    for name in IMAGE_OUTPUT_NAMES:
        path = outputs.get(name)
        if not path:
            continue
        try:
            payload = json.loads(Path(recorded_path_here(run_summary, str(path))).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(payload, Mapping):
            return payload
    return {}


def integrity_rows(run_summary: Mapping[str, object]) -> list[Mapping[str, object]]:
    """What the run recorded of each image file, under the path it has in the run audit too."""
    integrity = mapping(run_summary.get("source")).get("source_integrity")
    recorded = rows(integrity if isinstance(integrity, list) else [integrity])
    return [{**item, "path": path_there(run_summary, item.get("path"))} for item in recorded]


def source_parts(run_summary: Mapping[str, object], run_audit: Mapping[str, object] | None) -> list[tuple[str, int | None, str]]:
    """``(path, size, SHA-256)`` of every file of the image, from the run summary and the run audit."""
    found: dict[str, tuple[str, int | None, str]] = {}
    provenance = mapping(run_audit.get("provenance")) if run_audit else {}
    inputs = [item for item in rows(provenance.get("input_files")) if item.get("label") == "image-source"]
    recorded_image = mapping(mapping(provenance.get("options")).get("source_image"))
    for item in (*integrity_rows(run_summary), *inputs, *([recorded_image] if recorded_image else [])):
        path = str(item.get("path") or "")
        _path, size, digest = found.get(path.casefold(), (path, None, ""))
        stated = item.get("size")
        found[path.casefold()] = (path, stated if isinstance(stated, int) else size, str(item.get("sha256") or digest))
    return list(found.values())


def _unhashed_segments(image: Mapping[str, object], parts: list[tuple[str, int | None, str]]) -> list[tuple[str, int]]:
    """``(path, size)`` of the segment files of an E01 set that ``parts`` leaves out: a run records only the first."""
    known = {file_name(path).casefold() for path, _size, _digest in parts}
    return [
        (str(row.get("path") or ""), size)
        for row in rows(mapping(image.get("segment_set_profile")).get("segments"))
        if isinstance(size := row.get("size"), int) and file_name(row.get("path")).casefold() not in known
    ]


def file_name(path: object) -> str:
    text = str(path or "").replace("\\", "/").rstrip("/")
    return text.rpartition("/")[2] or text


def evidence_name(run_summary: Mapping[str, object]) -> str:
    source = mapping(run_summary.get("source"))
    return file_name(source.get("source_path") or run_summary.get("root"))


_READ_AS_ZEROS = "(0으로 읽힘)"
_HASHED_PARTS = (
    ("damaged_sector_count", "체크섬이 맞지 않는 컨테이너 섹터"),
    ("acquisition_error_sector_count", "이미지를 만들 때 읽지 못한 섹터"),
)


def hash_damage_note(media: Mapping[str, object]) -> str:
    """What the container could not give back while its content was hashed, for the hash message; empty when nothing."""
    notes = [f"{label} {media[key]:,}개{_READ_AS_ZEROS}" for key, label in _HASHED_PARTS if media.get(key)]
    return f" · {', '.join(notes)}" if notes else ""


def damage_in_hash_message(message: object) -> str:
    """The part of a stored hash message that :func:`hash_damage_note` wrote."""
    note = str(message or "").rpartition(" · ")[2]
    return note if note.endswith(_READ_AS_ZEROS) else ""


def evidence_facts(
    run_summary: Mapping[str, object], run_audit: Mapping[str, object] | None, intake: Mapping[str, object] | None = None
) -> list[tuple[str, str]]:
    """Label and encoded value of each row of the evidence table. ``intake``: the registered evidence of the case."""
    source = mapping(run_summary.get("source"))
    kind = str(source.get("type") or "")
    parts = source_parts(run_summary, run_audit)
    intake = intake or {}
    image = image_output(run_summary)
    others = _unhashed_segments(image, parts)
    size = sum(part[1] for part in parts if part[1] is not None) + sum(size for _path, size in others) or intake.get("size_bytes")
    files = len(parts) + len(others)
    name = evidence_name(run_summary)
    facts = [
        *([("증거 번호", markdown_text(intake["evidence_number"]))] if intake.get("evidence_number") else []),
        ("증거 이름", markdown_code(name) if name else UNKNOWN),
        *([("등록한 이름", markdown_text(intake["display_name"]))] if intake.get("display_name") not in (None, "", name) else []),
        ("종류", markdown_text(SOURCE_KIND_LABELS.get(kind) or kind or UNKNOWN) + (f", 파일 {files}개로 나뉨" if files > 1 else "")),
    ]
    if size_text(size):
        note = f"파일 {files}개를 더한 크기입니다." if files > 1 else ""
        if kind == "e01" and not image:
            note = "이미지 추출 기록을 읽지 못해, 나뉜 이미지라면 첫 파일만의 크기입니다."
        facts.append(("크기", size_text(size) + (LINE_BREAK + note if note else "")))
    if image:
        facts.append(("파티션", _partitions_cell(image)))
    facts += _hash_facts(kind, parts, run_summary, run_audit, intake, others=len(others))
    return [*facts, *_system_facts(run_summary)]


def _partitions_cell(image: Mapping[str, object]) -> str:
    lines = []
    for number, row in enumerate(partition_rows(image), start=1):
        guess = str(row.get("filesystem_guess") or "unknown")
        filesystem = FILESYSTEM_NAMES.get(guess.lower(), "파일시스템 확인 안 됨" if guess == "unknown" else guess)
        used = ", 이 파티션을 분석함" if row.get("selected_for_recovery") else ""
        size = size_text(row.get("size_bytes")) or "크기 기록 없음"
        lines.append(markdown_text(f"파티션 {number}: {filesystem}, {size}, 시작 섹터 {row.get('start_sector', '-')}{used}"))
    report = mapping(image.get("partition_gap_report"))
    lines += [markdown_text(line) for line in report.get("lines") or [] if "빈 영역" not in str(line)]  # type: ignore[union-attr]
    return LINE_BREAK.join(lines) or "파티션 표가 없어 이미지 전체를 한 볼륨으로 읽었습니다."


def _hash_facts(
    kind: str,
    parts: list[tuple[str, int | None, str]],
    run_summary: Mapping[str, object],
    run_audit: Mapping[str, object] | None,
    intake: Mapping[str, object],
    *,
    others: int,
) -> list[tuple[str, str]]:
    if kind in ("folder", "directory") and not parts:
        return [("SHA-256", _NO_IMAGE_HASH), *_inventory_facts(run_audit)]
    recorded = integrity_rows(run_summary)
    audited = rows(mapping(run_audit.get("provenance")).get("input_files")) if run_audit else []
    put_off = {str(item.get("path") or "").casefold(): item["hash_status"] for item in (*recorded, *audited) if item.get("hash_status")}
    facts = []
    for path, _size, digest in parts or [("", None, "")]:
        # WHY: EWF: an E01 has a digest of its file and another of the disk in it, so a digest row names the file.
        named = len(parts) + others > 1 or (kind == "e01" and digest)
        label = "SHA-256" if not named else f"SHA-256 ({markdown_text(file_name(path))})"
        value = markdown_code(digest) if digest else HASH_STATUS_TEXT.get(str(put_off.get(path.casefold())), UNKNOWN)
        if others and digest:
            # WHY: a run hashes the first file of an E01 set only; its digest stood in the report as that of the whole evidence.
            value += f"{LINE_BREAK}이 파일 하나의 값입니다. 나머지 {others}개 파일의 해시는 처리할 때 계산하지 않았습니다."
        facts.append((label, value))
    if kind == "e01":
        facts.append(("이미지에 저장된 취득 해시", _stored_hash_cell(recorded)))
    computed = {name: value for name, value in mapping(intake.get("hashes")).items() if value}
    if expected := intake.get("hash_expected"):
        facts.append(("의뢰 때 받은 해시", markdown_code(expected)))
    if computed:
        label, read = ("디스크 내용의 해시", "디스크 내용을") if kind == "e01" else ("등록 때 계산한 해시", "파일을")
        facts.append((label, f"{_digest_lines(computed)}{LINE_BREAK}사건에 증거를 등록할 때 {read} 끝까지 읽어 계산한 값입니다."))
    elif kind == "e01" and intake.get("hash_status") in _MEDIA_UNREAD_STATUSES:
        # WHY: "failed" also means that the evidence file changed while it was read, so the reason is the recorded one.
        reason = markdown_text(intake.get("hash_message")) if intake.get("hash_status") == "failed" else ""
        reason = reason or "사건에 증거를 등록할 때 이미지에서 디스크 내용을 끝까지 읽지 못했습니다."
        facts.append(("디스크 내용의 해시", f"해시하지 않음. {reason}"))
    status = str(intake.get("hash_status") or "")
    algorithm = str(intake.get("hash_compared_algorithm") or "").upper().replace("SHA", "SHA-").replace("--", "-")
    reference = "이미지에 저장된 취득 해시" if intake.get("hash_reference") == "ewf_embedded" else "의뢰 때 받은 해시"
    # WHY: what an E01 stores is the digest of the disk; without its subject the sentence read as one about the row above it.
    subject = "디스크 내용의 해시가 " if kind == "e01" else ""
    if status == "matched":
        text = f"{subject}{reference}({algorithm})와 일치합니다."
    elif status == "mismatched":
        text = f"{subject}{reference}({algorithm})와 일치하지 않습니다. 증거를 다시 확인해야 합니다."
    elif status == "not-requested" and computed:
        # WHY: provenance: the evidence of a case from another PC was given another place or file after it had been hashed.
        text = f"{markdown_text(intake.get('hash_message') or '')}. 위의 해시는 지금 지정한 파일의 값으로 확인되지 않았습니다."
    elif kind == "e01" and any(digest for _path, _size, digest in parts):
        text = "SHA-256은 분석할 때 이미지 파일을 읽어 계산한 값입니다. 디스크 내용의 해시를 저장된 취득 해시와 비교한 기록은 없습니다."
    elif any(digest for _path, _size, digest in parts):
        text = "분석할 때 이미지 파일을 읽어 계산한 값입니다. 취득 당시 해시와 비교한 기록은 없습니다."
    else:
        text = "계산한 해시가 없어 취득 당시 이미지와 같은지 확인하지 못했습니다."
    if unread := damage_in_hash_message(intake.get("hash_message")):
        text += (
            f"{LINE_BREAK}{markdown_text(unread)}. 등록할 때 디스크 내용을 끝까지 읽으며 센 수입니다. "
            "그 자리의 원래 내용은 알 수 없고, 계산한 해시는 그 자리를 0으로 읽은 값입니다."
        )
    facts.append(("해시 확인", text))
    checked = time_cell(intake.get("hash_checked_at")) if status in ("matched", "mismatched") else ""
    if checked:
        facts.append(("해시 확인 시각", checked))
    return facts if parts else [*facts, *_inventory_facts(run_audit)]


def _stored_hash_cell(recorded: list[Mapping[str, object]]) -> str:
    stored = next((item["stored_acquisition_hashes"] for item in recorded if "stored_acquisition_hashes" in item), None)
    if stored is None:
        return "이 결과의 처리 기록에 없어 확인하지 못했습니다."
    return f"{_digest_lines(mapping(stored))}{LINE_BREAK}{_STORED_HASH_NOTE}" if stored else "이미지에 저장된 값이 없습니다."


def _digest_lines(digests: Mapping[str, object]) -> str:
    return LINE_BREAK.join(f"{markdown_text(name.upper().replace('SHA', 'SHA-'))} {markdown_code(value)}" for name, value in sorted(digests.items()))


def _inventory_facts(run_audit: Mapping[str, object] | None) -> list[tuple[str, str]]:
    inventory = mapping(mapping(run_audit.get("provenance")).get("input_root")) if run_audit else {}
    digest = inventory.get("inventory_sha256")
    if not digest:
        return []
    cut = " 파일이 많아 목록 일부만 넣었습니다." if inventory.get("inventory_truncated") else ""
    note = f"경로·크기·수정 시각 목록의 해시이며 파일 내용의 해시가 아닙니다.{cut}"
    return [("파일 목록 해시", f"{markdown_code(digest)}{LINE_BREAK}{note}")]


def evidence_timezone(run_summary: Mapping[str, object]) -> str:
    recorded = mapping(run_summary.get("disclosures"))
    zone = mapping(mapping(recorded.get("timezone")).get("evidence_timezone"))
    registry = mapping(mapping(recorded.get("registry_context")).get("timezone"))
    recorded_name = str(zone.get("name") or "")
    name = registry.get("time_zone_label_ko") or zone.get("label") or TIME_ZONE_KO_LABELS.get(recorded_name, recorded_name)
    if not name:
        return ""
    offset = str(zone.get("utc_offset") or "")
    if not offset or offset in str(name):
        return str(name)
    return f"{str(name).removesuffix(')')}, UTC{offset})" if str(name).endswith(")") else f"{name} (UTC{offset})"


def _system_facts(run_summary: Mapping[str, object]) -> list[tuple[str, str]]:
    registry = mapping(mapping(run_summary.get("disclosures")).get("registry_context"))
    version = registry.get("os_version")
    if isinstance(version, Mapping):
        product, build = str(version.get("product_name") or ""), str(version.get("current_build") or "")
        # WHY: provenance: runs made before os_name existed hold the registry's ProductName and build only.
        name = str(version.get("os_name") or windows_os_name(product, build))
        stored = f" (레지스트리의 제품 이름: {product})" if product and product != name else ""
        version = " ".join(str(part) for part in (name, version.get("display_version"), build) if part) + stored
    zone = evidence_timezone(run_summary)
    facts = [
        ("컴퓨터 이름", markdown_text(registry.get("computer_name") or "")),
        ("운영체제", markdown_text(version or "")),
        ("마지막 종료", time_cell(registry.get("last_shutdown_at"))),
        ("증거의 시간대", markdown_text(zone) if zone else "증거에서 확인되지 않음"),
    ]
    return [(label, value) for label, value in (*facts, *_pc_facts(run_summary)) if value]


def _pc_facts(run_summary: Mapping[str, object]) -> list[tuple[str, str]]:
    """What the registry context leaves out: the install date, the users, and records that differ from the ones above."""
    outputs = mapping(run_summary.get("outputs"))
    paths = {kind: recorded_path_here(run_summary, str(outputs[name])) for kind in PC_KINDS if outputs.get(name := f"artifacts_{kind}")}
    info = read_pc_info(paths)
    windows, several = info.windows, len(info.windows) > 1
    display = EvidenceDisplay.for_run(run_summary)
    registry = mapping(mapping(run_summary.get("disclosures")).get("registry_context"))
    shown_name = markdown_text(registry.get("computer_name") or "").casefold()
    facts: list[tuple[str, str]] = []
    for number, found in enumerate(windows, start=1):
        where = f"{number}번째 Windows의 " if several else ""
        values = {fact["id"]: fact for fact in rows(found["facts"])}
        if several:
            facts.append((f"{number}번째 Windows의 위치", markdown_text(display.show(str(found["root"])))))
        dates = [value for value in rows(values["install_date"]["values"]) if not value["backup_only"]]
        note = str(values["install_date"]["note"])
        facts.append((f"{where}Windows 설치일", LINE_BREAK.join([*(time_cell(date["text"]) for date in dates), *([note] if dates and note else [])])))
        for name in ("computer_name", "os", "time_zone"):
            texts = [markdown_text(value["text"]) for value in rows(values[name]["values"]) if not value["backup_only"]]
            if name == "computer_name" and not several and len(texts) == 1 and shown_name and texts[0].casefold() != shown_name:
                facts.append(("컴퓨터 이름(줄이지 않은 것)", texts[0]))
            elif len(texts) > (not several):
                facts.append((f"{where}{values[name]['label']}(기록마다 다름)" if len(texts) > 1 else f"{where}{values[name]['label']}", ", ".join(texts)))
        # WHY: evidence: a built-in account that was never used says nothing of the people at the PC.
        users = [user for user in rows(found["users"]) if not user["builtin"] or user["last_logon_at"]]
        facts.append((f"{where}사용자 계정", LINE_BREAK.join(map(_user_line, users))))
    missing = {
        "처리 결과 파일을 끝까지 읽지 못함": info.unread,
        "이 처리에서 모으지 않음": [kind for kind in PC_KINDS if kind not in paths],
        "결과에 이 정보가 없음(예전 버전으로 처리했거나 원본을 읽지 못한 경우일 수 있음)": info.silent,
    }
    limits = [f"{', '.join(PC_KINDS[kind] for kind in kinds)}: {why}" for why, kinds in missing.items() if kinds]
    # WHY: evidence: without these records an install date or a user that is not listed is not known, rather than absent.
    if limits and paths:
        facts.append(("설치일과 사용자의 한계", LINE_BREAK.join(limits)))
    return facts


def _user_line(user: Mapping[str, object]) -> str:
    known = rows(user["names"]) or rows(user["folders"]) or [{"text": user["sid"], "backup_only": False}]
    names = " / ".join(markdown_text(value["text"]) for value in [value for value in known if not value["backup_only"]] or known)
    said = [
        str(user["note"]),
        f"마지막 로그온 {time_cell(user['last_logon_at'])}" if user["last_logon_at"] else "",
        "관리자" if user["admin"] else "",
        "사용 안 함" if user["disabled"] else "",
    ]
    said = [part for part in said if part]
    return f"{names} ({', '.join(said)})" if said else names
