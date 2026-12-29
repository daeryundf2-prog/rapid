"""Zone.Identifier (Mark of the Web) streams."""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path

from ....core.files.recorded_times import file_modified
from ....core.models import ArtifactRecord
from ..._walk import iter_evidence_paths
from .constants import PROVIDER_NAME
from .values import decode_text_auto, preview_text, source_details

ZONE_IDENTIFIER_PATTERN = re.compile(r"(?i)(?P<target>.+)(?::Zone\.Identifier|\.Zone\.Identifier)$")
ZONE_EXPORT_SUFFIX = re.compile(r"(?i)(?:%3A|[\uf022_-])?Zone\.Identifier$")
#: ZoneId 숫자의 뜻(URLZONE_*). 숫자만 보여주면 3 이 인터넷이라는 걸 외우게 된다.
ZONE_ID_NAMES_KO = {
    "0": "로컬 컴퓨터",
    "1": "로컬 인트라넷",
    "2": "신뢰할 수 있는 사이트",
    "3": "인터넷",
    "4": "제한된 사이트",
}


def zone_host_file_path(path: Path) -> str:
    """Zone.Identifier 스트림이 붙어 있는 원본 파일의 경로."""
    text = str(path.resolve())
    for suffix in (":Zone.Identifier", ".Zone.Identifier"):
        lowered = text.lower()
        if lowered.endswith(suffix.lower()):
            return text[: -len(suffix)]
    return text


def zone_fields_from_text(text: str) -> dict[str, str]:
    canonical = {name.casefold(): name for name in ("ZoneId", "HostUrl", "ReferrerUrl", "LastWriterPackageFamilyName", "AppZoneId")}
    fields = {}
    lines = text.lstrip("\ufeff").splitlines()
    active = not any(line.lstrip().startswith("[") for line in lines)
    for raw in lines:
        line = raw.strip(" \t\0")
        if line.startswith("["):
            active = line.casefold() == "[zonetransfer]"
        elif active and "=" in line and not line.startswith((";", "#")):
            key, value = line.split("=", 1)
            key = key.strip()
            if key:
                fields[canonical.get(key.casefold(), key)] = value.strip(" \t\0")
    return fields


def collect_zone_identifier_ads(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted(iter_evidence_paths(root, "*Zone.Identifier"), key=lambda item: str(item).lower()):
        if not path.is_file():
            continue
        match = ZONE_IDENTIFIER_PATTERN.match(path.name)
        text = decode_text_auto(path.read_bytes())
        if not match and "[zonetransfer]" not in text.casefold():
            continue
        # WHY: The exported stream format may encode the colon as %3A, U+F022, an underscore or an empty separator.
        target_name = match.group("target") if match else ZONE_EXPORT_SUFFIX.sub("", path.name) or path.name
        fields = zone_fields_from_text(text)
        stat_result = path.stat()
        zone_id = fields.get("ZoneId", "")
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="zone-identifier",
            path=str(path.resolve()),
            supported=True,
            details={
                **source_details(path, "ini-ads-export"),
                "target_name": target_name,
                # 대상 파일의 전체 경로: ":Zone.Identifier" 를 떼면 원본 파일이다. 계열이
                # host_file_path 를 기본 열로 두는데 백엔드가 내지 않아 공백이었다.
                "host_file_path": zone_host_file_path(path),
                "stream_name": path.name.split(":", 1)[1] if ":" in path.name else "Zone.Identifier",
                "zone_id": zone_id,
                # 숫자만으로는 읽히지 않는다. 3 이 인터넷이라는 걸 외우게 하지 않는다.
                "zone_name": ZONE_ID_NAMES_KO.get(zone_id, ""),
                "referrer_url": fields.get("ReferrerUrl", ""),
                "host_url": fields.get("HostUrl", ""),
                "last_writer_package_family_name": fields.get("LastWriterPackageFamilyName", ""),
                "fields": fields,
                **file_modified(path, stat_result).fields("modified_at"),
                "raw_preview": preview_text(path),
            },
        )
