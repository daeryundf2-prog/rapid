"""Office Backstage navigation cache JSON."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import guarded_records
from ..._walk import iter_evidence_paths
from ..common import iter_windows_user_homes
from .values import (
    APPDATA_LOCAL,
    MAX_JSON_BYTES,
    base_details,
    file_size,
    make_record,
    read_text,
)

MAX_JSON_ITEMS = 5_000
MAX_JSON_DEPTH = 32

BACKSTAGE_NAME_KEYS = ("displayname", "name", "title", "filename", "label")
BACKSTAGE_LOCATION_KEYS = ("url", "fullpath", "path", "fileurl", "weburl", "resourceurl", "location", "uri", "docurl")
BACKSTAGE_MODIFIED_BY_KEYS = ("lastmodifiedby", "modifiedby", "editor", "author", "lastmodifiedbyname")



def collect_office_backstage(root: Path, provider: str) -> Iterable[ArtifactRecord]:
    for home in iter_windows_user_homes(root):
        yield from guarded_records(provider, home, _home_backstage(home, provider))


def _home_backstage(home: Path, provider: str) -> Iterable[ArtifactRecord]:
    office = home.joinpath(*APPDATA_LOCAL, "Microsoft", "Office")
    if office.is_dir():
        for version in sorted(office.iterdir(), key=lambda item: item.name):
            cache = version / "BackstageInAppNavCache"
            if not cache.is_dir():
                continue
            files = sorted((item for item in iter_evidence_paths(cache, "*.json") if item.is_file()), key=lambda item: str(item).lower())
            for path in files:
                yield from parse_backstage_json(path, provider, user=home.name, office_version=version.name)


def _first(mapping: Mapping[str, object], keys: tuple[str, ...]) -> str:
    folded = {str(key).casefold(): value for key, value in mapping.items()}
    for key in keys:
        value = folded.get(key)
        if isinstance(value, (str, int, float)) and not isinstance(value, bool) and str(value).strip():
            return str(value).strip()
    return ""


def _item_time(mapping: Mapping[str, object], words: tuple[str, ...]) -> str:
    """ISO text of the first field whose name holds one of ``words``."""
    for key, value in mapping.items():
        lowered = str(key).casefold()
        if isinstance(value, str) and any(word in lowered for word in words) and "by" not in lowered:
            if re.match(r"^\d{4}-\d{2}-\d{2}", value.strip()):
                return value.strip()
    return ""


def iter_backstage_items(document: object) -> Iterator[tuple[str, Mapping[str, object]]]:
    """``(json path, object)`` of every object carrying a URL/path field (bounded depth and count)."""
    stack: list[tuple[object, str, int]] = [(document, "$", 0)]
    emitted = 0
    while stack and emitted < MAX_JSON_ITEMS:
        node, where, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            continue
        if isinstance(node, Mapping):
            if _first(node, BACKSTAGE_LOCATION_KEYS):
                emitted += 1
                yield where, node
            for key, value in reversed(list(node.items())):
                if isinstance(value, (Mapping, list)):
                    stack.append((value, f"{where}.{key}", depth + 1))
        elif isinstance(node, list):
            for index in range(len(node) - 1, -1, -1):
                if isinstance(node[index], (Mapping, list)):
                    stack.append((node[index], f"{where}[{index}]", depth + 1))


def parse_backstage_json(path: Path, provider: str, *, user: str, office_version: str) -> Iterable[ArtifactRecord]:
    size = file_size(path) or 0
    details_base = base_details(path, source_format="office-backstage-json")
    try:
        if size > MAX_JSON_BYTES:
            raise ValueError(f"file is larger than the {MAX_JSON_BYTES} byte limit ({size} bytes)")
        document = json.loads(read_text(path, MAX_JSON_BYTES))
    except (ValueError, RecursionError) as exc:
        details = dict(details_base)
        details.update(
            {
                "user": user,
                "office_version": office_version,
                "cache_file": path.name,
                "parse_status": "error",
                "parse_error": f"{type(exc).__name__}: {exc}"[:200],
                "label": "Office Backstage 캐시(해석 오류)",
            }
        )
        yield make_record(provider, "office-backstage-item", path, details)
        return
    for where, item in iter_backstage_items(document):
        location = _first(item, BACKSTAGE_LOCATION_KEYS)
        modified = _item_time(item, ("modified",))
        used = _item_time(item, ("lastaccess", "lastused"))
        kind = "url" if location.lower().startswith(("http://", "https://")) else "local-path"
        details = dict(details_base)
        details.update(
            {
                "user": user,
                "office_version": office_version,
                "cache_file": path.name,
                "cache_folder": path.parent.name,
                "json_path": where[:300],
                "item_name": _first(item, BACKSTAGE_NAME_KEYS)[:500],
                "location": location[:2000],
                "url": location[:2000] if kind == "url" else "",
                "local_path": location[:2000] if kind != "url" else "",
                "location_kind": kind,
                "location_kind_label": "웹 주소(SharePoint/OneDrive 등)" if kind == "url" else "로컬·네트워크 경로",
                "host": re.sub(r"^https?://([^/]+).*$", r"\1", location) if kind == "url" else "",
                "modified_at": modified,
                "modified_by": _first(item, BACKSTAGE_MODIFIED_BY_KEYS)[:200],
                "last_used_at": used,
                "timestamp": modified or used,
                "timestamp_kind": "modified" if modified else "last-used" if used else "",
                "field_extraction": "heuristic-keys",
                "label": "Office Backstage 항목",
                "evidence_note": "Office 열기/저장 화면(Backstage)이 캐시한 폴더·파일 목록입니다. 필드 이름은 버전마다 다를 수 있어 키 이름으로 찾습니다.",
                "raw_preview": f"{_first(item, BACKSTAGE_NAME_KEYS)} {location}"[:500],
            }
        )
        yield make_record(provider, "office-backstage-item", path, details)
