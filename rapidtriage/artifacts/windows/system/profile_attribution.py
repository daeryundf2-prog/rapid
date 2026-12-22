"""Windows user profile and SID attribution from evidence paths and profile files."""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

from ....core.audit import compute_sha256
from ..._walk import sorted_evidence_files


class ProfileAttributions:
    """:func:`windows_user_profile_attribution` for many files; the SIDs of a profile are looked up once."""

    def __init__(self, root: Path) -> None:
        self._root = root
        self._profiles: dict[Path, dict[str, object]] = {}

    def of(self, path: Path) -> dict[str, object]:
        resolved = path.resolve()
        for profile, attribution in self._profiles.items():
            if profile in resolved.parents:
                return {**attribution, "relative_path": str(resolved.relative_to(profile))}
        attribution = windows_user_profile_attribution(path, root=self._root)
        if attribution["profile_name"] and attribution["relative_path"]:
            self._profiles[Path(str(attribution["profile_root"])).resolve()] = attribution
        return attribution


def windows_user_profile_attribution(path: Path, *, root: Path | None = None) -> dict[str, object]:
    resolved_path = path.resolve()
    if root is not None:
        try:
            parts = list(resolved_path.relative_to(root.resolve()).parts)
        except ValueError:
            parts = []
    else:
        parts = list(resolved_path.parts)
    lowered = [part.lower() for part in parts]
    for index, part in enumerate(lowered):
        if part == "users" and index + 1 < len(parts):
            user_name = parts[index + 1]
            relative_parts = parts[index + 2 :]
            sid_candidates = profile_sid_candidates(root, user_name, resolved_path) if root else []
            profile_root = root / Path(*parts[: index + 2]) if root is not None else Path(*parts[: index + 2])
            return {
                "profile_name": user_name,
                "profile_root": str(profile_root),
                "relative_path": str(Path(*relative_parts)) if relative_parts else "",
                "attribution_basis": "path-under-users-profile",
                "sid_candidates": sid_candidates,
                "sid": sid_candidates[0]["sid"] if sid_candidates else "",
                "sid_correlation_status": "profilelist-match" if sid_candidates else "profilelist-not-found",
                "confidence": "high" if sid_candidates else "medium",
                "validation_required": True,
            }
    return {
        "profile_name": "",
        "profile_root": "",
        "relative_path": str(path),
        "attribution_basis": "not-under-users-profile",
        "sid_candidates": [],
        "sid": "",
        "sid_correlation_status": "not-applicable",
        "confidence": "low",
        "validation_required": True,
    }


def profile_sid_candidates(
    root: Path | None, profile_name: str, path: Path, *, max_files: int = 80, max_bytes: int = 2 * 1024 * 1024
) -> list[dict[str, object]]:
    """SIDs that the ProfileList of the installation ``path`` belongs to gives to the profile folder."""
    from ..registry import earlier_installation_folder, is_earlier_windows_path

    if root is None or not profile_name:
        return []
    # WHY: evidence attribution: the folder name must end here: "kim" is neither the profile "kim2" nor "kim lee".
    profile_token = rf"\\{{1,2}}users\\{{1,2}}{re.escape(profile_name.lower())}" + r'(?=["\\\x00]|\s*$)'
    root = root.resolve()
    installation = earlier_installation_folder(path, root)
    sources = [
        source
        for source in map(Path.resolve, filter(may_hold_profile_list, sorted_evidence_files(root)))
        if earlier_installation_folder(source, root) == installation
    ]
    sid_candidates: list[dict[str, object]] = []
    scanned = 0
    for candidate in sorted(sources, key=lambda item: is_earlier_windows_path(item, root)):
        if scanned >= max_files:
            break
        lowered_name = candidate.name.lower()
        profiles = software_hive_profiles(candidate) if lowered_name in {"software", "software.dat"} else ()
        if profiles:
            scanned += 1
            folder = f"\\users\\{profile_name.casefold()}"
            sid_candidates.extend(dict(item) for image, item in profiles if image.endswith(folder))
            continue
        try:
            if candidate.stat().st_size > max_bytes:
                continue
        except OSError:
            continue
        scanned += 1
        if lowered_name in {"software", "software.dat"}:
            sid_candidates.extend(profile_sid_candidates_from_native_blob(candidate, profile_token))
        else:
            try:
                text = candidate.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            sid_candidates.extend(profile_sid_candidates_from_text(text, candidate, profile_token))
    deduped: dict[str, dict[str, object]] = {}
    for item in sid_candidates:
        sid = str(item.get("sid") or "")
        if sid and sid not in deduped:
            deduped[sid] = item
    return list(deduped.values())[:10]


def may_hold_profile_list(path: Path) -> bool:
    lowered_name = path.name.lower()
    lowered_path = str(path).lower()
    return (lowered_name.endswith((".reg", ".txt", ".log")) or lowered_name in {"software", "software.dat"}) and any(
        token in lowered_path for token in ("software", "profilelist", "registry", "system32/config")
    )


def software_hive_profiles(path: Path) -> tuple[tuple[str, dict[str, object]], ...]:
    """``(case-folded profile folder, SID candidate)`` of every ProfileList key; empty for an unreadable hive."""
    try:
        stat_result = path.stat()
    except OSError:
        return ()
    return _hive_profiles(str(path.resolve()), stat_result.st_size, stat_result.st_mtime_ns)


@lru_cache(maxsize=8)
def _hive_profiles(path: str, _size: int, _mtime_ns: int) -> tuple[tuple[str, dict[str, object]], ...]:
    from ..registry import NativeRegistryHive

    hive = NativeRegistryHive.open(Path(path))
    if hive is None:
        return ()
    try:
        profile_list = hive.open_key(r"Microsoft\Windows NT\CurrentVersion\ProfileList")
        profiles = []
        for key in hive.subkeys(profile_list) if profile_list is not None else []:
            image = hive.values_dict(key).get("ProfileImagePath")
            if isinstance(image, str) and re.fullmatch(r"S-1-\d+(?:-\d+)+", str(key.name), re.IGNORECASE):
                profiles.append((image.replace("/", "\\").rstrip("\\").casefold(), str(key.name), 4096 + int(key.offset)))
    finally:
        hive.close()
    source_sha256 = compute_sha256(Path(path)) if profiles else ""
    return tuple(
        (
            image,
            {
                "sid": sid,
                "source_path": path,
                "line_number": None,
                "source_sha256": source_sha256,
                "basis": "profilelist-profileimagepath-native-hive",
                "key_cell_offset": offset,
                "validation_required": True,
            },
        )
        for image, sid, offset in profiles
    )


def profile_sid_candidates_from_text(text: str, source_path: Path, profile_token: str) -> list[dict[str, object]]:
    candidates: list[dict[str, object]] = []
    current_sid = ""
    for line_number, line in enumerate(text.splitlines(), start=1):
        sid_match = re.search(r"ProfileList\\(?P<sid>S-\d-\d+(?:-\d+){1,14})", line, flags=re.IGNORECASE)
        if sid_match:
            current_sid = sid_match.group("sid")
        if "profileimagepath" not in line.lower():
            continue
        normalized_line = line.lower().replace("/", "\\")
        if not current_sid or not re.search(profile_token, normalized_line):
            continue
        candidates.append(
            {
                "sid": current_sid,
                "source_path": str(source_path.resolve()),
                "line_number": line_number,
                "source_sha256": compute_sha256(source_path),
                "basis": "profilelist-profileimagepath-reg-export",
                "validation_required": True,
            }
        )
    return candidates


def profile_sid_candidates_from_native_blob(source_path: Path, profile_token: str) -> list[dict[str, object]]:
    try:
        blob = source_path.read_bytes()
    except OSError:
        return []
    candidates: list[dict[str, object]] = []
    for encoding, text in (
        ("utf-16le", blob.decode("utf-16le", errors="ignore")),
        ("latin1", blob.decode("latin1", errors="ignore")),
    ):
        normalized_text = text.replace("\x00", "\n")
        found = re.search(profile_token, text.lower())
        profile_fragment = found[0] if found else ""
        for candidate in profile_sid_candidates_from_text(normalized_text, source_path, profile_token):
            candidate["basis"] = "profilelist-profileimagepath-native-string-scan"
            candidate["encoding"] = encoding
            annotate_native_profile_candidate_offsets(
                candidate,
                original_text=text,
                encoding=encoding,
                profile_fragment=profile_fragment,
            )
            candidates.append(candidate)
        compact_text = re.sub(r"[^\S\x00]+", " ", re.sub(r"\s*\n\s*", "\x00", normalized_text))
        for match in re.finditer(
            r"ProfileList\\(?P<sid>S-\d-\d+(?:-\d+){1,14})(?:(?!ProfileList\\).){0,400}?"
            r"ProfileImagePath(?:(?!ProfileList\\).){0,400}?"
            + profile_token,
            compact_text,
            flags=re.IGNORECASE,
        ):
            candidate = {
                "sid": match.group("sid"),
                "source_path": str(source_path.resolve()),
                "line_number": None,
                "source_sha256": compute_sha256(source_path),
                "basis": "profilelist-profileimagepath-native-string-scan",
                "encoding": encoding,
                "validation_required": True,
            }
            annotate_native_profile_candidate_offsets(
                candidate,
                original_text=text,
                encoding=encoding,
                profile_fragment=profile_fragment,
            )
            candidates.append(candidate)
    return candidates


def annotate_native_profile_candidate_offsets(
    candidate: dict[str, object],
    *,
    original_text: str,
    encoding: str,
    profile_fragment: str,
) -> None:
    sid = str(candidate.get("sid") or "")
    candidate["sid_byte_offset"] = decoded_text_byte_offset(original_text, sid, encoding)
    candidate["profile_path_byte_offset"] = decoded_text_byte_offset(original_text, profile_fragment, encoding)
    candidate["offset_basis"] = "decoded-native-hive-string-offset"


def decoded_text_byte_offset(text: str, needle: str, encoding: str) -> int | None:
    if not needle:
        return None
    index = text.lower().find(needle.lower())
    if index < 0:
        return None
    if encoding == "utf-16le":
        return index * 2
    if encoding == "latin1":
        return index
    return None
