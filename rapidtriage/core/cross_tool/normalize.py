"""Value normalization shared by the field comparisons."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence

from .field_aliases import REGISTRY_PATH_PREFIX_ALIASES


def first_value(row: Mapping[str, object], fields: Iterable[str]) -> object | None:
    for field in fields:
        value = value_for_key(row, field)
        if value is not None and str(value).strip():
            return value
    return None


def registry_path_value(row: Mapping[str, object], aliases: Iterable[str]) -> str:
    raw = first_value(row, aliases)
    if raw is None:
        return ""
    return normalize_registry_path(str(raw))


def normalize_registry_path(value: str) -> str:
    text = str(value or "").strip().replace("\\", "/").strip("/")
    if not text:
        return ""
    lowered = re.sub(r"/+", "/", text.lower())
    if "/" not in lowered and "\\" not in str(value):
        return ""
    parts = [part for part in lowered.split("/") if part]
    if not parts:
        return ""
    root = REGISTRY_PATH_PREFIX_ALIASES.get(parts[0], parts[0])
    if root not in {"hkcu", "hklm", "hkcr", "hku", "hkcc"}:
        if not parts[0].startswith("hkey_"):
            return ""
    return "/".join([root, *parts[1:]])


def normalize_registry_numeric_string(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        return str(int(text, 0))
    except ValueError:
        return text.lower()


def normalized_fields_by_alias(
    row: Mapping[str, object],
    aliases_by_field: Mapping[str, Sequence[str]],
    *,
    actor_fields: set[str] | None = None,
    hash_fields: set[str] | None = None,
    path_fields: set[str] | None = None,
    int_fields: set[str] | None = None,
    email_message_id_fields: set[str] | None = None,
) -> dict[str, str]:
    actor_fields = actor_fields or set()
    hash_fields = hash_fields or set()
    path_fields = path_fields or set()
    int_fields = int_fields or set()
    email_message_id_fields = email_message_id_fields or set()
    fields: dict[str, str] = {}
    for canonical, aliases in aliases_by_field.items():
        if canonical in actor_fields:
            value = normalize_mobile_actor(first_value(row, aliases))
        elif canonical in hash_fields:
            value = normalize_hash_value(first_value(row, aliases))
        elif canonical in path_fields:
            value = ntfs_path_value(row, aliases)
        elif canonical in int_fields:
            value = ntfs_int_value(row, aliases)
        elif canonical in email_message_id_fields:
            value = normalize_email_message_id(first_value(row, aliases))
        else:
            raw = first_value(row, aliases)
            value = normalize_field_value(raw) if raw is not None and str(raw).strip() else ""
        if value:
            fields[canonical] = value
    return fields


def normalize_mobile_identifier(value: object) -> str:
    if value is None:
        return ""
    text = normalize_field_value(value)
    return re.sub(r"\s+", " ", text).strip()


def normalize_mobile_phone(value: object) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    if text.startswith("+"):
        return "+" + re.sub(r"\D+", "", text[1:])
    return re.sub(r"\D+", "", text)


def normalize_mobile_actor(value: object) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    text = re.sub(r"^tel:|(?<=\d)@(?:s\.whatsapp\.net|c\.us)$", "", text, flags=re.IGNORECASE)
    digits = re.sub(r"\D+", "", text)
    if text.startswith("+") or (len(digits) >= 7 and not any(char.isalpha() for char in text)):
        return normalize_mobile_phone(text)
    return normalize_mobile_identifier(text)


def normalize_email_message_id(value: object) -> str:
    return normalize_mobile_identifier(value).strip("<>")


def normalize_sid(value: object) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    return re.sub(r"[^a-z0-9-]+", "", text.lower())


def normalize_windows_identity(value: object) -> str:
    if value is None:
        return ""
    text = normalize_field_value(value)
    return re.sub(r"\s+", " ", text).strip()


def normalize_guidish(value: object) -> str:
    if value is None:
        return ""
    text = normalize_field_value(value)
    return re.sub(r"[^a-f0-9-]+", "", text)


def normalize_boolish(value: object) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    text = normalize_field_value(value)
    if text in {"1", "true", "yes", "y", "admin", "administrator", "enabled"}:
        return "true"
    if text in {"0", "false", "no", "n", "standard", "disabled"}:
        return "false"
    return text


def normalize_ese_identifier(value: object) -> str:
    if value is None:
        return ""
    text = normalize_field_value(value)
    return re.sub(r"[^a-z0-9_.:-]+", "-", text).strip("-")


def ntfs_int_value(row: Mapping[str, object], aliases: Iterable[str]) -> str:
    raw = first_value(row, aliases)
    if raw is None:
        return ""
    return normalize_registry_numeric_string(str(raw))


def ntfs_path_value(row: Mapping[str, object], aliases: Iterable[str]) -> str:
    raw = first_value(row, aliases)
    if raw is None:
        return ""
    return normalize_ntfs_path(str(raw))


def mft_path_value(row: Mapping[str, object], aliases: Iterable[str]) -> str:
    """Path of an MFT row; MFTECmd writes the name and its ``ParentPath`` (``.`` is the volume root) in two columns."""
    path = ntfs_path_value(row, aliases)
    parent = ntfs_path_value(row, ("ParentPath",))
    if parent and path and path == ntfs_path_value(row, ("FileName",)):
        path = f"{parent}/{path}"
    return path[1:] if path.startswith("./") else path


def normalize_ntfs_path(value: str) -> str:
    text = str(value or "").strip().replace("\\", "/")
    if not text:
        return ""
    text = re.sub(r"/+", "/", text).rstrip("/")
    return text.lower()


def normalize_ntfs_file_name(value: object) -> str:
    if value is None:
        return ""
    text = normalize_ntfs_path(str(value))
    if "/" in text:
        return text.rsplit("/", 1)[-1]
    return text


def normalize_ntfs_deleted(value: object) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    text = normalize_field_value(value)
    if text in {"1", "true", "yes", "y", "deleted"}:
        return "true"
    if text in {"0", "false", "no", "n", "active", "allocated", "inuse", "in use"}:
        return "false"
    return text


def normalize_ntfs_deleted_from_in_use(value: object) -> str:
    """Deleted state of an "in use"/"allocated" column: yes/no is inverted, a word that names the state is kept."""
    answer = normalize_field_value(value)
    if answer in {"1", "true", "yes", "y"}:
        return "false"
    if answer in {"0", "false", "no", "n"}:
        return "true"
    return normalize_ntfs_deleted(value)


def normalize_ntfs_list(value: object) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, str):
        parts = [part.strip() for part in re.split(r"[,;|]", value) if part.strip()]
    elif isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        parts = [str(item).strip() for item in value if str(item).strip()]
    else:
        parts = [str(value).strip()]
    return "|".join(sorted({normalize_field_value(part) for part in parts if part}))


def normalize_hash_value(value: object) -> str:
    if value in (None, ""):
        return ""
    return str(value).strip().lower()


def value_for_key(row: Mapping[str, object], wanted: str) -> object | None:
    """The filled column ``wanted``, else the least nested filled ``*.wanted`` column, else the first blank one."""
    wanted_lower = wanted.lower()
    dotted_suffix = f".{wanted_lower}"
    found: object | None = None
    found_rank: tuple[bool, int] | None = None
    for key, value in row.items():
        key_lower = key.lower()
        if key_lower == wanted_lower or key_lower.endswith(dotted_suffix):
            rank = (value is None or not str(value).strip(), key_lower.count("."))
            if rank == (False, 0):
                return value
            if found_rank is None or rank < found_rank:
                found, found_rank = value, rank
    return found


def normalize_key(value: object) -> str:
    return str(value).strip().replace("\\", "/").lower()


def normalize_field_value(value: object) -> str:
    text = str(value).strip()
    if text.endswith(".0") and text[:-2].isdigit():
        text = text[:-2]
    return text.replace("\\", "/").lower()
