"""Korean messages for rejected analysis options."""

from __future__ import annotations

import re
from collections.abc import Mapping

from pydantic import ValidationError

_DIGIT_HAS_FINAL = {"0": True, "1": True, "2": False, "3": True, "4": False, "5": False, "6": True, "7": True, "8": True, "9": False}
_TRAILING_PARENS = re.compile(r"\s*\([^()]*\)\s*$")


def _has_final_consonant(word: str) -> bool | None:
    """Whether ``word`` (a trailing ``(…)`` is ignored) ends in a 받침; ``None`` when unknown (Latin etc.)."""
    text = _TRAILING_PARENS.sub("", word.strip()) or word.strip()
    text = text.rstrip(" .,:;!?\"'")
    if not text:
        return None
    last = text[-1]
    if "가" <= last <= "힣":
        return (ord(last) - 0xAC00) % 28 != 0
    return _DIGIT_HAS_FINAL.get(last)


def with_josa(word: str, final: str, open_: str) -> str:
    """``word`` + the particle matching its last syllable (``은``/``는``, ``이``/``가``); ``은(는)`` form when unknown."""
    has_final = _has_final_consonant(word)
    if has_final is None:
        return f"{word}{final}({open_})"
    return f"{word}{final if has_final else open_}"


_ERROR_TEMPLATES: dict[str, str] = {
    "missing": "{label} 값이 필요합니다",
    "extra_forbidden": "알 수 없는 옵션입니다: {label}",
    "int_parsing": "{topic} 정수여야 합니다",
    "int_type": "{topic} 정수여야 합니다",
    "int_from_float": "{topic} 정수여야 합니다",
    "bool_parsing": "{topic} true/false 여야 합니다",
    "bool_type": "{topic} true/false 여야 합니다",
    "string_type": "{topic} 문자열이어야 합니다",
    "list_type": "{topic} 목록이어야 합니다",
    "dict_type": "{topic} 객체여야 합니다",
    "model_type": "{topic} 객체여야 합니다",
    "greater_than_equal": "{topic} {ge} 이상이어야 합니다",
    "greater_than": "{topic} {gt}보다 커야 합니다",
    "less_than_equal": "{topic} {le} 이하여야 합니다",
    "less_than": "{topic} {lt}보다 작아야 합니다",
    "too_short": "{label} 항목이 너무 적습니다(최소 {min_length}개)",
    "too_long": "{label} 항목이 너무 많습니다(최대 {max_length}개)",
    "string_too_short": "{subject} 비어 있습니다",
    "string_too_long": "{subject} 너무 깁니다(최대 {max_length}자)",
    "literal_error": "{label} 값은 {expected} 중 하나여야 합니다",
    "enum": "{label} 값은 {expected} 중 하나여야 합니다",
}


_BYTE_BOUND_TEMPLATES: dict[str, tuple[str, str]] = {
    "greater_than_equal": ("ge", "{topic} {mb} 이상이어야 합니다"),
    "greater_than": ("gt", "{topic} {mb}보다 커야 합니다"),
    "less_than_equal": ("le", "{topic} {mb} 이하여야 합니다"),
    "less_than": ("lt", "{topic} {mb}보다 작아야 합니다"),
}
MIB = 1024 * 1024


def _format_mb(value: int) -> str:
    """Bytes -> ``"16,384 MB"`` (non-whole values with two decimals)."""
    if value % MIB == 0:
        return f"{value // MIB:,} MB"
    return f"{value / MIB:,.2f} MB"


def korean_validation_errors(exc: ValidationError, labels: Mapping[str, str]) -> list[dict[str, object]]:
    """Pydantic errors -> ``[{loc, msg, type}]`` with Korean messages for the dialog."""
    errors: list[dict[str, object]] = []
    for error in exc.errors():
        loc = [str(part) for part in error.get("loc", ())]
        key = loc[0] if loc else ""
        label = labels.get(".".join(loc)) or labels.get(key) or ".".join(loc) or "옵션"
        error_type = str(error.get("type") or "")
        context = dict(error.get("ctx") or {})
        template = _ERROR_TEMPLATES.get(error_type)
        particles = {"topic": with_josa(label, "은", "는"), "subject": with_josa(label, "이", "가")}
        if key.endswith("_bytes") and error_type in _BYTE_BOUND_TEMPLATES:
            # The dialog labels byte fields in MB: state the bound in MB too.
            bound = int(context.get(_BYTE_BOUND_TEMPLATES[error_type][0]) or 0)
            if error_type.startswith("greater") and 0 < bound < MIB:
                message = f"{particles['topic']} 0 MB보다 커야 합니다"
            else:
                message = _BYTE_BOUND_TEMPLATES[error_type][1].format(label=label, mb=_format_mb(bound), **particles)
        elif template is not None:
            try:
                extra = {k: v for k, v in context.items() if k not in {"label", "topic", "subject"}}
                message = template.format(label=label, **particles, **extra)
            except (KeyError, IndexError):
                message = f"{label} 값이 올바르지 않습니다"
        elif error_type == "value_error":
            message = str(context.get("error") or error.get("msg") or "").removeprefix("Value error, ")
        else:
            message = f"{label} 값이 올바르지 않습니다"
        errors.append({"loc": ["options", *loc], "msg": message, "type": error_type})
    return errors
