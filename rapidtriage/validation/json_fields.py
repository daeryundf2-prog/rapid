from __future__ import annotations

from rapidtriage.validation.known_answer_types import JsonObject, JsonValue


def object_field(document: JsonObject, field: str) -> JsonObject:
    value: JsonValue | None = document.get(field)
    return value if isinstance(value, dict) else {}


def list_field(document: JsonObject, field: str) -> list[JsonValue]:
    value: JsonValue | None = document.get(field)
    return value if isinstance(value, list) else []


def int_field(document: JsonObject, field: str) -> int:
    return int_or_none(document, field) or 0


def string_or_none(document: JsonObject, field: str) -> str | None:
    value: JsonValue | None = document.get(field)
    return value if isinstance(value, str) else None


def int_or_none(document: JsonObject, field: str) -> int | None:
    """The field as an integer; ``100.0`` is one, as JSON Schema defines "integer" (Validation 6.1.1)."""
    value: JsonValue | None = document.get(field)
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return value if isinstance(value, int) and not isinstance(value, bool) else None
