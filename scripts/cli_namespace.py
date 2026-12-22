"""Typed reads of an argparse namespace."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import cast


def namespace_str(namespace: argparse.Namespace, field: str) -> str:
    value = cast(object, getattr(namespace, field))
    if not isinstance(value, str):
        raise TypeError(f"{field} must be a string")
    return value


def namespace_bool(namespace: argparse.Namespace, field: str) -> bool:
    value = cast(object, getattr(namespace, field))
    if not isinstance(value, bool):
        raise TypeError(f"{field} must be a boolean")
    return value


def optional_path(namespace: argparse.Namespace, field: str) -> Path | None:
    value = cast(object, getattr(namespace, field))
    if value is None:
        return None
    if not isinstance(value, str):
        raise TypeError(f"{field} must be a string")
    return Path(value)
