"""Append-only local telemetry log: ``<app_data>/telemetry/events-YYYYMMDD.jsonl``.

Nothing here opens a network connection; the log only leaves the machine when
the user runs ``rapidtriage telemetry export`` and hands the bundle over.

Recording happens only in a process started through the product entry points
(``rapidtriage`` / ``rapidtriage-web`` call :func:`activate_for_process`), so
library use and test suites never write events. ``RAPIDTRIAGE_TELEMETRY=off``
or ``rapidtriage telemetry disable`` turns recording off entirely.

Ids are never written raw: case, run, tag and analysis ids become
``HMAC-SHA256(salt, kind:id)`` prefixes with a 32-byte salt that stays in
``salt.bin`` (excluded from exports), so ids cannot be joined across installs.
"""

from __future__ import annotations

import contextvars
import datetime as dt
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sys
import threading
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path

from ... import __version__
from ..doctor import default_app_data_dir
from .schema import (
    EVENTS,
    FORBIDDEN_NAME_WORDS,
    SCHEMA_VERSION,
    VERSION,
    clean_props,
    clean_value,
    latency_bucket,
)

LOGGER = logging.getLogger(__name__)

DISABLE_ENV = "RAPIDTRIAGE_TELEMETRY"
DIR_ENV = "RAPIDTRIAGE_TELEMETRY_DIR"
ACTIVE_ENV = "RAPIDTRIAGE_TELEMETRY_ACTIVE"
SETTINGS_FILE = "settings.json"
SALT_FILE = "salt.bin"
EVENT_FILE_GLOB = "events-*.jsonl"
_OFF_VALUES = frozenset({"0", "off", "false", "no", "disabled"})
_SESSION_ID = re.compile(r"[A-Za-z0-9\-]{8,64}")
_HID = re.compile(r"[0-9a-f]{16}")
_EVENT_TIME = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:?[0-5]\d)", re.ASCII)
_PATH_LIKE = re.compile(r"[\\/]|^[A-Za-z]:|^~")

#: ``X-RapidTriage-Session`` of the API request being served (set by the app middleware).
SESSION_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar("telemetry_session_id", default=None)

_LOCK = threading.Lock()
_RUN_CASES: dict[str, str] = {}
_SALT_CACHE: dict[Path, bytes] = {}


def telemetry_dir() -> Path:
    override = os.environ.get(DIR_ENV, "").strip()
    return Path(override).expanduser() if override else default_app_data_dir() / "telemetry"


def activate_for_process() -> None:
    """Mark this process (and the server it starts) as the app: events are recorded unless disabled."""
    os.environ[ACTIVE_ENV] = "1"


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("duplicate telemetry field")
    return data


def read_settings(directory: Path | None = None) -> dict[str, object]:
    path = (directory or telemetry_dir()) / SETTINGS_FILE
    try:
        payload = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
        if not isinstance(payload, dict) or not isinstance(payload.get("enabled"), bool):
            raise ValueError("expected a boolean recording setting")
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, RecursionError) as exc:
        LOGGER.warning("telemetry settings unreadable (%s); recording stays off", type(exc).__name__)
        return {"enabled": False, "unreadable": True}
    return payload


def write_settings(*, enabled: bool, directory: Path | None = None) -> Path:
    target = directory or telemetry_dir()
    target.mkdir(parents=True, exist_ok=True)
    path = target / SETTINGS_FILE
    path.write_text(json.dumps({"enabled": enabled}) + "\n", encoding="utf-8")
    return path


@dataclass(frozen=True)
class RecordingState:
    """Whether events are recorded now, and why not.

    ``code`` is a fixed English value for the CLI and the metrics report (``None`` while
    recording). ``reason`` is one Korean sentence for the examiner: the cause and what to do
    next. ``locked`` means the environment variable decides and the stored setting has no effect.
    """

    recording: bool
    code: str | None
    reason: str
    locked: bool = False


def recording_state(directory: Path | None = None) -> RecordingState:
    if os.environ.get(DISABLE_ENV, "").strip().lower() in _OFF_VALUES:
        return RecordingState(
            False,
            f"{DISABLE_ENV}=off",
            f"환경 변수 {DISABLE_ENV}가 사용 기록을 껐습니다. 다시 켜려면 이 변수를 지우고 Rapid를 다시 시작하세요.",
            locked=True,
        )
    settings = read_settings(directory)
    if settings.get("enabled") is False:
        if settings.get("unreadable"):
            reason = "사용 기록 설정 파일을 읽을 수 없어 기록하지 않습니다. 설정을 다시 저장하면 새 파일로 바뀝니다."
        else:
            reason = "설정에서 사용 기록을 껐습니다."
        return RecordingState(False, "settings.json enabled=false", reason)
    if os.environ.get(ACTIVE_ENV) != "1":
        return RecordingState(
            False,
            "not started through the rapidtriage app entry points",
            "Rapid 실행 명령으로 시작한 서버가 아니라서 기록하지 않습니다. 기록하려면 Rapid를 종료하고 실행 파일로 다시 시작하세요.",
        )
    return RecordingState(True, None, "사용 기록을 이 PC에만 저장합니다. 밖으로 보내지 않습니다.")


def disabled_reason(directory: Path | None = None) -> str | None:
    """Why nothing is recorded now (``None`` when recording is on)."""
    return recording_state(directory).code


def is_recording() -> bool:
    return recording_state().recording


def _salt(directory: Path) -> bytes:
    cached = _SALT_CACHE.get(directory)
    if cached is not None:
        return cached
    path = directory / SALT_FILE
    try:
        salt = path.read_bytes()
    except FileNotFoundError:
        directory.mkdir(parents=True, exist_ok=True)
        salt = secrets.token_bytes(32)
        with path.open("xb") as handle:
            handle.write(salt)
    _SALT_CACHE[directory] = salt
    return salt


def hid(kind: str, raw: str, directory: Path | None = None) -> str:
    """Salted, install-local id of ``raw`` (``case``/``run``/``tag``/``analysis``/``install``)."""
    salt = _salt(directory or telemetry_dir())
    return hmac.new(salt, f"{kind}:{raw}".encode(), hashlib.sha256).hexdigest()[:16]


def link_run_case(run_id: str, case_id: str) -> None:
    """Remember the case a run belongs to so the run's later events carry its ``case_hid``."""
    with _LOCK:
        _RUN_CASES[run_id] = case_id


def _os_name() -> str:
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux" if sys.platform.startswith("linux") else "other"


def privacy_violations(record: Mapping[str, object]) -> list[str]:
    """Reasons ``record`` must not be written: a forbidden property name or a path-like string."""
    problems: list[str] = []
    props = record.get("props")
    for key, value in (props.items() if isinstance(props, Mapping) else ()):
        if not FORBIDDEN_NAME_WORDS.isdisjoint(str(key).lower().split("_")):
            problems.append(f"forbidden property name {key}")
        if isinstance(value, str) and _PATH_LIKE.search(value):
            problems.append(f"path-like value in {key}")
    for key in ("install_hid", "case_hid", "run_hid"):
        value = record.get(key)
        if value is not None and not (isinstance(value, str) and _HID.fullmatch(value)):
            problems.append(f"{key} is not a salted hash")
    return problems


def build_record(
    event: str,
    props: Mapping[str, object],
    *,
    ids: Mapping[str, str | None],
    directory: Path,
) -> dict[str, object]:
    """Envelope + whitelisted props; ``ids`` holds raw ``run``/``case``/``tag``/``analysis`` ids to hash."""
    cleaned = clean_props(event, props)
    run_id, case_id = ids.get("run"), ids.get("case")
    if run_id and not case_id:
        with _LOCK:
            case_id = _RUN_CASES.get(run_id)
    for kind in ("tag", "analysis"):
        raw = ids.get(kind)
        if raw and f"{kind}_hid" in EVENTS[event]:
            cleaned[f"{kind}_hid"] = hid(kind, raw, directory)
    session = SESSION_ID.get()
    return {
        "ts": dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds"),
        "schema_version": SCHEMA_VERSION,
        "event": event,
        "install_hid": hid("install", "", directory),
        "session_id": session if session and _SESSION_ID.fullmatch(session) else None,
        "case_hid": hid("case", case_id, directory) if case_id else None,
        "run_hid": hid("run", run_id, directory) if run_id else None,
        "app_version": __version__,
        "os": _os_name(),
        "props": cleaned,
    }


def record(
    event: str,
    props: Mapping[str, object],
    *,
    run_id: str | None = None,
    case_id: str | None = None,
    tag: str | None = None,
    analysis_id: str | None = None,
) -> bool:
    """Append one event when recording is on; ``True`` when a line was written.

    Telemetry never fails the caller: a write error or a record that fails the
    privacy check is logged as a local warning and the event is dropped.
    """
    directory = telemetry_dir()
    if disabled_reason(directory) is not None:
        return False
    try:
        line = build_record(
            event, props, ids={"run": run_id, "case": case_id, "tag": tag, "analysis": analysis_id}, directory=directory
        )
        problems = privacy_violations(line)
        if problems:
            LOGGER.warning("telemetry event %s dropped by the privacy check: %s", event, "; ".join(problems))
            return False
        path = directory / f"events-{dt.datetime.now(dt.timezone.utc):%Y%m%d}.jsonl"
        text = json.dumps(line, ensure_ascii=True, separators=(",", ":")) + "\n"
        with _LOCK, path.open("a", encoding="utf-8") as handle:
            handle.write(text)
    except OSError as exc:
        LOGGER.warning("telemetry event %s not written (%s)", event, type(exc).__name__)
        return False
    return True


_EVENT_DECODER = json.JSONDecoder(object_pairs_hook=_unique_object)


def _parse_event(line: bytes) -> dict[str, object]:
    item = _EVENT_DECODER.decode(line.decode("utf-8"))
    if not isinstance(item, dict) or not isinstance(item.get("event"), str) or not item["event"]:
        raise ValueError("invalid event")
    stamp = item.get("ts")
    if not isinstance(stamp, str) or not _EVENT_TIME.fullmatch(stamp):
        raise ValueError("expected a timestamp with an offset")
    dt.datetime.fromisoformat(stamp)
    for key in ("install_hid", "session_id", "case_hid", "run_hid"):
        if item.get(key) is not None and not isinstance(item[key], str):
            raise ValueError("invalid event id")
    props = item.get("props", {})
    if not isinstance(props, dict):
        raise ValueError("invalid event properties")
    for value in props.values():
        if isinstance(value, (dict, list, float)) or (type(value) is int and not 0 <= value <= sys.float_info.max):
            raise ValueError("invalid property value")
    # Early schema v1 logs stored these two latencies in milliseconds. Only the bucket may leave the machine.
    if item["event"] in ("search_results_returned", "timeline_entered") and "latency_ms" in props:
        if item.get("schema_version") != 1 or type(props["latency_ms"]) is not int or "latency_bucket" in props:
            raise ValueError("invalid legacy latency")
        props["latency_bucket"] = latency_bucket(props.pop("latency_ms"))
    return item


def valid_export_record(item: Mapping[str, object]) -> bool:
    """Only the envelope and property shapes the recorder can write belong in a bundle."""
    if item.keys() != {"ts", "schema_version", "event", "install_hid", "session_id", "case_hid", "run_hid", "app_version", "os", "props"}:
        return False
    session = item["session_id"]
    version = item["app_version"]
    if (
        type(item["schema_version"]) is not int or item["schema_version"] != SCHEMA_VERSION
        or not item["install_hid"] or item["os"] not in ("windows", "macos", "linux", "other")
        or not isinstance(version, str) or not VERSION.fullmatch(version)
        or (session is not None and not _SESSION_ID.fullmatch(session))
    ):
        return False
    specs = EVENTS.get(item["event"])
    if specs is None:
        return False
    for key, value in item["props"].items():
        spec = specs.get(key)
        if spec is None or value is None:
            return False
        if spec.kind == "hid":
            if not isinstance(value, str) or not _HID.fullmatch(value):
                return False
        elif clean_value(spec, value) != value:
            return False
    return not privacy_violations(item)


def iter_events(directory: Path | None = None, *, strict: bool = False) -> Iterator[dict[str, object]]:
    """Every parsed record of the local log, oldest file first (unparseable lines are skipped with a warning)."""
    for path in sorted((directory or telemetry_dir()).glob(EVENT_FILE_GLOB)):
        with path.open("rb") as handle:
            for number, line in enumerate(handle, start=1):
                try:
                    item = _parse_event(line)
                except (ValueError, RecursionError) as exc:
                    if strict:
                        raise ValueError(f"invalid telemetry record at line {number}") from exc
                    LOGGER.warning("telemetry log %s line %d is invalid; skipped", path.name, number)
                    continue
                yield item
