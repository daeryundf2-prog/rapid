"""PC 정보: the name, the Windows, the time zone and the users of the evidence PC, each value with its records."""

from __future__ import annotations

import threading
from pathlib import Path

from fastapi import APIRouter, Depends

from ...core.jobs import RunJobStore
from ...core.pc_info import ACCOUNT_KIND, EVENT_KIND, REGISTRY_KIND, read_pc_info
from .analyses import run_scope
from .client_watch import watch_client
from .unread_outputs import CUT_OFF, unread_list, unread_output

KINDS = (REGISTRY_KIND, ACCOUNT_KIND, EVENT_KIND)
_CACHE_MAX = 4

Signature = tuple[tuple[str, str, int, int], ...]
_CACHE: dict[str, tuple[Signature, dict[str, object]]] = {}
_CACHE_LOCK = threading.Lock()


def build_pc_info_router(store: RunJobStore) -> APIRouter:
    router = APIRouter()

    @router.get("/api/runs/{run_id}/pc-info", dependencies=[Depends(watch_client)])
    def get_pc_info(run_id: str) -> dict[str, object]:
        """``windows``: the facts and users of each installed Windows; a fact without ``values`` has no record, and one with several
        has records that differ. ``elsewhere``, ``silent``: see :class:`~rapidtriage.core.pc_info.PcInfo`."""
        run_scope(store, run_id, require_ready=False)
        outputs, lost = _outputs(store, run_id)
        signature = _signature(outputs)
        with _CACHE_LOCK:
            cached = _CACHE.get(run_id)
        if cached is not None and cached[0] == signature:
            return cached[1]
        info = read_pc_info(outputs)
        unread = {kind: unread_output(store, run_id, f"artifacts_{kind}") or CUT_OFF for kind in (*info.unread, *lost)}
        answer: dict[str, object] = {
            "run_id": run_id,
            "windows": info.windows,
            "elsewhere": info.elsewhere,
            "silent": info.silent,
            "not_collected": [kind for kind in KINDS if kind not in outputs and kind not in lost],
            "unreadable_outputs": unread_list(unread),
        }
        # WHY: a rows file that comes back does not change the signature, so evidence read in part is never cached.
        if not unread:
            with _CACHE_LOCK:
                _CACHE.pop(run_id, None)
                while len(_CACHE) >= _CACHE_MAX:
                    _CACHE.pop(next(iter(_CACHE)))
                _CACHE[run_id] = (signature, answer)
        return answer

    return router


def _outputs(store: RunJobStore, run_id: str) -> tuple[dict[str, str], list[str]]:
    """The run's output file of each kind, and the kinds whose recorded file is gone."""
    found: dict[str, str] = {}
    lost: list[str] = []
    for kind in KINDS:
        try:
            found[kind] = str(store.output_path(run_id, f"artifacts_{kind}"))
        except KeyError:
            continue
        except OSError:
            lost.append(kind)
    return found, lost


def _signature(outputs: dict[str, str]) -> Signature:
    signature = []
    for kind, path in outputs.items():
        try:
            info = Path(path).stat()
        except OSError:
            continue
        signature.append((kind, path, info.st_mtime_ns, info.st_size))
    return tuple(signature)
