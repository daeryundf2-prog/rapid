"""Run statuses, operator messages, status spelling and gap identifiers."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ..run.plan import REASON_INTERRUPTED

# ``cancelled`` is the only spelling written; ``canceled`` from older state
# files is normalized on load (plan P2 §3.3). ``interrupted`` = the server
# restarted while the run was queued/running.
RETRYABLE_RUN_STATUSES = frozenset({"failed", "cancelled", "interrupted"})
ACTIVE_JOB_STATUSES = frozenset({"queued", "running"})
INTERRUPTED_MESSAGE = REASON_INTERRUPTED
SHUTDOWN_INTERRUPTED_MESSAGE = "서버 종료로 실행 전에 중단"
RETRY_NOT_ALLOWED_MESSAGE = "실패·취소·중단된 처리 작업만 다시 실행할 수 있습니다"
NOT_RUNNING_MESSAGE = "실행 중인 처리 작업이 아닙니다"
TARGETS_REQUIRED_MESSAGE = "대상을 지정하세요"
LIVE_UNAVAILABLE_MESSAGE = "처리 작업 마무리 후 사용할 수 있습니다"
OUTPUT_DIR_BUSY_MESSAGE = "같은 출력 폴더를 쓰는 처리 작업({})이 대기·실행 중입니다. 그 처리 작업이 끝난 뒤 다시 시도하거나 다른 폴더를 지정하세요"
REMOVE_ACTIVE_MESSAGE = "대기·진행 중인 처리 작업은 목록에서 지울 수 없습니다. 취소한 뒤 끝나면 지우세요"
QUEUED_CONTROL_MESSAGE = "대기 중인 처리 작업은 시작한 뒤에 제어할 수 있습니다 (모두 취소는 바로 적용됩니다)"
PLAN_NOT_WRITTEN_MESSAGE = "처리 작업이 아직 계획을 쓰지 않았습니다. 잠시 후 다시 시도하세요"
SUPERSEDED_MESSAGE = "이 처리 작업의 출력 폴더는 이어서 실행한 처리 작업({})이 이어받았습니다. 진행 상황은 그 처리 작업에서 확인하세요. 그 처리 작업이 목록에 없으면 이 출력 폴더를 다시 가져오세요"
REPLACED_OUTPUT_MESSAGE = (
    "이 처리 작업이 끝난 뒤 같은 출력 폴더에서 다시 시작한 처리가 이 결과 파일을 바꾸고 멈췄습니다. 이 처리 작업의 행이 아니므로 열지 않습니다. "
    "멈춘 처리를 ‘이어서 실행’으로 끝내거나 새 출력 폴더에 다시 처리하세요"
)
IMPORT_CHANGED_MESSAGE = "가져오는 동안 처리 작업 요약 파일이 바뀌었습니다. 처리가 끝난 뒤 다시 가져오세요"
UNCONFINED_IMPORT_MESSAGE = (
    "가져온 처리 작업의 요약 파일 위치가 기록되어 있지 않아 출력 파일을 제공하지 않습니다. 처리 작업 출력 폴더를 다시 가져오세요"
)


def normalize_run_status(status: object) -> str:
    """``canceled`` (older state files) -> ``cancelled``; everything else unchanged."""
    text = str(status or "")
    return "cancelled" if text == "canceled" else text


def _normalize_record_spelling(record: Mapping[str, object], keys: Sequence[str]) -> dict[str, object]:
    """Copy of a step/transition record with ``canceled`` statuses (and event names) spelled ``cancelled``."""
    output = dict(record)
    for key in keys:
        value = output.get(key)
        if isinstance(value, str) and "canceled" in value:
            output[key] = value.replace("canceled", "cancelled")
    return output


BACKGROUND_JOB_GAP_ID = "#69"
LONG_RUNNING_JOB_GAP_ID = "#80"
