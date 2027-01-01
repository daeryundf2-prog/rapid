"""The questions of the evidence tree (실행, 삭제·은닉, 문서 …): which rows answer each, and how many there are.

``GET /tree`` ``questions`` and the tiles of the case overview show ``count`` and open ``rows``, one listing
request, so the number and the opened list are the same rows. What a question cannot put in that list, and
which result files that could hold an answer cannot be read, is said in ``remark``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from .deleted_files import DELETED_SCOPE
from .unread_outputs import unread_remark

TypeCounts = Mapping[str, Mapping[str, int]]
"""kind -> artifact_type -> rows."""


@dataclass(frozen=True)
class ArtifactQuestion:
    """A question answered by the rows of some artifact types, whatever collector wrote them.

    ``outputs``: the run outputs that can hold them. ``damaged``: files that should have held an answer but cannot be
    read, by what they are called."""

    id: str
    types: tuple[str, ...]
    outputs: tuple[str, ...]
    damaged: tuple[tuple[str, tuple[str, ...]], ...] = ()


TRACES_OF_DELETION = (
    "recycle-bin-entry",
    "indx-slack-entry",
    "ads-stream-candidate",
    "registry-deleted-cell-candidate",
    "registry-key-recovery-candidate",
    "registry-value-recovery-candidate",
)
BROWSER_ROWS = ("browser-history", "browser-visit", "browser-download", "browser-search")
QUESTIONS = (
    # WHY: evidence: ShimCache and Amcache record a file that Windows has seen. Microsoft's incident response guide says that
    # ShimCache cannot prove execution since Windows 10, and before that only its own flag speaks for it, so neither is counted.
    ArtifactQuestion(
        "exec",
        (
            "prefetch-file",
            "bam-schema-entry",
            "userassist-schema-entry",
            "execution-pca",
            "execution-feature-usage",
            "recent-apps-entry",
            "srum-network-usage",
            "srum-app-resource-usage",
            "srum-row-candidate",
            "powershell-history-command",
            "linux-shell-history",
        ),
        ("artifacts_windows-prefetch", "artifacts_windows-execution", "artifacts_windows-registry", "artifacts_linux-system"),
        (
            # WHY: evidence: these rows are also files a size or decompression limit left unread, not known to be damaged.
            ("읽지 못한 프리패치", ("prefetch-invalid-content",)),
            ("읽을 수 없는 바로 가기", ("recent-shortcut-invalid-content", "shell-shortcut-invalid-content")),
        ),
    ),
    ArtifactQuestion(
        "usb",
        ("windows-usb-device", "windows-mounted-device", "usb-setupapi-device-install-candidate"),
        ("artifacts_windows-registry", "artifacts_windows-os-account", "artifacts_windows-system"),
    ),
    ArtifactQuestion(
        "logon",
        (
            "eventlog-logon-session",
            "windows-sam-account",
            "windows-sam-group",
            "windows-sam-account-candidate",
            "windows-sam-group-candidate",
            "windows-user-profile",
            "linux-utmp",
            "linux-wtmp",
            "linux-btmp",
            "linux-lastlog",
            "linux-user-profile",
        ),
        ("artifacts_eventlog", "artifacts_windows-os-account", "artifacts_windows-registry", "artifacts_linux-system"),
    ),
    ArtifactQuestion("hidden", TRACES_OF_DELETION, ("files", "artifacts_windows-filesystem", "artifacts_windows-registry")),
    ArtifactQuestion(
        "photo", ("media-image",), ("artifacts_media-image",), (("읽을 수 없는 사진", ("media-image-unreadable",)),)
    ),
    ArtifactQuestion(
        "download",
        ("browser-download", "macos-quarantine-event", "zone-identifier"),
        ("artifacts_browser", "artifacts_macos-system", "artifacts_windows-filesystem", "artifacts_windows-system"),
    ),
)
MAIL_KINDS = {"email": "email-message", "email-clients": "email-message", "cloud-export": "cloud-mail"}
MAIL_CATEGORY = "mail"
ANSWERED_FROM = {
    **{question.id: question.outputs for question in QUESTIONS},
    "docs": ("docs",),
    "mail": tuple(f"artifacts_{kind}" for kind in MAIL_KINDS),
    "browser": ("artifacts_browser", "artifacts_macos-system"),
    "time": ("timeline",),
}
"""question id -> the run outputs that can hold its answer."""


def _count(counts: TypeCounts, types: Iterable[str]) -> int:
    wanted = set(types)
    return sum(number for by_type in counts.values() for name, number in by_type.items() if name in wanted)


def _artifact_rows(counts: TypeCounts, types: tuple[str, ...]) -> dict[str, object]:
    held = {name for by_type in counts.values() for name, number in by_type.items() if number} & set(types)
    kinds = [kind for kind, by_type in counts.items() if held.intersection(name for name, number in by_type.items() if number)]
    # WHY: the server sorts a whole list and the console shows the columns of an artifact type only within one kind.
    return {
        "collection": "artifacts",
        **({"kind": kinds[0]} if len(kinds) == 1 else {}),
        "types": [name for name in types if name in held] or list(types),
    }


def _damaged(question: ArtifactQuestion, counts: TypeCounts, answers: int) -> str:
    found = [f"{label} {number:,}개" for label, types in question.damaged if (number := _count(counts, types))]
    return f"{', '.join(found)}{'는 별도' if answers else '만 있음'}" if found else ""


def _mail(counts: TypeCounts) -> dict[str, object]:
    held = {kind: counts[kind].get(mail, 0) for kind, mail in MAIL_KINDS.items() if kind in counts}
    kinds = [kind for kind, number in held.items() if number]
    several = len(kinds) > 1
    kind = kinds[0] if kinds else next(iter(held), "email")
    return {
        "id": "mail",
        "count": sum(held.values()),
        "rows": {
            "collection": "artifacts",
            **({"category": MAIL_CATEGORY} if several else {"kind": kind}),
            "types": sorted(set(MAIL_KINDS.values())) if several else [MAIL_KINDS[kind]],
        },
    }


def _mac_browser_rows(counts: TypeCounts) -> int:
    return _count({"macos-system": counts.get("macos-system", {})}, BROWSER_ROWS)


def _browser(counts: TypeCounts, browser: int) -> dict[str, object]:
    """``browser`` rows of the browser output, or those that a Mac's output holds."""
    mac = _mac_browser_rows(counts)
    if mac and not browser:
        return {"id": "browser", "count": mac, "rows": {"collection": "artifacts", "kind": "macos-system", "types": list(BROWSER_ROWS)}}
    remark = {"remark": f"Mac 브라우저 기록 {mac:,}건은 별도"} if mac else {}
    return {"id": "browser", "count": browser, "rows": {"collection": "artifacts", "kind": "browser"}, **remark}


def _with_mac_visits_unread(answer: dict[str, object], counts: TypeCounts) -> dict[str, object]:
    """WHY: evidence: a Mac history of which only the summary was read holds visits and downloads that no row shows, so 0 would be wrong."""
    held = counts.get("macos-system", {})
    if answer["id"] not in ("browser", "download") or not held.get("macos-browser-history-downloads") or _mac_browser_rows(counts):
        return answer
    if answer["id"] == "download" and held.get("macos-quarantine-event"):
        return answer
    remarks = [str(answer["remark"])] if "remark" in answer else []
    return {**answer, "count": answer["count"] or None, "remark": "; ".join([*remarks, "Mac 방문 기록을 한 건씩 읽지 못했거나 예전 버전으로 처리한 결과입니다"])}


def _with_unread(answer: dict[str, object], unread: Mapping[str, str]) -> dict[str, object]:
    """``answer`` with the reason of its outputs that cannot be read; no row found is then no count, never 0."""
    lost = {name.removeprefix("artifacts_"): unread[name] for name in ANSWERED_FROM[str(answer["id"])] if name in unread}
    if not lost:
        return answer
    remarks = [str(answer["remark"])] if "remark" in answer else []
    return {**answer, "count": answer["count"] or None, "remark": "; ".join([*remarks, unread_remark(lost)])}


def question_answers(
    counts: TypeCounts,
    *,
    browser: int,
    deleted: int,
    documents: int | None,
    events: int | None,
    unread: Mapping[str, str] | None = None,
) -> list[dict[str, object]]:
    """``{id, count, rows, remark?}`` of every question; ``count`` is ``None`` while the run has not got to it, and when
    no row was found but an output that can hold the answer cannot be read (``unread``: output name -> reason).

    ``rows``: the listing that answers (``collection``, ``kind``, ``category``, ``types`` as in the console route)."""
    answers: list[dict[str, object]] = []
    for question in QUESTIONS:
        number = _count(counts, question.types)
        remark = _damaged(question, counts, number)
        rows = _artifact_rows(counts, question.types)
        if question.id == "hidden" and deleted:
            remark = f"휴지통·숨은 스트림 등 {number:,}건은 별도" if number else ""
            number, rows = deleted, {"collection": "files", "category": DELETED_SCOPE}
        answers.append({"id": question.id, "count": number, "rows": rows, **({"remark": remark} if remark else {})})
    answers += [
        {"id": "docs", "count": documents, "rows": {"collection": "docs"}},
        _mail(counts),
        _browser(counts, browser),
        {"id": "time", "count": events, "rows": {"collection": "timeline"}},
    ]
    return [_with_unread(_with_mac_visits_unread(answer, counts), unread or {}) for answer in answers]
