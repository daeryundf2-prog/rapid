"""The questions of the evidence tree (실행, 삭제·은닉, 문서 …): which rows answer each, and how many there are.

``GET /tree`` ``questions`` and the tiles of the case overview show ``count`` and open ``rows``, one listing
request, so the number and the opened list are the same rows. What a question cannot put in that list is
said in ``remark``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from .deleted_files import DELETED_SCOPE

TypeCounts = Mapping[str, Mapping[str, int]]
"""kind -> artifact_type -> rows."""


@dataclass(frozen=True)
class ArtifactQuestion:
    """A question answered by the rows of some artifact types, whatever collector wrote them.

    ``damaged``: files that should have held an answer but cannot be read, by what they are called. Those
    types are listed with the answers only when ``types`` has them too."""

    id: str
    types: tuple[str, ...]
    damaged: tuple[tuple[str, tuple[str, ...]], ...] = ()


TRACES_OF_DELETION = (
    "recycle-bin-entry",
    "indx-slack-entry",
    "ads-stream-candidate",
    "registry-deleted-cell-candidate",
    "registry-key-recovery-candidate",
    "registry-value-recovery-candidate",
)
QUESTIONS = (
    ArtifactQuestion(
        "exec",
        (
            "prefetch-file",
            "amcache-schema-row",
            "amcache-application-shortcut",
            "amcache-driver-binary",
            "shimcache-schema-entry",
            "bam-schema-entry",
            "userassist-schema-entry",
            "execution-pca",
            "execution-feature-usage",
            "recent-apps-entry",
            "srum-row-candidate",
            "powershell-history-command",
            "linux-shell-history",
        ),
        (
            ("손상된 프리패치", ("prefetch-invalid-content",)),
            ("읽을 수 없는 바로 가기", ("recent-shortcut-invalid-content", "shell-shortcut-invalid-content")),
        ),
    ),
    ArtifactQuestion("usb", ("windows-usb-device", "windows-mounted-device", "usb-setupapi-device-install-candidate")),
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
    ),
    ArtifactQuestion("hidden", TRACES_OF_DELETION),
    ArtifactQuestion("photo", ("media-image", "media-image-unreadable"), (("읽을 수 없는 사진", ("media-image-unreadable",)),)),
    ArtifactQuestion("download", ("browser-download", "macos-browser-history-downloads", "zone-identifier")),
)
MAIL_KINDS = {"email": "email-message", "email-clients": "email-message", "cloud-export": "cloud-mail"}
MAIL_CATEGORY = "mail"


def _count(counts: TypeCounts, types: Iterable[str]) -> int:
    wanted = set(types)
    return sum(number for by_type in counts.values() for name, number in by_type.items() if name in wanted)


def _artifact_rows(counts: TypeCounts, types: tuple[str, ...]) -> dict[str, object]:
    held = {name for by_type in counts.values() for name, number in by_type.items() if number} & set(types)
    kinds = [kind for kind, by_type in counts.items() if held.intersection(name for name, number in by_type.items() if number)]
    # WHY: the server sorts a whole list and the console shows a type's own columns only within one kind.
    return {
        "collection": "artifacts",
        **({"kind": kinds[0]} if len(kinds) == 1 else {}),
        "types": [name for name in types if name in held] or list(types),
    }


def _damaged(question: ArtifactQuestion, counts: TypeCounts, answers: int) -> str:
    found = [(label, number) for label, types in question.damaged if (number := _count(counts, types))]
    if not found:
        return ""
    text = ", ".join(f"{label} {number:,}개" for label, number in found)
    if set(question.damaged[0][1]) <= set(question.types):
        return f"{text} 포함"
    return "" if answers else f"{text}만 있음"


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


def question_answers(
    counts: TypeCounts, *, browser: int, deleted: int, documents: int | None, events: int | None
) -> list[dict[str, object]]:
    """``{id, count, rows, remark?}`` of every question; ``count`` is ``None`` while the run has not got to it.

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
        {"id": "browser", "count": browser, "rows": {"collection": "artifacts", "kind": "browser"}},
        {"id": "time", "count": events, "rows": {"collection": "timeline"}},
    ]
    return answers
