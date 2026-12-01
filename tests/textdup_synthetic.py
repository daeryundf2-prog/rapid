"""Seeded synthetic text corpora for the near-duplicate text comparison (nothing real).

``families=5`` mixes five text shapes (Korean prose, application log, JSON, CSV, XML), so only
same-shape pairs pass the cheap ratio filters; ``families=1`` is one log shape for every file (the
same application's logs: nearly every pair runs ``ratio()``). 30 % of the files rewrite 5-30 % of
the lines of an earlier same-shape file. Used by tests/test_textdup_rust_parity.py and
scripts/textdup-benchmark.py (the corpora of the Rust study, shared/rapid-rust-fable-b.md).
"""

from __future__ import annotations

import random
from pathlib import Path

from rapidtriage.core import files

WORDS_KO = ["계약", "견적", "송금", "거래처", "세금계산서", "회의록", "보고서", "통장", "입금", "출금", "담당자", "납품", "검수", "발주", "정산", "미수금", "계좌", "대표", "이사", "팀장"]
WORDS_EN = ["invoice", "payment", "transfer", "account", "report", "meeting", "contract", "vendor", "delivery", "balance", "error", "warning", "info", "session", "user"]
SUFFIXES = (".txt", ".log", ".json", ".csv", ".xml")


def make_line(rng: random.Random, family: int) -> str:
    number = rng.randrange(10**6)
    if family == 0:  # Korean prose
        return " ".join(rng.choices(WORDS_KO, k=12)) + "."
    if family == 1:  # application log (Korean and English words, timestamps)
        words = rng.choices(WORDS_KO, k=4) + rng.choices(WORDS_EN, k=4)
        rng.shuffle(words)
        return f"2024-{rng.randrange(1, 13):02d}-{rng.randrange(1, 29):02d} {rng.randrange(24):02d}:{rng.randrange(60):02d} " + " ".join(words) + f" {number}"
    if family == 2:  # JSON settings
        return f'  "{rng.choice(WORDS_EN)}_{rng.randrange(50)}": {{"enabled": {str(rng.random() < 0.5).lower()}, "value": {number}, "name": "{rng.choice(WORDS_EN)}"}},'
    if family == 3:  # CSV export
        return f"{number},{rng.randrange(10**4)},{rng.random() * 1000:.2f},2024-{rng.randrange(1, 13):02d}-{rng.randrange(1, 29):02d},{rng.choice(WORDS_KO)}"
    return f'<item id="{number}"><name>{rng.choice(WORDS_EN)}</name><value>{rng.randrange(10**4)}</value></item>'


def write_corpus(directory: Path, *, count: int, size: int, families: int, seed: int) -> None:
    """``count`` text files of about ``size`` bytes in ``directory``."""
    rng = random.Random(seed)
    directory.mkdir(parents=True, exist_ok=True)
    bases: dict[int, list[list[str]]] = {}
    for index in range(count):
        family = 1 if families == 1 else index % families
        known = bases.setdefault(family, [])
        if known and rng.random() < 0.3:
            mutate = rng.choice((0.05, 0.15, 0.3))
            lines = [make_line(rng, family) if rng.random() < mutate else line for line in rng.choice(known)]
        else:
            lines, used = [], 0
            while used < size:
                lines.append(make_line(rng, family))
                used += len(lines[-1].encode("utf-8")) + 1
            known.append(lines)
        (directory / f"doc_{index:03d}{SUFFIXES[family]}").write_text("\n".join(lines), encoding="utf-8")


def corpus_candidates(directory: Path) -> list[files.FileCandidate]:
    candidates = []
    for path in sorted(directory.iterdir()):
        candidate = files.build_file_candidate(path, path.stat(), list(files.ALL_FILE_CATEGORIES), root=directory)
        if candidate is not None:
            candidates.append(candidate)
    return candidates
