"""Speed and remaining time of the phase a running task is in, measured over its recent progress."""

from __future__ import annotations

import datetime as dt
import math
from collections import deque

from ..provider_progress import CountMessage

RATE_WINDOW_SECONDS = 60.0
MIN_RATE_SECONDS = 5.0
"""A shorter measurement gives no rate: the first files of a phase say little about the next ones."""
SAMPLE_SECONDS = 1.0


class PhaseRate:
    """The count reports of one task: a new label or a count that falls starts a new measurement."""

    def __init__(self) -> None:
        self._label = ""
        self._samples: deque[tuple[float, int]] = deque()

    def observe(self, message: CountMessage, now: float) -> dict[str, object]:
        """``{label, done, total, measured_at}``, with ``rate_per_second`` and ``window_seconds`` once
        measured and ``remaining_seconds`` when the total is known too. ``now`` is a monotonic time."""
        samples = self._samples
        if message.label != self._label or (samples and message.done < samples[-1][1]):
            self._label = message.label
            samples.clear()
        if not samples or now - samples[-1][0] >= SAMPLE_SECONDS:
            samples.append((now, message.done))
        while len(samples) > 1 and now - samples[1][0] >= RATE_WINDOW_SECONDS:
            samples.popleft()
        phase: dict[str, object] = {
            "label": message.label,
            "done": message.done,
            "total": message.total,
            "measured_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        }
        started, first = samples[0]
        elapsed = now - started
        if elapsed >= MIN_RATE_SECONDS:
            rate = (message.done - first) / elapsed
            phase["rate_per_second"] = round(rate, 3)
            phase["window_seconds"] = round(elapsed, 1)
            if message.total is not None and rate > 0:
                phase["remaining_seconds"] = math.ceil(max(0, message.total - message.done) / rate)
        return phase


def rate_text(phase: dict[str, object]) -> str:
    """`` · 초당 120개 · 이 단계 약 3분 남음`` for a measured phase; nothing for what is not known."""
    rate = float(phase.get("rate_per_second") or 0)
    if rate <= 0:
        return ""
    text = f" · 초당 {rate:,.0f}개" if rate >= 10 else f" · 초당 {rate:.1f}개"
    remaining = phase.get("remaining_seconds")
    return text if remaining is None else f"{text} · 이 단계 {_duration_text(int(remaining))} 남음"


def _duration_text(seconds: int) -> str:
    if seconds < 60:
        return f"약 {seconds}초"
    minutes = math.ceil(seconds / 60)
    if minutes < 60:
        return f"약 {minutes}분"
    return f"약 {minutes // 60}시간 {minutes % 60}분"
