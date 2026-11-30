/**
 * 함께 볼 것 (design-viewer-keys F19): the three pivots an examiner reaches for first — 타임라인 ±5분,
 * 같은 대상, 같은 원본 파일 — at the top of the detail, each with its row count (pivotCounts.ts:
 * lazy, cancelled when the row changes) and its key (Alt+T · Alt+A · Alt+S, the grid's pivot
 * commands). A timeline event's decoded source record fills 같은 대상 (sourceRecord.ts).
 * One line at 440px: short labels, a count box of fixed width (so "세는 중" → "12건" never rewraps
 * the strip), and the pivots that cannot run folded into one summary with their reasons.
 */

import { Fragment, useEffect, useMemo, useState } from "react";
import { KeyCap } from "../../commands/CommandButton";
import type { GridRow } from "../../contracts/collection";
import { useAppStore } from "../../state/store";
import {
  cachedPivotCount,
  countPivot,
  type PivotCount,
  pivotCountKey,
  pivotCountText,
  rememberPivotCount,
} from "./pivotCounts";
import {
  PIVOT_LABELS,
  PIVOT_SHORTCUTS,
  type Pivot,
  type PivotId,
  recordPivots,
  STRIP_PIVOTS,
} from "./pivots";
import { useSourceRecord } from "./sourceRecord";

/** Wait this long on a row before counting (J held down never fires requests). */
export const PIVOT_COUNT_DELAY_MS = 300;

type CountState = PivotCount | null | "loading" | "error";

function usePivotCounts(pivots: Pivot[], row: GridRow | null, runId: string): Record<string, CountState> {
  const keys = pivots.map((pivot) => (pivot.route ? pivotCountKey(runId, pivot) : ""));
  const signature = keys.join("|");
  const [counts, setCounts] = useState<Record<string, CountState>>({});
  // biome-ignore lint/correctness/useExhaustiveDependencies: `signature` identifies the pivots
  useEffect(() => {
    if (!row || !runId) return;
    const controller = new AbortController();
    const initial: Record<string, CountState> = {};
    for (const [index, pivot] of pivots.entries()) {
      const key = keys[index] ?? "";
      if (!key) continue;
      const cached = cachedPivotCount(key);
      initial[pivot.id] = cached === undefined ? "loading" : cached;
    }
    setCounts(initial);
    const timer = window.setTimeout(() => {
      for (const [index, pivot] of pivots.entries()) {
        const key = keys[index] ?? "";
        if (!key || cachedPivotCount(key) !== undefined) continue;
        countPivot(pivot, row, runId, controller.signal).then(
          (count) => {
            rememberPivotCount(key, count);
            if (!controller.signal.aborted) setCounts((prev) => ({ ...prev, [pivot.id]: count }));
          },
          () => {
            if (!controller.signal.aborted) setCounts((prev) => ({ ...prev, [pivot.id]: "error" }));
          },
        );
      }
    }, PIVOT_COUNT_DELAY_MS);
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [signature, row, runId]);
  return counts;
}

/** 440px 폭에서도 한 줄에 들어가는 짧은 라벨. The full label stays as the button's name. */
const SHORT_LABELS: Partial<Record<PivotId, string>> = {
  "timeline-window": "±5분",
  "same-target": "같은 대상",
  "same-source": "같은 원본",
};

/** All three pivots are dead ends on this row. */
export const NOTHING_TO_PIVOT = "함께 볼 것 없음";

/** The count box: a fixed-width glyph while it is unknown, the spoken wording for the name. */
function countChip(state: CountState | undefined): { text: string; spoken: string } {
  if (state === "loading") return { text: "…", spoken: "세는 중" };
  if (state === "error") return { text: "?", spoken: "건수 모름" };
  if (state) return { text: pivotCountText(state), spoken: pivotCountText(state) };
  return { text: "", spoken: "" };
}

export function PivotStrip({ row, runId }: { row: GridRow | null; runId: string }) {
  const tz = useAppStore((s) => s.route.tz);
  const navigate = useAppStore((s) => s.navigate);
  const source = useSourceRecord(row, runId);
  const pivots = useMemo(() => {
    const all = recordPivots(row, runId, tz, source?.row ?? null);
    return STRIP_PIVOTS.map((id) => all.find((pivot) => pivot.id === id)).filter(
      (pivot): pivot is Pivot => pivot !== undefined,
    );
  }, [row, runId, tz, source?.row]);
  const counts = usePivotCounts(pivots, row, runId);
  if (!row) return null;
  // A pivot without a route cannot be pressed: it leaves the strip and its reason goes in the fold.
  const live = pivots.filter((pivot) => pivot.route);
  const dead = pivots.filter((pivot) => !pivot.route);
  return (
    <nav className="viewer-pivots" aria-label="함께 볼 것" data-testid="viewer-pivots">
      {live.map((pivot) => {
        const count = countChip(counts[pivot.id]);
        return (
          <button
            key={pivot.id}
            type="button"
            className="viewer-pivot"
            data-pivot={pivot.id}
            aria-keyshortcuts={PIVOT_SHORTCUTS[pivot.id]}
            aria-label={[PIVOT_LABELS[pivot.id], count.spoken].filter(Boolean).join(" ")}
            title={pivot.value}
            onClick={() => {
              if (pivot.route) navigate(pivot.route);
            }}
          >
            <span className="viewer-pivot-label">{SHORT_LABELS[pivot.id] ?? PIVOT_LABELS[pivot.id]}</span>
            <span className="viewer-pivot-count">{count.text}</span>
            <KeyCap shortcut={PIVOT_SHORTCUTS[pivot.id]} />
          </button>
        );
      })}
      {dead.length ? (
        <details className="viewer-details viewer-pivot-why" data-testid="viewer-pivots-none">
          <summary>{live.length ? `볼 것 없음 ${dead.length}` : NOTHING_TO_PIVOT}</summary>
          <dl className="viewer-dl">
            {dead.map((pivot) => (
              <Fragment key={pivot.id}>
                <dt>{PIVOT_LABELS[pivot.id]}</dt>
                <dd>{pivot.reason}</dd>
              </Fragment>
            ))}
          </dl>
        </details>
      ) : null}
    </nav>
  );
}
