/**
 * 레코드 요약 (design-viewer-keys F18): the first lines of the detail for a decoded-record row.
 * 대상 · 시각 stay open; 증거 · 원본 · 위치 fold into a single summary line, because the meta view
 * prints the same three facts right below (출처 · 파일 · 증거 정보) — folding them here costs no
 * information and gives the content back three lines. The fold state is kept for the session, so an
 * examiner who opens it keeps it open while moving down the rows (J/K).
 * 인용 복사 is gone from here: the ⋯ 메뉴와 명령 팔레트 run the same viewer.cite command.
 * The model is recordHeadModel.ts; this only lays it out and wires 원본 위치 열기.
 */

import { useState } from "react";
import { DisabledReason } from "../../a11y";
import { MiddlePath } from "../../components/MiddlePath";
import type { GridRow } from "../../contracts/collection";
import type { ViewerTarget } from "../../contracts/viewer";
import { FILE_LEVEL_ONLY, type RecordHeadModel, type RecordOpen } from "./recordHeadModel";

export const NO_LOCATION_OPEN_REASON = "레코드 위치 정보가 없어 원본 파일 단위까지만 추적합니다.";
/** The folded line: it names the facts it hides, so nothing is lost by it being closed. */
export const RECORD_HEAD_MORE = "증거 · 원본 · 위치";

/** 펼침 상태는 세션 동안 기억한다 (행을 넘길 때마다 다시 접히면 안 된다). */
let headExpanded = false;

/** Tests (and a fresh window) start from the folded default. */
export function resetRecordHeadFold(expanded = false) {
  headExpanded = expanded;
}

export interface RecordHeadProps {
  model: RecordHeadModel;
  target: ViewerTarget;
  row: GridRow | null;
  onOpen: (open: RecordOpen) => void;
}

export function RecordHead({ model, target, onOpen }: RecordHeadProps) {
  const open = model.open;
  const [expanded, setExpanded] = useState(headExpanded);
  const summaryText = model.summary ?? model.target;
  const hiddenCount = 1 + (model.sourcePath ? 1 : 0) + Math.max(1, model.locator.length);
  return (
    <section className="record-head" aria-label="레코드 요약" data-testid="record-head">
      <dl className="record-head-lines">
        {summaryText ? (
          <>
            <dt>요약</dt>
            <dd className="record-head-target viewer-break" data-testid="record-head-summary">
              {summaryText}
            </dd>
          </>
        ) : null}
        {model.time ? (
          <>
            <dt>{model.time.label}</dt>
            <dd data-testid="record-head-time">{model.time.text}</dd>
          </>
        ) : null}
        <dt>출처</dt>
        <dd className="record-head-path" data-testid="record-head-source">
          {model.sourcePath ? (
            <MiddlePath path={model.sourcePath} whole />
          ) : (
            (model.source ?? model.evidence ?? `처리 작업 ${target.runId}`)
          )}
        </dd>
      </dl>
      <div className="record-head-row">
        <details
          className="viewer-details record-head-more"
          data-testid="record-head-more"
          open={expanded}
          onToggle={(event) => {
            headExpanded = event.currentTarget.open;
            setExpanded(headExpanded);
          }}
        >
          <summary>
            {expanded ? `${RECORD_HEAD_MORE} (접기)` : `${RECORD_HEAD_MORE} (${hiddenCount}개 숨김)`}
          </summary>
          <dl className="record-head-lines">
            <dt>증거</dt>
            <dd>{model.evidence ?? `처리 작업 ${target.runId}`}</dd>
            {model.sourcePath ? (
              <>
                <dt>원본</dt>
                <dd className="record-head-path">
                  <MiddlePath path={model.sourcePath} whole />
                </dd>
              </>
            ) : null}
            <dt>위치</dt>
            <dd className="mono viewer-break" data-testid="record-head-locator">
              {model.locator.length
                ? model.locator.map((part) => (
                    <span key={part} className="record-head-loc">
                      {part}
                    </span>
                  ))
                : FILE_LEVEL_ONLY}
            </dd>
          </dl>
        </details>
        <DisabledReason reason={open ? undefined : NO_LOCATION_OPEN_REASON}>
          <button
            type="button"
            className="viewer-button record-head-open"
            data-testid="record-head-open"
            onClick={() => {
              if (open) onOpen(open);
            }}
          >
            원본 위치 열기
          </button>
        </DisabledReason>
      </div>
    </section>
  );
}
