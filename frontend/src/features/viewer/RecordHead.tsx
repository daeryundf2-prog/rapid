import { useState } from "react";
import { DisabledReason } from "../../a11y";
import { MiddlePath } from "../../components/MiddlePath";
import type { ViewerTarget } from "../../contracts/viewer";
import { Icon } from "../../icons";
import { FILE_LEVEL_ONLY, type RecordHeadModel, type RecordOpen } from "./recordHeadModel";

export const NO_LOCATION_OPEN_REASON = "레코드 위치 정보가 없어 원본 파일 단위까지만 추적합니다.";

/** 펼침 상태는 세션 동안 기억한다 (행을 넘길 때마다 다시 접히면 안 된다). */
let headExpanded = false;

/** Tests (and a fresh window) start from the folded default. */
export function resetRecordHeadFold(expanded = false) {
  headExpanded = expanded;
}

export interface RecordHeadProps {
  model: RecordHeadModel;
  target: ViewerTarget;
  onOpen: (open: RecordOpen) => void;
  onCopyPath: () => void;
}

export function RecordHead({ model, target, onOpen, onCopyPath }: RecordHeadProps) {
  const open = model.open;
  const [expanded, setExpanded] = useState(headExpanded);
  const summaryText = model.summary ?? model.target;
  return (
    <section className="record-head" aria-label="출처" data-testid="record-head">
      <details
        className="viewer-details record-head-more"
        data-testid="record-head-more"
        open={expanded}
        onToggle={(event) => {
          headExpanded = event.currentTarget.open;
          setExpanded(headExpanded);
        }}
      >
        <summary title={expanded ? "출처 접기" : "전체 경로와 위치 보기"}>
          <span className="record-head-term">출처</span>
          {model.sourcePath ? (
            <MiddlePath path={model.sourcePath} whole />
          ) : (
            <span>{model.source ?? model.evidence ?? "—"}</span>
          )}
        </summary>
        <dl className="record-head-lines">
          {summaryText ? (
            <>
              <dt>요약</dt>
              <dd className="viewer-break" data-testid="record-head-summary">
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
          {model.sourcePath ? (
            <>
              <dt>경로</dt>
              <dd className="mono viewer-break" data-testid="record-head-source">
                {model.sourcePath}
              </dd>
            </>
          ) : null}
          <dt>증거</dt>
          <dd>{model.evidence ?? `처리 작업 ${target.runId}`}</dd>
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
        <DisabledReason reason={open ? undefined : NO_LOCATION_OPEN_REASON}>
          <button
            type="button"
            className="button"
            data-testid="record-head-open"
            onClick={() => {
              if (open) onOpen(open);
            }}
          >
            원본 위치 열기
          </button>
        </DisabledReason>
      </details>
      {model.sourcePath ? (
        <button
          type="button"
          className="icon-btn sm"
          aria-label="출처 경로 복사"
          title="출처 경로 복사"
          data-testid="record-head-copy"
          onClick={onCopyPath}
        >
          <Icon name="copy" />
        </button>
      ) : null}
    </section>
  );
}
