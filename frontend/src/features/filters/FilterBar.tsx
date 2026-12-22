/**
 * Filter bar (X19, visual-polish S1/S2). One line: the text filter, a "필터" button that opens
 * a popover (time range with presets, type, status, tag, extension, path) and the applied
 * conditions as removable chips. Stage toolbars (S2) swap the popover for the controls that
 * stage needs: the review board gets review status + tag, the report gets the output kind.
 * The URL stays the source of truth (filterStore / filterModel are unchanged).
 */

import { type ReactNode, type RefObject, useEffect, useId, useRef, useState } from "react";
import { announce } from "../../a11y";
import { Popover } from "../../components/Popover";
import type { ReviewStatus } from "../../contracts/collection";
import { Icon } from "../../icons";
import { useTimezone } from "../../state/hooks";
import { useAppStore } from "../../state/store";
import { emit, filterApplied } from "../../telemetry/telemetry";
import { REVIEW_LABELS } from "../grid/columns/common";
import { DEFAULT_PRESET, DENSITY_LABELS, PRESET_LABELS } from "../grid/types";
import { CommitInput } from "./CommitInput";
import { rememberRange, saveCondition } from "./conditionMemory";
import { useConditionPanel } from "./conditionPanel";
import {
  DisplaySection,
  type DisplaySettings,
  FilterPopoverBody,
  FlagConditions,
  SavedConditions,
  STATUS_ORDER,
} from "./FilterPopover";
import { activeChips, type FilterChip, hasActiveFilters, removeChip } from "./filterModel";
import { type FilterReport, filterReportScope, useFilterStore } from "./filterStore";
import { artifactTypeLabel } from "./typeLabels";
import "./filters.css";

const SEARCH_DEBOUNCE_MS = 200;

/** Toolbar of a stage (visual-polish S2): 탐색 = full filter popover, 검토 / 보고 = their own controls. */
export type FilterBarVariant = "explore" | "review" | "report";

export interface FilterBarProps {
  filterRef: RefObject<HTMLInputElement | null>;
  query: string;
  onQuery: (q: string) => void;
  onReturnToGrid: () => void;
  variant?: FilterBarVariant;
  /** 검토: the board's review status (route `status`) and its setter. */
  reviewStatus?: ReviewStatus;
  onReviewStatus?: (status: ReviewStatus | undefined) => void;
  /** 보고: the output kinds the loaded rows carry (종류 choices). */
  kindOptions?: string[];
  /** Controls placed before the search field (the view switch of the column view). */
  lead?: ReactNode;
  /** Collection-specific controls after the search field (문서: "일치만"). */
  extra?: ReactNode;
  /** 열 구성 / 밀도, set inside the 조건 panel (U-F1). */
  display?: DisplaySettings;
  /** Result count at the row's end. */
  resultCount?: { count: number | null; loading: boolean };
  /** Overflow at the row's end (열 선택 · 열 필터). */
  trailing?: ReactNode;
  /** Event-log channel group labels of the run (`/tree` `channel_groups`) for the 채널 chip. */
  channelGroupLabels?: Readonly<Record<string, string>>;
}

/** One chip of the 조건 줄: the text opens the panel, × removes the condition. */
interface RowChip {
  id: string;
  label: string;
  remove: () => void;
}

/** Mount count of the panel command, the remembered time range and the focus hand-back on close. */
function usePanelLifecycle(popoverOpen: boolean, triggerRef: RefObject<HTMLButtonElement | null>): void {
  // The command (key F) needs a mounted 조건 줄; the panel starts closed on every grid.
  useEffect(() => {
    useConditionPanel.setState((s) => ({ mounted: s.mounted + 1, open: false }));
    return () => useConditionPanel.setState((s) => ({ mounted: Math.max(0, s.mounted - 1), open: false }));
  }, []);
  // Closed by the command (F again) while focus was inside: hand focus back to the 조건 button.
  const wasOpen = useRef(false);
  useEffect(() => {
    if (wasOpen.current && !popoverOpen) {
      // Remember the time range the panel closed with (최근 3개, U-F8) — not every keystroke of a
      // half-typed datetime field.
      const { from, to } = useFilterStore.getState().filters;
      if (from || to) rememberRange({ from, to });
      const active = document.activeElement;
      if (!active || active === document.body || !active.isConnected) triggerRef.current?.focus();
    }
    wasOpen.current = popoverOpen;
  }, [popoverOpen, triggerRef]);
}

/** The search box text, committed to `onQuery` on a debounce; follows external query changes. */
function useCommittedText(query: string, onQuery: (q: string) => void) {
  const [text, setText] = useState(query);
  const lastCommitted = useRef(query);
  useEffect(() => {
    if (query !== lastCommitted.current) {
      lastCommitted.current = query;
      setText(query);
    }
  }, [query]);
  useEffect(() => {
    if (text === lastCommitted.current) return;
    const timer = setTimeout(() => {
      lastCommitted.current = text;
      onQuery(text);
    }, SEARCH_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [text, onQuery]);
  return { text, setText, lastCommitted };
}

function displaySettingChips(display: DisplaySettings | undefined): RowChip[] {
  const displayChips: RowChip[] = [];
  if (display && display.preset !== DEFAULT_PRESET) {
    displayChips.push({
      id: "display:preset",
      label: `열 구성 ${PRESET_LABELS[display.preset]}`,
      remove: () => display.onPreset(DEFAULT_PRESET),
    });
  }
  if (display && display.density !== "default") {
    displayChips.push({
      id: "display:density",
      label: `밀도 ${DENSITY_LABELS[display.density]}`,
      remove: () => display.onDensity("default"),
    });
  }
  return displayChips;
}

export function FilterBar(props: FilterBarProps) {
  const { query, onQuery, variant = "explore", display } = props;
  const filters = useFilterStore((s) => s.filters);
  const report = useFilterStore((s) => s.report);
  const tagOptions = useFilterStore((s) => s.tagOptions);
  const patch = useFilterStore((s) => s.patchFilters);
  const setFilters = useFilterStore((s) => s.setFilters);
  const clear = useFilterStore((s) => s.clearFilters);
  const popoverOpen = useConditionPanel((s) => s.open);
  const setPopoverOpen = useConditionPanel((s) => s.setOpen);
  const { timezone } = useTimezone();

  const triggerRef = useRef<HTMLButtonElement>(null);
  const popoverId = useId();
  const tagListId = useId();
  const statusId = useId();
  const kindId = useId();

  usePanelLifecycle(popoverOpen, triggerRef);
  const { text, setText, lastCommitted } = useCommittedText(query, onQuery);

  // 보고: the type filter is the output kind (종류).
  const chipLabel = (chip: FilterChip) =>
    variant === "report" && chip.key === "type" ? `종류 ${chip.value ?? ""}` : chip.label;
  const chips: RowChip[] = activeChips(filters, (s) => REVIEW_LABELS[s], {
    channelGroupLabels: props.channelGroupLabels,
    timezone,
    typeLabel: artifactTypeLabel,
  }).map((chip) => ({
    id: `${chip.key}:${chip.value ?? ""}`,
    label: chipLabel(chip),
    remove: () => setFilters(removeChip(filters, chip)),
  }));
  // 표시 settings (열 구성 · 밀도) are not conditions: their own chips, outside the count / label.
  const displayChips = displaySettingChips(display);
  const filtersActive = hasActiveFilters(filters);
  const anyActive = filtersActive || query.trim() !== "";
  const count = chips.length;
  const statusText = filterStatusText(report, filtersActive);
  const result = props.resultCount;
  const resultText = !result
    ? ""
    : result.count === null
      ? result.loading
        ? "세는 중…"
        : ""
      : `${result.count.toLocaleString("ko-KR")}건`;

  const openPanel = () => setPopoverOpen(true);
  const appliedSummary = chips.length
    ? `${chips[0]?.label ?? ""}${chips.length > 1 ? ` 외 ${chips.length - 1}` : ""}`
    : "";

  return (
    <search className="filter-bar" aria-label="조건" data-variant={variant}>
      <div className="filter-row">
        {props.lead}
        <label className="filter-field filter-search">
          {/* The scope, not just "검색어": this box filters the open list (console complexity review). */}
          <span className="sr-only">이 목록에서 찾기</span>
          <Icon name="search" className="filter-search-icon" />
          <input
            ref={props.filterRef}
            type="search"
            value={text}
            placeholder="이 목록에서 찾기 ( / )"
            aria-keyshortcuts="/"
            onChange={(event) => {
              const value = event.target.value;
              setText(value);
              // WHY: A completed paste can filter evidence immediately because no keystrokes are pending for that paste.
              const input = event.nativeEvent as InputEvent;
              if (
                input.inputType === "insertFromPaste" &&
                !input.isComposing &&
                lastCommitted.current !== value
              ) {
                lastCommitted.current = value;
                onQuery(value);
              }
            }}
            onKeyDown={(event) => {
              if (event.key === "Escape") {
                event.preventDefault();
                if (text) setText("");
                else props.onReturnToGrid();
              } else if (event.key === "Enter") {
                event.preventDefault();
                lastCommitted.current = text;
                onQuery(text);
                props.onReturnToGrid();
              }
            }}
          />
        </label>

        {props.extra}

        {variant === "review" ? (
          <>
            <label className="filter-field filter-select" htmlFor={statusId}>
              <span>판정</span>
              <select
                id={statusId}
                value={props.reviewStatus ?? ""}
                onChange={(event) =>
                  props.onReviewStatus?.((event.target.value || undefined) as ReviewStatus | undefined)
                }
              >
                <option value="">전체</option>
                {STATUS_ORDER.map((status) => (
                  <option key={status} value={status}>
                    {REVIEW_LABELS[status]}
                  </option>
                ))}
              </select>
            </label>
            <CommitInput
              label="태그"
              value=""
              clearOnEnter
              list={tagListId}
              className="filter-narrow"
              placeholder="태그 (Enter)"
              onCommit={(value) => {
                if (value && !filters.tags.includes(value)) patch({ tags: [...filters.tags, value] });
              }}
            />
            <datalist id={tagListId}>
              {tagOptions.map((tag) => (
                <option key={tag} value={tag} />
              ))}
            </datalist>
          </>
        ) : null}

        {variant === "report" ? (
          <label className="filter-field filter-select" htmlFor={kindId}>
            <span>종류</span>
            <select
              id={kindId}
              value={filters.types.length === 1 ? filters.types[0] : ""}
              onChange={(event) => patch({ types: event.target.value ? [event.target.value] : [] })}
            >
              <option value="">전체</option>
              {[...new Set([...(props.kindOptions ?? []), ...filters.types])].map((kind) => (
                <option key={kind} value={kind}>
                  {kind}
                </option>
              ))}
            </select>
          </label>
        ) : null}

        <span className="popover-anchor">
          <button
            ref={triggerRef}
            type="button"
            className="grid-btn filter-trigger"
            aria-haspopup="dialog"
            aria-expanded={popoverOpen}
            aria-controls={popoverOpen ? popoverId : undefined}
            aria-keyshortcuts="F"
            title={
              count
                ? `조건 — ${chips.map((chip) => chip.label).join(" · ")} (F)`
                : "조건 — 검색 조건·특이사항·열 구성·밀도 (F)"
            }
            data-testid="filter-popover-button"
            onClick={() => setPopoverOpen(!popoverOpen)}
          >
            <Icon name="filter" />
            {count ? (
              // An applied condition replaces the label (U-F8, bold); the name keeps "조건".
              <>
                <span>조건</span>
                <span className="sr-only">: {appliedSummary}</span>
              </>
            ) : (
              <span>조건</span>
            )}
            {count ? (
              <>
                <span className="filter-count" aria-hidden="true">
                  {count}
                </span>
                <span className="sr-only">{count}개 적용</span>
              </>
            ) : null}
          </button>
          <Popover
            id={popoverId}
            open={popoverOpen}
            onClose={() => setPopoverOpen(false)}
            triggerRef={triggerRef}
            label="조건"
            // Opens leftwards from the button: the grid pane clips anything past its right edge.
            align="start"
            className="filter-popover"
            initialFocus=".filter-popover-title"
          >
            <h2 className="filter-popover-title" tabIndex={-1}>
              조건
            </h2>
            {variant === "explore" ? <FilterPopoverBody tagListId={tagListId} /> : null}
            {variant === "explore" ? <FlagConditions /> : null}
            {variant === "explore" ? (
              <SavedConditions
                onApply={(saved) => {
                  // WHY: Only the timeline listing schema supports `family`; retaining it elsewhere would show an unapplied filter.
                  const offTimeline = useAppStore.getState().route.collection !== "timeline";
                  const dropFamily = offTimeline && Boolean(saved.filters.family?.length);
                  setFilters({
                    ...saved.filters,
                    columns: filters.columns,
                    ...(dropFamily ? { family: undefined } : {}),
                  });
                  announce(
                    `저장한 조건을 적용했습니다: ${saved.name}${dropFamily ? " (계열 조건은 타임라인에서만 적용됩니다)" : ""}`,
                  );
                }}
              />
            ) : null}
            {display ? <DisplaySection display={display} /> : null}
            {statusText ? <p className="filter-status">{statusText}</p> : null}
            {/* Sticky footer (review #10): conditions apply as they change (URL stays the
                source of truth); 적용 (N) closes with the count, 초기화 clears them. */}
            <div className="popover-actions filter-popover-footer">
              {variant === "explore" ? (
                <button
                  type="button"
                  className="button ghost"
                  onClick={() => {
                    setFilters({
                      ...filters,
                      from: undefined,
                      to: undefined,
                      statuses: [],
                      types: [],
                      tags: [],
                      ext: [],
                      path: "",
                      flags: [],
                      flagGrade: undefined,
                      weekdays: undefined,
                      hours: undefined,
                      offhours: undefined,
                      partial: undefined,
                      content: undefined,
                      geo: undefined,
                    });
                    emit(filterApplied("clear", filterReportScope(report), 0));
                  }}
                >
                  초기화
                </button>
              ) : null}
              <button
                type="button"
                className="button primary"
                data-testid="filter-apply"
                onClick={() => {
                  setPopoverOpen(false);
                  triggerRef.current?.focus();
                }}
              >
                닫기{count ? ` (적용 ${count})` : ""}
              </button>
            </div>
          </Popover>
        </span>

        {displayChips.length ? (
          <ul className="filter-chips filter-display-chips" aria-label="표시 설정">
            {displayChips.map((chip) => (
              <li key={chip.id} className="filter-chip chip is-display">
                <button
                  data-testid="filter-bar.button.open-panel"
                  type="button"
                  className="chip-open"
                  title="조건 패널의 표시 설정 열기"
                  onClick={openPanel}
                >
                  {chip.label}
                </button>
                <button
                  data-testid="filter-bar.button.chip-remove"
                  type="button"
                  className="chip-remove"
                  aria-label={`${chip.label} 기본값으로 되돌리기`}
                  onClick={chip.remove}
                >
                  <Icon name="close" />
                </button>
              </li>
            ))}
          </ul>
        ) : null}
        {chips.length ? (
          <ul className="filter-chips" aria-label="적용된 조건">
            {chips.map((chip) => (
              <li key={chip.id} className="filter-chip chip">
                <button
                  data-testid="filter-bar.button.open-panel-2"
                  type="button"
                  className="chip-open"
                  title="조건 패널 열기"
                  onClick={openPanel}
                >
                  {chip.label}
                </button>
                <button
                  data-testid="filter-bar.button.chip-remove-2"
                  type="button"
                  className="chip-remove"
                  aria-label={`${chip.label} 조건 제거`}
                  onClick={chip.remove}
                >
                  <Icon name="close" />
                </button>
              </li>
            ))}
          </ul>
        ) : null}
        {variant === "explore" && filtersActive ? (
          <button
            type="button"
            className="grid-btn grid-btn-quiet"
            data-testid="filter-save"
            title="지금 조건을 저장해 조건 패널의 '저장한 조건'에서 다시 적용합니다"
            onClick={() => {
              const name = chips
                .map((chip) => chip.label)
                .join(" · ")
                .slice(0, 80);
              saveCondition(name, filters);
              window.dispatchEvent(new Event("rapidtriage:conditions-saved"));
              announce(`조건을 저장했습니다: ${name}`);
            }}
          >
            조건 저장
          </button>
        ) : null}
        {anyActive ? (
          <button
            type="button"
            className="grid-btn grid-btn-quiet filter-reset"
            onClick={() => {
              clear();
              setText("");
              lastCommitted.current = "";
              onQuery("");
              emit(filterApplied("clear", filterReportScope(report), 0));
            }}
          >
            조건 지우기
          </button>
        ) : null}
        <span className="filter-row-end">
          {resultText ? (
            <span className="filter-result" title={statusText || undefined} data-testid="filter-result-count">
              {resultText}
            </span>
          ) : null}
          {props.trailing}
        </span>
      </div>
    </search>
  );
}

/** The filter scope sentence (server vs loaded-row filters, result count); shown in the panel. */
export function filterStatusText(report: FilterReport | null, active: boolean): string {
  if (!active || !report) return "";
  const parts: string[] = [];
  if (report.scope) parts.push(report.scope);
  if (report.serverLabels.length) parts.push(`서버 필터: ${report.serverLabels.join("·")}`);
  if (report.clientLabels.length)
    parts.push(
      `불러온 ${report.loaded.toLocaleString("ko-KR")}행에서만 적용: ${report.clientLabels.join("·")}`,
    );
  // Server filters only: the server's own count (`matched`), or "n건 이상" while it is not final.
  if (!report.clientLabels.length && report.matched !== undefined) {
    parts.push(
      report.matched === null
        ? `결과 ${report.loaded.toLocaleString("ko-KR")}건 이상`
        : `결과 ${report.matched.toLocaleString("ko-KR")}건`,
    );
  } else parts.push(`결과 ${report.shown.toLocaleString("ko-KR")}건`);
  return (
    parts.join(" · ") +
    (report.capped ? " · 일부만 불러왔습니다 (범위를 좁히거나 서버 필터를 사용하세요)" : "") +
    (report.truncated ? " · 서버 결과가 상한으로 잘렸습니다" : "")
  );
}
