import { useEffect, useId, useState } from "react";
import { announce } from "../../a11y";
import { VerdictShape } from "../../components/VerdictGlyph";
import type { ReviewStatus } from "../../contracts/collection";
import { Icon } from "../../icons";
import { shownPath } from "../../state/evidenceView";
import { useTimezone } from "../../state/hooks";
import { useAppStore } from "../../state/store";
import { emit, filterApplied } from "../../telemetry/telemetry";
import { zoneName } from "../../utils/time";
import { type Grade, useCatalog } from "../flags/catalog";
import { REVIEW_LABELS } from "../grid/columns/common";
import { DENSITY_LABELS, type Density, type GridPreset, PRESET_LABELS } from "../grid/types";
import { CaseQuickRanges } from "./CaseQuickRanges";
import { CommitInput } from "./CommitInput";
import { ClockSection, IncidentRange, ResultSection } from "./ConditionSections";
import {
  recentRanges,
  removeSavedCondition,
  type SavedCondition,
  savedConditions,
  type TimeRange,
} from "./conditionMemory";
import { FilterDateTime } from "./FilterDateTime";
import { timeRangeText } from "./filterModel";
import { filterReportCount, filterReportScope, useFilterStore } from "./filterStore";
import { orderedRange } from "./rowConditions";
import { typeOptionsFor } from "./typeLabels";

export const STATUS_ORDER: ReviewStatus[] = ["relevant", "needs-review", "excluded", "include-in-report"];

/** WHY: evidence rules one list shows; the rest is counted under it. */
const RULE_LIST_LIMIT = 40;
const REVERSED_RANGE_MESSAGE = "시작이 종료보다 늦어 두 시각을 바꿔 적용합니다.";

function toggle<T extends string>(list: T[], value: T): T[] {
  return list.includes(value) ? list.filter((v) => v !== value) : [...list, value];
}

/** Popover body (탐색): time range, type, status, tag, extension, path. */
export function FilterPopoverBody({ tagListId }: { tagListId: string }) {
  const filters = useFilterStore((s) => s.filters);
  const typeOptions = useFilterStore((s) => s.typeOptions);
  const tagOptions = useFilterStore((s) => s.tagOptions);
  const patch = useFilterStore((s) => s.patchFilters);
  const typeCounts = useFilterStore((s) => s.typeCounts);
  const report = useFilterStore((s) => s.report);
  const onConditionApplied = () =>
    emit(filterApplied("condition", filterReportScope(report), filterReportCount(report)));
  const [typeQuery, setTypeQuery] = useState("");
  const { timezone } = useTimezone();
  const { reversed } = orderedRange(filters.from, filters.to);
  useEffect(() => {
    if (reversed) announce(REVERSED_RANGE_MESSAGE);
  }, [reversed]);
  const types = [...new Set([...typeOptions, ...filters.types])].sort((a, b) => a.localeCompare(b, "ko"));
  const shownTypes = typeOptionsFor(types, typeCounts, typeQuery);
  return (
    <>
      <fieldset className="popover-section" aria-label="시간 범위">
        {/* The inputs read and show the display zone, like the grid's 시각 column. */}
        <legend className="popover-title">시간 범위 ({zoneName(timezone)})</legend>
        <CaseQuickRanges />
        <IncidentRange />
        <RecentRanges onPick={(range) => patch({ from: range.from, to: range.to })} />
        {/* One column (review #10): a datetime field needs the popover's full width. */}
        <div className="filter-range">
          <FilterDateTime
            caption="시작"
            data-testid="filter-popover-body.input.patch"
            label="시작 시각"
            value={filters.from}
            timezone={timezone}
            max={filters.to}
            onChange={(from) => patch({ from })}
          />
          <FilterDateTime
            caption="종료"
            data-testid="filter-popover-body.input.patch-2"
            label="종료 시각"
            value={filters.to}
            timezone={timezone}
            min={filters.from}
            onChange={(to) => patch({ to })}
          />
        </div>
        {reversed ? <p className="filter-empty">{REVERSED_RANGE_MESSAGE}</p> : null}
      </fieldset>

      <ClockSection />
      <ResultSection />

      <fieldset className="popover-section" aria-label="아티팩트 유형">
        <legend className="popover-title">유형</legend>
        {types.length === 0 ? <span className="filter-empty">불러온 행에 유형이 없습니다.</span> : null}
        {types.length > 0 ? (
          <input
            type="search"
            className="filter-type-search"
            aria-label="유형 검색"
            placeholder="유형 검색"
            value={typeQuery}
            onChange={(event) => setTypeQuery(event.target.value)}
          />
        ) : null}
        {/* Korean name 13px + id in mono 11px, the loaded-row count right-aligned (review #10). */}
        <div className="filter-checklist">
          {types.length > 0 && shownTypes.length === 0 ? (
            <span className="filter-empty">일치하는 유형이 없습니다.</span>
          ) : null}
          {shownTypes.map((type) => (
            <label key={type.id} className="filter-type-option">
              <input
                type="checkbox"
                checked={filters.types.includes(type.id)}
                onChange={() => {
                  patch({ types: toggle(filters.types, type.id) });
                  onConditionApplied();
                }}
              />
              <span className="filter-type-text">
                {type.label ? <span className="filter-type-label">{type.label}</span> : null}
                <span className="filter-type-id mono">{type.id}</span>
              </span>
              {type.count !== undefined ? (
                <span
                  className="filter-type-count"
                  title={`불러온 행 ${type.count.toLocaleString("ko-KR")}개`}
                >
                  {type.count.toLocaleString("ko-KR")}
                </span>
              ) : null}
            </label>
          ))}
        </div>
      </fieldset>

      <fieldset className="popover-section" aria-label="태그·상태">
        <legend className="popover-title">상태</legend>
        <div className="segmented filter-status-grid">
          {STATUS_ORDER.map((status) => (
            <button
              key={status}
              type="button"
              aria-pressed={filters.statuses.includes(status)}
              aria-label={`상태 필터: ${REVIEW_LABELS[status]}`}
              onClick={() => patch({ statuses: toggle(filters.statuses, status) })}
            >
              <VerdictShape status={status} />
              {REVIEW_LABELS[status]}
            </button>
          ))}
        </div>
      </fieldset>

      <div className="popover-section filter-grid">
        <CommitInput
          label="태그"
          value=""
          clearOnEnter
          stacked
          list={tagListId}
          placeholder="태그 추가 (Enter)"
          onCommit={(value) => {
            if (value && !filters.tags.includes(value)) {
              patch({ tags: [...filters.tags, value] });
              onConditionApplied();
            }
          }}
        />
        <datalist id={tagListId}>
          {tagOptions.map((tag) => (
            <option key={tag} value={tag} />
          ))}
        </datalist>
        <CommitInput
          label="확장자"
          value=""
          clearOnEnter
          stacked
          placeholder="docx (Enter)"
          onCommit={(value) => {
            const ext = value.trim().replace(/^\.+/, "").toLowerCase();
            if (ext && !filters.ext.includes(ext)) {
              patch({ ext: [...filters.ext, ext] });
              onConditionApplied();
            }
          }}
        />
        <CommitInput
          label="경로 포함"
          value={shownPath(filters.path)}
          stacked
          className="filter-wide"
          placeholder="경로 일부"
          onCommit={(value) => {
            patch({ path: value.trim() });
            onConditionApplied();
          }}
        />
      </div>
    </>
  );
}

/** Display settings moved into the 조건 panel (U-F1): column preset and row density. */
export interface DisplaySettings {
  preset: GridPreset;
  onPreset: (preset: GridPreset) => void;
  density: Density;
  onDensity: (density: Density) => void;
}

const GRADE_CHOICES: Array<{ value: Grade | undefined; label: string }> = [
  { value: undefined, label: "전체" },
  { value: "A", label: "A" },
  { value: "B", label: "B 이상" },
  { value: "C", label: "C 이상" },
];

/** 특이사항 conditions: minimum grade + specific rules (URL `flag_grade=` / `flag=`). */
export function FlagConditions() {
  const filters = useFilterStore((s) => s.filters);
  const patch = useFilterStore((s) => s.patchFilters);
  const report = useFilterStore((s) => s.report);
  const onFlagApplied = () =>
    emit(filterApplied("flag", filterReportScope(report), filterReportCount(report)));
  const catalog = useCatalog();
  const [query, setQuery] = useState("");
  const selected = filters.flags ?? [];
  const needle = query.trim().toLocaleLowerCase("ko-KR");
  const rules = catalog.rules.filter(
    (rule) =>
      selected.includes(rule.id) ||
      (needle !== "" &&
        (rule.label_ko.toLocaleLowerCase("ko-KR").includes(needle) ||
          rule.id.toLowerCase().includes(needle))),
  );
  return (
    <fieldset className="popover-section" aria-label="특이사항">
      <legend className="popover-title">특이사항</legend>
      <div className="segmented filter-segment">
        {GRADE_CHOICES.map((choice) => (
          <button
            key={choice.label}
            type="button"
            aria-pressed={filters.flagGrade === choice.value}
            onClick={() => {
              patch({ flagGrade: choice.value });
              onFlagApplied();
            }}
          >
            {choice.label}
          </button>
        ))}
      </div>
      <input
        type="search"
        className="filter-type-search"
        aria-label="특이사항 지표 검색"
        placeholder="지표 검색 (예: 로그 삭제)"
        value={query}
        onChange={(event) => setQuery(event.target.value)}
      />
      <div className="filter-checklist">
        {needle && rules.length === 0 ? (
          <span className="filter-empty">일치하는 지표가 없습니다.</span>
        ) : null}
        {rules.slice(0, RULE_LIST_LIMIT).map((rule) => (
          <label key={rule.id} className="filter-type-option">
            <input
              type="checkbox"
              checked={selected.includes(rule.id)}
              onChange={() => {
                patch({
                  flags: selected.includes(rule.id)
                    ? selected.filter((id) => id !== rule.id)
                    : [...selected, rule.id],
                });
                onFlagApplied();
              }}
            />
            <span className="filter-type-text">
              <span className="filter-type-label">
                {rule.grade} · {rule.label_ko}
                {rule.status === "unsupported" ? " (판정 안 함: 수집하지 않는 값)" : ""}
              </span>
              <span className="filter-type-id mono">{rule.id}</span>
            </span>
          </label>
        ))}
        {rules.length > RULE_LIST_LIMIT ? (
          <span className="filter-empty">
            외 {rules.length - RULE_LIST_LIMIT}개 지표가 더 일치합니다. 검색어를 좁히세요.
          </span>
        ) : null}
      </div>
    </fieldset>
  );
}

/** The three most recent time ranges (U-F8): one click re-applies one. */
function RecentRanges({ onPick }: { onPick: (range: TimeRange) => void }) {
  const [ranges] = useState(recentRanges);
  const { timezone } = useTimezone();
  if (!ranges.length) return null;
  return (
    <div className="filter-recent">
      <span className="filter-range-label">최근</span>
      {ranges.map((range) => {
        const text = timeRangeText(range.from, range.to, timezone);
        return (
          <button
            key={`${range.from ?? ""}|${range.to ?? ""}`}
            type="button"
            className="grid-btn grid-btn-quiet"
            aria-label={`최근 시간 범위 적용: ${text}`}
            onClick={() => onPick(range)}
          >
            {text}
          </button>
        );
      })}
    </div>
  );
}

/** Saved condition sets (U-F8 "조건 저장"): apply one, or delete it. */
export function SavedConditions({ onApply }: { onApply: (saved: SavedCondition) => void }) {
  const [list, setList] = useState(savedConditions);
  const onTimeline = useAppStore((s) => s.route.collection === "timeline");
  const noteId = useId();
  useEffect(() => {
    const refresh = () => setList(savedConditions());
    window.addEventListener("rapidtriage:conditions-saved", refresh);
    return () => window.removeEventListener("rapidtriage:conditions-saved", refresh);
  }, []);
  if (!list.length) return null;
  return (
    <fieldset className="popover-section" aria-label="저장한 조건">
      <legend className="popover-title">저장한 조건</legend>
      <ul className="filter-saved">
        {list.map((saved, index) => {
          const familyOff = !onTimeline && Boolean(saved.filters.family?.length);
          return (
            <li key={saved.name} className="filter-saved-item">
              <button
                type="button"
                className="grid-btn grid-btn-quiet"
                aria-describedby={familyOff ? `${noteId}-${index}` : undefined}
                onClick={() => onApply(saved)}
              >
                {saved.name}
              </button>
              {familyOff ? (
                <span id={`${noteId}-${index}`} className="filter-empty">
                  계열 조건은 타임라인에서만 적용됩니다
                </span>
              ) : null}
              <button
                type="button"
                className="chip-remove"
                aria-label={`${saved.name} 저장한 조건 삭제`}
                onClick={() => setList(removeSavedCondition(saved.name))}
              >
                <Icon name="close" />
              </button>
            </li>
          );
        })}
      </ul>
    </fieldset>
  );
}

export function DisplaySection({ display }: { display: DisplaySettings }) {
  const report = useFilterStore((s) => s.report);
  const onDisplayApplied = () =>
    emit(filterApplied("display", filterReportScope(report), filterReportCount(report)));
  return (
    <fieldset className="popover-section filter-display" aria-label="표시">
      <legend className="popover-title">표시</legend>
      <div className="filter-display-row">
        <label className="grid-select">
          <span>열 구성</span>
          <select
            value={display.preset}
            onChange={(event) => {
              display.onPreset(event.target.value as GridPreset);
              onDisplayApplied();
            }}
          >
            {(Object.keys(PRESET_LABELS) as GridPreset[]).map((id) => (
              <option key={id} value={id}>
                {PRESET_LABELS[id]}
              </option>
            ))}
          </select>
        </label>
        <label className="grid-select">
          <span>밀도</span>
          <select
            value={display.density}
            onChange={(event) => {
              display.onDensity(event.target.value as Density);
              onDisplayApplied();
            }}
          >
            {(Object.keys(DENSITY_LABELS) as Density[]).map((id) => (
              <option key={id} value={id}>
                {DENSITY_LABELS[id]}
              </option>
            ))}
          </select>
        </label>
      </div>
    </fieldset>
  );
}
