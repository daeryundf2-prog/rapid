import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type RefObject, useId, useRef, useState } from "react";
import { ensureCaseDb, saveSearch } from "../../api/caseDb";
import { listKeywordPacks, SEARCH_SOURCES } from "../../api/keywordPacks";
import { Popover } from "../../components/Popover";
import { WaitPanel } from "../../components/WaitPanel";
import { Icon } from "../../icons";
import { useCaseDialogs } from "./dialogs";
import { ErrorText } from "./ErrorText";
import { ReasonButton } from "./ReasonButton";
import { useSearchState } from "./searchState";
import "./case.css";

const loadQuestionPacks = () => import("../../api/questionPacks");
const NO_KEYWORDS: string[] = [];

function toggle(list: string[], value: string, on: boolean): string[] {
  return on ? [...list.filter((v) => v !== value), value] : list.filter((v) => v !== value);
}

/**
 * WHY: S1's top-bar search keeps its options in `useSearchState`, and the grid's search request is
 * built from that state (`app/gridBridge.ts`); this popover only edits it, so the request format has
 * one owner. Mount it next to the search input: `<SearchOptionsButton runId={runId} />`.
 */
export function SearchOptionsButton({ runId }: { runId: string | null }) {
  const open = useSearchState((s) => s.popoverOpen);
  const setOpen = useSearchState((s) => s.setPopoverOpen);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const popoverId = useId();
  return (
    <span className="search-options-anchor">
      {/* Folded into the search field (visual-polish S7): an icon button at the input's end. */}
      <ReasonButton
        ref={triggerRef}
        className="search-options-trigger"
        aria-label="검색 옵션"
        aria-expanded={open}
        aria-haspopup="dialog"
        aria-controls={open && runId ? popoverId : undefined}
        reason={runId ? undefined : "열린 케이스가 없습니다"}
        onPointerEnter={runId ? () => void loadQuestionPacks().catch(() => {}) : undefined}
        onClick={() => setOpen(!open)}
      >
        <Icon name="filter" />
      </ReasonButton>
      {open && runId && (
        <SearchOptionsPopover
          id={popoverId}
          runId={runId}
          triggerRef={triggerRef}
          onClose={() => {
            setOpen(false);
            triggerRef.current?.focus();
          }}
        />
      )}
    </span>
  );
}

/**
 * The options panel sits on the shared Popover (review B2-9): first option focused on open,
 * Tab / Shift+Tab stay inside, Esc returns to the trigger, a press outside — including on
 * another popover's trigger — closes it.
 */
export function SearchOptionsPopover({
  runId,
  onClose,
  id,
  triggerRef,
}: {
  runId: string;
  onClose: () => void;
  id: string;
  triggerRef: RefObject<HTMLElement | null>;
}) {
  const queryClient = useQueryClient();
  const options = useSearchState((s) => s.options);
  // Only a draft made for this run is saved here: case A's question never lands in case B (D30-6).
  const keywords = useSearchState((s) => (s.runId === runId ? s.keywords : NO_KEYWORDS));
  const patch = useSearchState((s) => s.patchOptions);
  const reset = useSearchState((s) => s.resetOptions);
  const applyQuestion = useSearchState((s) => s.applyQuestion);
  const [saveName, setSaveName] = useState("");
  const [chosenId, setChosenId] = useState("");
  const packs = useQuery({ queryKey: ["keyword-packs"], queryFn: listKeywordPacks, retry: false });
  const questions = useQuery({
    queryKey: ["question-packs"],
    queryFn: async () => (await loadQuestionPacks()).listQuestionPacks(),
    retry: false,
  });
  const chosenQuestion = questions.data?.packs.find((pack) => pack.id === chosenId);

  const save = useMutation({
    mutationFn: async () => {
      const db = await ensureCaseDb(runId);
      return saveSearch({
        database: db.database,
        case_id: db.case_id,
        name: saveName.trim(),
        keywords,
        limit: options.limit,
        sources: options.sources,
        created_by: "web-ui",
      });
    },
    onSuccess: () => {
      setSaveName("");
      void queryClient.invalidateQueries({ queryKey: ["saved-searches", runId] });
      void queryClient.invalidateQueries({ queryKey: ["review-counts", runId] });
    },
  });

  const saveReason = !keywords.length
    ? "저장할 검색어가 없습니다. 먼저 검색어를 입력하세요."
    : !saveName.trim()
      ? "검색 이름을 입력하세요."
      : undefined;

  return (
    <Popover
      id={id}
      open
      onClose={onClose}
      triggerRef={triggerRef}
      label="검색 옵션"
      align="end"
      className="search-options-popover"
    >
      <div className="case-field">
        <label htmlFor="so-question">질문으로 시작</label>
        <select
          id="so-question"
          value={chosenId}
          onChange={(e) => {
            setChosenId(e.target.value);
            const chosen = questions.data?.packs.find((pack) => pack.id === e.target.value);
            if (chosen) applyQuestion(chosen, runId);
          }}
        >
          <option value="">질문 고르기…</option>
          {questions.data?.categories.map((category) => (
            <optgroup key={category} label={category}>
              {questions.data?.packs
                .filter((pack) => pack.category === category)
                .map((pack) => (
                  <option key={pack.id} value={pack.id}>
                    {pack.question}
                  </option>
                ))}
            </optgroup>
          ))}
        </select>
        {questions.isError && <span className="error-text">질문 팩을 불러오지 못했습니다.</span>}
        {chosenQuestion ? (
          <p className="case-reason">
            {chosenQuestion.note || "질문의 키워드를 검색어로 넣었습니다."} 검색어{" "}
            {chosenQuestion.expanded_keywords.length}개.
          </p>
        ) : null}
      </div>
      <div className="case-field">
        <label htmlFor="so-mode">검색 방식</label>
        <select
          id="so-mode"
          value={options.mode}
          onChange={(e) => patch({ mode: e.target.value as "exact" | "fuzzy" | "regex" })}
        >
          <option value="exact">정확히 일치</option>
          <option value="fuzzy">유사 일치</option>
          <option value="regex">정규식</option>
        </select>
      </div>
      {options.mode === "fuzzy" && (
        <div className="case-field">
          <label htmlFor="so-fuzzy">허용 편집 거리 (0-2)</label>
          <input
            id="so-fuzzy"
            type="number"
            min={0}
            max={2}
            value={options.fuzzyDistance}
            onChange={(e) => patch({ fuzzyDistance: Math.min(2, Math.max(0, Number(e.target.value) || 0)) })}
          />
        </div>
      )}
      <fieldset className="case-field">
        <legend>검색 범위</legend>
        <div className="case-radio-group">
          {SEARCH_SOURCES.map((source) => (
            <label key={source.id} className="case-option">
              <input
                data-testid="search-options-popover.checkbox.patch"
                type="checkbox"
                checked={options.sources.includes(source.id)}
                onChange={(e) => patch({ sources: toggle(options.sources, source.id, e.target.checked) })}
              />
              {source.label}
            </label>
          ))}
        </div>
      </fieldset>
      <div className="case-field">
        <label htmlFor="so-ext">확장자 (쉼표로 구분)</label>
        <input
          id="so-ext"
          type="text"
          value={options.extensions.join(",")}
          onChange={(e) =>
            patch({
              extensions: e.target.value
                .split(",")
                .map((v) => v.trim())
                .filter(Boolean),
            })
          }
        />
      </div>
      <div className="case-field">
        <label htmlFor="so-path">경로 포함 문자열</label>
        <input
          id="so-path"
          type="text"
          value={options.pathContains}
          onChange={(e) => patch({ pathContains: e.target.value })}
        />
      </div>
      <div className="case-field">
        <label htmlFor="so-prox">근접 검색 창 (0 = 사용 안 함)</label>
        <input
          id="so-prox"
          type="number"
          min={0}
          max={100}
          value={options.proximityWindow}
          onChange={(e) =>
            patch({ proximityWindow: Math.min(100, Math.max(0, Number(e.target.value) || 0)) })
          }
        />
      </div>
      <div className="case-radio-group">
        <label className="case-option">
          <input type="checkbox" checked={options.ocr} onChange={(e) => patch({ ocr: e.target.checked })} />
          OCR 텍스트 포함
        </label>
        <label className="case-option">
          <input
            type="checkbox"
            checked={options.hideKnownGood}
            onChange={(e) => patch({ hideKnownGood: e.target.checked })}
          />
          알려진 정상 항목 숨기기
        </label>
      </div>
      <div className="case-field">
        <span className="case-label">해시 목록</span>
        <button
          type="button"
          className="button"
          onClick={() => {
            onClose();
            useCaseDialogs.getState().openDialog("hash-lists");
          }}
        >
          해시 목록 열기…
        </button>
        {options.hideHashLists.length ? (
          <p className="case-reason">목록 {options.hideHashLists.length}개의 파일을 숨기고 있습니다.</p>
        ) : null}
      </div>
      <fieldset className="case-field">
        <legend>키워드 팩</legend>
        {packs.isPending && <WaitPanel label="키워드 팩을 불러오는 중…" />}
        {packs.isError && <span className="error-text">키워드 팩을 불러오지 못했습니다.</span>}
        {packs.data?.length === 0 && <span className="case-reason">사용 가능한 키워드 팩이 없습니다.</span>}
        {packs.data?.length ? (
          <div className="case-radio-group">
            {packs.data.map((pack) => (
              <label key={pack.name} className="case-option">
                <input
                  data-testid="search-options-popover.checkbox.patch-2"
                  type="checkbox"
                  checked={options.keywordPacks.includes(pack.name)}
                  onChange={(e) =>
                    patch({ keywordPacks: toggle(options.keywordPacks, pack.name, e.target.checked) })
                  }
                />
                {pack.label || pack.name}
              </label>
            ))}
          </div>
        ) : null}
      </fieldset>
      <div className="case-field">
        <label htmlFor="so-save-name">현재 검색 저장</label>
        <div className="search-save-row">
          <input
            id="so-save-name"
            type="text"
            value={saveName}
            placeholder="검색 이름"
            onChange={(e) => setSaveName(e.target.value)}
          />
          <ReasonButton reason={saveReason} onClick={() => save.mutate()}>
            저장
          </ReasonButton>
        </div>
        {save.error && (
          <ErrorText>{save.error instanceof Error ? save.error.message : "저장하지 못했습니다."}</ErrorText>
        )}
        {save.isSuccess && <p>검색을 저장했습니다.</p>}
      </div>
      <div className="popover-actions">
        <button type="button" className="button ghost" onClick={reset}>
          기본값
        </button>
        <button type="button" className="button" onClick={onClose}>
          닫기
        </button>
      </div>
    </Popover>
  );
}
