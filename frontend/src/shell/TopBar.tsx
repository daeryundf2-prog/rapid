import { type FormEvent, useEffect, useId, useState } from "react";
import { announce } from "../a11y";
import { COLLECTION_LABEL } from "../app/collections";
import { NO_RUN_REASON } from "../commands/builtin";
import { CommandButton } from "../commands/CommandButton";
import { focusGridWhenReady, GLOBAL_SEARCH_ID } from "../commands/paneFocus";
import { useCommandState } from "../commands/registry";
import { SearchOptionsButton } from "../features/case/SearchOptionsPopover";
import { formatSearchQuery, parseSearchQuery, useSearchState } from "../features/case/searchState";
import { useHashListNames, usesHashList } from "../features/search/hashLists";
import { shownQuery, typedQuery } from "../features/search/queryModel";
import { Icon } from "../icons";
import { keyLabel } from "../shortcuts";
import { useRoute } from "../state/hooks";
import { useAppStore } from "../state/store";
import { Brand } from "./BrandMark";
import { CasePickerCombobox } from "./CasePickerCombobox";
import { SettingsMenu } from "./SettingsMenu";
import { Slot } from "./slots";

const fieldText = (query: string, mode: string) => (mode === "exact" ? shownQuery(query) : query);

function GlobalSearch() {
  const { route, openCollection } = useRoute();
  const showNotice = useAppStore((s) => s.showNotice);
  const routedQuery = route.collection === "search" ? (route.q ?? "") : "";
  const byList = usesHashList(routedQuery);
  const { searchText } = useHashListNames(byList);
  const mode = useSearchState((s) => s.options.mode);
  const [value, setValue] = useState(byList ? "" : fieldText(routedQuery, mode));
  const hintId = useId();

  // A question or saved search chosen for this run fills the field: the text shown is the text
  // submitted, so the request never mixes the old query with the new question (D30-5).
  const draft = useSearchState((s) => (s.runId === route.runId ? s.keywords : null));
  // Another case starts with its own (empty) field: case A's question never waits in case B's box.
  useEffect(() => {
    setValue(usesHashList(routedQuery) ? "" : fieldText(routedQuery, useSearchState.getState().options.mode));
    if (!routedQuery || !route.runId) return;
    // WHY: a shared link or 뒤로 brings a query nobody typed here; what is saved is the evidence search the field shows.
    const { keywords, options, runId, submitQuery } = useSearchState.getState();
    const shown = parseSearchQuery(routedQuery, options.mode);
    if (runId !== route.runId || JSON.stringify(keywords) !== JSON.stringify(shown))
      submitQuery(routedQuery, route.runId);
  }, [routedQuery, route.runId]);
  useEffect(() => {
    if (!draft?.length || draft.some(usesHashList)) return;
    setValue((current) =>
      JSON.stringify(parseSearchQuery(current, mode)) === JSON.stringify(draft)
        ? current
        : fieldText(formatSearchQuery(draft), mode),
    );
  }, [draft, mode]);

  const onSubmit = (event: FormEvent) => {
    event.preventDefault();
    const q = mode === "exact" ? typedQuery(value.trim()) : value.trim();
    if (!route.runId) {
      showNotice(`전체 검색: ${NO_RUN_REASON}`);
      announce(`전체 검색: ${NO_RUN_REASON}`);
      return;
    }
    if (!q) {
      announce("검색어를 입력하세요");
      return;
    }
    // S4's search options read the keywords; the grid builds the request from the routed text.
    useSearchState.getState().submitQuery(q, route.runId);
    openCollection("search", { q });
    // The analyst's next key is J: hand focus to the results grid once it renders.
    focusGridWhenReady();
  };

  return (
    <search className="global-search" aria-label="전체 검색">
      <form onSubmit={onSubmit}>
        <label htmlFor={GLOBAL_SEARCH_ID} className="global-search-icon">
          <Icon name="search" />
          <span className="visually-hidden">전체 검색어</span>
        </label>
        <input
          id={GLOBAL_SEARCH_ID}
          type="search"
          value={value}
          // The scope, not a bare "검색어": this box searches the whole run, not the open list.
          aria-label="이 처리 작업 전체에서 검색"
          aria-describedby={hintId}
          aria-disabled={route.runId ? undefined : true}
          placeholder={
            byList
              ? searchText(routedQuery)
              : route.runId
                ? "이 처리 작업 전체에서 검색 (Enter)"
                : NO_RUN_REASON
          }
          onChange={(event) => setValue(event.target.value)}
        />
        <span id={hintId} className="visually-hidden">
          {route.runId ? `${COLLECTION_LABEL.search}로 이동합니다` : NO_RUN_REASON}
        </span>
      </form>
      {/* Search options live inside the search field (visual-polish S7). */}
      <SearchOptionsButton runId={route.runId} />
    </search>
  );
}

/** ⌘K (Mac) / Ctrl K: opens the command palette; the key hint is the button's face (review #14). */
function PaletteButton() {
  const { disabledReason, run } = useCommandState("app.palette");
  return (
    <button
      type="button"
      className="topbar-palette"
      data-command="app.palette"
      data-testid="palette-button"
      aria-label="명령 팔레트"
      aria-keyshortcuts="Control+K"
      title={disabledReason ?? `명령 팔레트 (${keyLabel("Ctrl+K")})`}
      onClick={() => void run()}
    >
      <kbd>{keyLabel("Ctrl+K")}</kbd>
    </button>
  );
}

export function TopBar() {
  // Landing (no case open): nothing to search yet, so the search field is not offered (review #14).
  const hasCase = useAppStore((s) => Boolean(s.route.runId));
  const routeKey = useAppStore((s) => `${s.route.runId}|${s.route.collection}|${s.route.kind ?? ""}`);
  // biome-ignore lint/correctness/useExhaustiveDependencies: close on every route change
  useEffect(() => useSearchState.getState().setPopoverOpen(false), [routeKey]);
  return (
    <header className="topbar" data-testid="topbar">
      <Brand />
      <div className="topbar-case">
        <CasePickerCombobox />
        {/* Evidence integrity seal (F8): stays visible at every width, compact on phones. */}
        <Slot name="integrity-seal" />
      </div>
      <div className="topbar-search">
        {hasCase ? (
          <>
            <GlobalSearch />
            <PaletteButton />
          </>
        ) : null}
      </div>
      <div className="topbar-actions">
        <SettingsMenu />
        <CommandButton command="app.help" iconOnly variant="ghost" testId="help-button" />
      </div>
    </header>
  );
}
