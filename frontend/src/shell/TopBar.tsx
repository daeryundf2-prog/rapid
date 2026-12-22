import { type FormEvent, useEffect, useId, useRef, useState } from "react";
import { announce, useEscape, useFocusTrap } from "../a11y";
import { COLLECTION_LABEL } from "../app/collections";
import { NO_RUN_REASON } from "../commands/builtin";
import { CommandButton } from "../commands/CommandButton";
import { focusGridWhenReady, GLOBAL_SEARCH_ID } from "../commands/paneFocus";
import { useCommandState } from "../commands/registry";
import { MenuButton, type MenuItem } from "../components/MenuButton";
import { SearchOptionsButton } from "../features/case/SearchOptionsPopover";
import { formatSearchQuery, parseSearchQuery, useSearchState } from "../features/case/searchState";
import { Icon } from "../icons";
import { keyLabel } from "../shortcuts";
import { useRoute } from "../state/hooks";
import { effectiveTheme, THEME_LABEL, THEMES, type Theme, themeAnnouncement } from "../state/slices/prefs";
import { useAppStore } from "../state/store";
import { Brand } from "./BrandMark";
import { CasePickerCombobox } from "./CasePickerCombobox";
import { Slot } from "./slots";

/**
 * 색상 모드 menu (top bar): one radio item per mode plus "시스템 설정 따르기", then 화면 설정….
 * Keyboard: Tab to the trigger, Enter/↓ opens, ↑/↓ move, Enter picks, Esc closes.
 */
function ThemeMenu() {
  const theme = useAppStore((s) => s.theme);
  const system = useAppStore((s) => s.systemTheme);
  const setTheme = useAppStore((s) => s.setTheme);
  const setOverlay = useAppStore((s) => s.setOverlay);
  const choose = (value: Theme | null) => {
    setTheme(value);
    announce(themeAnnouncement(value, system));
  };
  const items: MenuItem[] = [
    {
      id: "system",
      label: `시스템 설정 따르기 (${THEME_LABEL[system]})`,
      radio: true,
      checked: theme === null,
      icon: "monitor",
      command: "app.theme.system",
      onSelect: () => choose(null),
    },
    ...THEMES.map(
      (value, index): MenuItem => ({
        id: value,
        label: THEME_LABEL[value],
        radio: true,
        checked: theme === value,
        icon: "contrast",
        command: `app.theme.${value}`,
        separator: index === 0,
        onSelect: () => choose(value),
      }),
    ),
    {
      id: "settings",
      label: "화면 설정…",
      icon: "settings",
      command: "app.settings",
      separator: true,
      onSelect: () => setOverlay("settings", true),
    },
  ];
  const shown = THEME_LABEL[effectiveTheme(theme, system)];
  return (
    <MenuButton label={`색상 모드: ${shown}`} items={items} testId="theme-menu">
      <Icon name="contrast" />
    </MenuButton>
  );
}

/** Default case picker (S4 may register a richer "case-picker" slot): the case combobox (review #5). */
export function CasePickerFallback() {
  return <CasePickerCombobox />;
}

function GlobalSearch() {
  const { route, openCollection } = useRoute();
  const showNotice = useAppStore((s) => s.showNotice);
  const routedQuery = route.collection === "search" ? (route.q ?? "") : "";
  const [value, setValue] = useState(routedQuery);
  const hintId = useId();
  const mode = useSearchState((s) => s.options.mode);

  // A question or saved search chosen for this run fills the field: the text shown is the text
  // submitted, so the request never mixes the old query with the new question (D30-5).
  const draft = useSearchState((s) => (s.runId === route.runId ? s.keywords : null));
  // Another case starts with its own (empty) field: case A's question never waits in case B's box.
  // biome-ignore lint/correctness/useExhaustiveDependencies: reset on every case switch too
  useEffect(() => setValue(routedQuery), [routedQuery, route.runId]);
  useEffect(() => {
    if (!draft?.length) return;
    setValue((current) =>
      JSON.stringify(parseSearchQuery(current, mode)) === JSON.stringify(draft)
        ? current
        : formatSearchQuery(draft),
    );
  }, [draft, mode]);

  const onSubmit = (event: FormEvent) => {
    event.preventDefault();
    const q = value.trim();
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
          placeholder={route.runId ? "이 처리 작업 전체에서 검색 (Enter)" : NO_RUN_REASON}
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

/** Shown only until S4 registers the "run-dialog" slot. */
function RunDialogPlaceholder({ onClose }: { onClose: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  const titleId = useId();
  useFocusTrap(ref, { active: true });
  useEscape(onClose);
  return (
    <div className="overlay-scrim">
      <div ref={ref} className="help-dialog" role="dialog" aria-modal="true" aria-labelledby={titleId}>
        <div className="dialog-head">
          <h2 id={titleId}>실행/불러오기</h2>
        </div>
        <p>실행 다이얼로그를 불러오지 못했습니다. 새로고침 후 다시 시도하세요.</p>
        <button type="button" className="button" onClick={onClose}>
          닫기
        </button>
      </div>
    </div>
  );
}

/**
 * The search-options dropdown (S4) is transient: it closes when the route changes (a press
 * outside is handled by the shared Popover), so it never lingers over the panes.
 */
function useSearchOptionsDismissal(): void {
  const routeKey = useAppStore((s) => `${s.route.runId}|${s.route.collection}|${s.route.kind ?? ""}`);
  // biome-ignore lint/correctness/useExhaustiveDependencies: close on every route change
  useEffect(() => {
    useSearchState.getState().setPopoverOpen(false);
  }, [routeKey]);
  // A press outside, Tab trapping and Esc are the shared Popover's (SearchOptionsPopover).
}

/**
 * Top bar (visual-polish S7): brand mark · case (+ run/import) · global search with its
 * options folded in · ⌘K — and only colour mode + help on the right. The review board and the
 * report are rail stages; density lives in the grid's column menu.
 */
export function TopBar() {
  const runDialogOpen = useAppStore((s) => s.runDialogOpen);
  // Landing (no case open): nothing to search yet, so the search field is not offered (review #14).
  const hasCase = useAppStore((s) => Boolean(s.route.runId));
  useSearchOptionsDismissal();
  const setOverlay = useAppStore((s) => s.setOverlay);
  return (
    <header className="topbar" data-testid="topbar">
      <Brand />
      <div className="topbar-case">
        <Slot name="case-picker" fallback={<CasePickerFallback />} />
        {/* Evidence integrity seal (F8): stays visible at every width, compact on phones. */}
        <Slot name="integrity-seal" />
        <CommandButton
          command="case.run-dialog"
          variant="ghost"
          label="새 처리 작업 시작…"
          testId="run-dialog-button"
        />
      </div>
      <div className="topbar-search">
        {hasCase ? <GlobalSearch /> : null}
        <PaletteButton />
      </div>
      <div className="topbar-actions">
        <ThemeMenu />
        <CommandButton command="app.help" iconOnly variant="ghost" testId="help-button" />
      </div>
      <Slot
        name="run-dialog"
        open={runDialogOpen}
        onClose={() => setOverlay("runDialog", false)}
        fallback={
          runDialogOpen ? <RunDialogPlaceholder onClose={() => setOverlay("runDialog", false)} /> : null
        }
      />
    </header>
  );
}
