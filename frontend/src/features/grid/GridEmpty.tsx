import type { ReactNode } from "react";
import { DOCS_MATCHED } from "../../api/collections";
import { CommandButton } from "../../commands/CommandButton";
import { useCommandState } from "../../commands/registry";
import type { CollectionRef } from "../../contracts/collection";
import { Icon, type IconName } from "../../icons";
import { useTimezone } from "../../state/hooks";
import { useAppStore } from "../../state/store";
import { formatSearchQuery } from "../case/searchState";
import { activeChips, removeChip } from "../filters/filterModel";
import { useFilterStore } from "../filters/filterStore";
import { combineSearches, parseSearchInput } from "../search/queryModel";
import { useRoute } from "./adapter";
import { REVIEW_LABELS } from "./columns/common";

export interface GridEmptyAction {
  /** Registered command id; the button is left out while it is not registered. */
  command: string;
  label: string;
}

export interface GridEmptyState {
  icon: IconName;
  /** One sentence. */
  text: string;
  action?: GridEmptyAction;
  filtered?: boolean;
}

interface FilterAction {
  id: string;
  label: string;
  remove: () => void;
}

export function GridEmptyFilters(props: {
  collection: CollectionRef;
  focusSearch: () => void;
  columnLabel: (id: string) => string;
  channelGroupLabels?: Readonly<Record<string, string>>;
}) {
  const { timezone } = useTimezone();
  const route = useRoute();
  const routedQuery = useAppStore((s) => s.route.q ?? "");
  const patch = useAppStore((s) => s.patchRoute);
  const filters = useFilterStore((s) => s.filters);
  const setFilters = useFilterStore((s) => s.setFilters);
  const chips = activeChips(filters, (status) => REVIEW_LABELS[status], {
    timezone,
    columnLabel: props.columnLabel,
    channelGroupLabels: props.channelGroupLabels,
  });
  const actions: FilterAction[] = chips.map((chip) => ({
    id: `${chip.key}:${chip.value ?? ""}`,
    label: chip.label,
    remove: () => setFilters(removeChip(filters, chip)),
  }));
  if (route.q.trim()) {
    actions.unshift({ id: "query", label: `검색어 ${route.q.trim()}`, remove: () => route.setQuery("") });
  }
  const scope = props.collection;
  const search = scope.id === "search" ? route.search : undefined;
  if (search) {
    const terms = search.mode === "regex" ? search.keywords : parseSearchInput(routedQuery).searches;
    for (const keyword of new Set(terms)) {
      actions.push({
        id: `keyword:${keyword}`,
        label: `검색 ${keyword}`,
        remove: () => {
          const remaining = terms.filter((item) => item !== keyword);
          const q =
            search.mode === "regex"
              ? formatSearchQuery(remaining)
              : combineSearches(remaining, search.combine ?? "any");
          patch({ q: q || undefined }, { replace: true });
        },
      });
    }
  }
  const reviewStatus = scope.id === "review" ? scope.status : undefined;
  if (reviewStatus) {
    actions.push({
      id: "review-status",
      label: `판정 ${REVIEW_LABELS[reviewStatus]}`,
      remove: () => patch({ status: undefined }, { replace: true }),
    });
  }
  const docsMatched = scope.id === "docs" && scope.category === DOCS_MATCHED;
  if (docsMatched) {
    actions.push({
      id: "docs-matched",
      label: "일치만",
      remove: () => patch({ category: undefined }, { replace: true }),
    });
  }
  return (
    <>
      <ul className="grid-empty-filters" aria-label="적용된 필터">
        {actions.map((action) => (
          <li key={action.id}>
            <button
              type="button"
              className="grid-btn"
              aria-label={`${action.label} 필터 해제`}
              onClick={() => {
                action.remove();
                props.focusSearch();
              }}
            >
              {action.label}
              <Icon name="close" />
            </button>
          </li>
        ))}
      </ul>
      <button
        type="button"
        className="grid-btn"
        onClick={() => {
          useFilterStore.getState().clearFilters();
          route.setQuery("");
          if (search || docsMatched || reviewStatus) {
            patch(
              {
                ...(search ? { q: undefined } : {}),
                ...(docsMatched ? { category: undefined } : {}),
                ...(reviewStatus ? { status: undefined } : {}),
              },
              { replace: true },
            );
          }
          props.focusSearch();
        }}
      >
        모든 필터 해제
      </button>
    </>
  );
}

export function GridEmptyFolder() {
  const patchRoute = useAppStore((s) => s.patchRoute);
  return (
    <button
      type="button"
      className="button"
      data-testid="grid-empty-subfolders"
      onClick={() => patchRoute({ rec: true, row: undefined, mode: undefined })}
    >
      하위 폴더의 파일까지 보기
    </button>
  );
}

function EmptyAction({ action }: { action: GridEmptyAction }) {
  const { command } = useCommandState(action.command);
  if (!command) return null;
  return <CommandButton command={action.command} label={`${action.label} →`} variant="ghost" />;
}

/**
 * Grid empty state (visual-polish U-V6): icon + one sentence + the next action. Plain text (the
 * shell's single announce() region speaks result counts); the button is a normal command view.
 */
export function GridEmpty({
  state,
  testId,
  children,
}: {
  state: GridEmptyState;
  testId?: string;
  children?: ReactNode;
}) {
  return (
    <div className="grid-empty" data-testid={testId}>
      <span className="grid-empty-icon" aria-hidden="true">
        <Icon name={state.icon} />
      </span>
      <p className="grid-empty-text">{state.text}</p>
      {state.action ? <EmptyAction action={state.action} /> : null}
      {children}
    </div>
  );
}
