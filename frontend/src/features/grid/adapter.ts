import { create } from "zustand";
import { announce } from "../../a11y";
import { registerCommand as registerShellCommand } from "../../commands/registry";
import { pushToast } from "../../components/toastStore";
import type { CollectionQuery, CollectionRef, GridRow, ServerSort } from "../../contracts/collection";
import type { Command } from "../../contracts/command";
import type { RowRef } from "../../contracts/rowRef";
import type { ViewerTarget } from "../../contracts/viewer";
import { forgetLetGo, letCursorGo } from "../review/judgeCursor";
import type { Density } from "./types";

export interface RouteState {
  runId: string | null;
  collection: CollectionRef;
  /** Grid filter text (`?q=` in the URL). */
  q: string;
  /** Search-collection spec (keywords etc.), owned by the route/search UI. */
  search?: CollectionQuery["search"];
  rowRef: RowRef | null;
  /** Server sort (artifacts of one kind; URL `sort=`). */
  sort?: ServerSort;
  /** Promoted record-field columns (artifacts of one kind; URL `cols=details.<key>,…`). */
  cols?: string[];
}

/**
 * WHY: The viewer checks row identity and run before using the grid position. `index` is zero-based;
 * `more` means `count` is a lower bound because additional source records may match.
 */
export interface ListPosition {
  runId: string;
  rowKey: string;
  index: number;
  count: number;
  more: boolean;
}

interface LocalState {
  route: RouteState;
  selectedKeys: ReadonlySet<string>;
  focusedRowKey: string | null;
  target: ViewerTarget | null;
  /** The focused GridRow (with reviewStatus/tags), published together with `target`. */
  focusedRow: GridRow | null;
  viewerFocusRequests: number;
  density: Density;
  /** `run|collection` the current selection belongs to (a different grid clears it). */
  selectionScope: string | null;
  /** Clear the selection when `scope` differs from the selection's scope (review B2-1). */
  enterSelectionScope: (scope: string) => void;
  commands: Map<string, Command>;
  /** Column ids the mounted grid currently shows (preset + visibility); null when no grid is mounted. */
  visibleColumnIds: string[] | null;
  setVisibleColumnIds: (ids: string[] | null) => void;
  listPosition: ListPosition | null;
  setListPosition: (position: ListPosition | null) => void;
  setRoute: (patch: Partial<RouteState>) => void;
  select: (keys: string[]) => void;
  release: (keys: string[]) => void;
  /** WHY: a stage without a list empties the shell's copy of the ticks; the evidence rows still ticked here are sent again. */
  mirrorSelection: () => void;
  setFocused: (key: string | null) => void;
  publish: (target: ViewerTarget | null) => void;
  publishFocusedRow: (row: GridRow | null, target: ViewerTarget | null) => void;
  requestViewerFocus: () => void;
  setDensity: (density: Density) => void;
}

export const useGridLocalStore = create<LocalState>((set, get) => ({
  route: { runId: null, collection: { id: "artifacts" }, q: "", rowRef: null },
  selectedKeys: new Set<string>(),
  focusedRowKey: null,
  target: null,
  focusedRow: null,
  viewerFocusRequests: 0,
  density: "default",
  selectionScope: null,
  enterSelectionScope: (scope) => {
    const { selectionScope, selectedKeys } = get();
    if (selectionScope === scope) {
      get().mirrorSelection();
      return;
    }
    forgetLetGo();
    set({ selectionScope: scope, selectedKeys: selectedKeys.size ? new Set<string>() : selectedKeys });
  },
  commands: new Map(),
  visibleColumnIds: null,
  setVisibleColumnIds: (ids) => set({ visibleColumnIds: ids }),
  listPosition: null,
  setListPosition: (position) =>
    set((s) => {
      const prev = s.listPosition;
      const same =
        prev === position ||
        (prev !== null &&
          position !== null &&
          prev.runId === position.runId &&
          prev.rowKey === position.rowKey &&
          prev.index === position.index &&
          prev.count === position.count &&
          prev.more === position.more);
      return same ? s : { listPosition: position };
    }),
  setRoute: (patch) => set((s) => ({ route: { ...s.route, ...patch } })),
  select: (keys) => {
    if (keys.length === 0 && get().selectedKeys.size > 0) letCursorGo();
    set({ selectedKeys: new Set(keys) });
  },
  mirrorSelection: () => {
    if (get().selectedKeys.size > 0) set({ selectedKeys: new Set(get().selectedKeys) });
  },
  release: (keys) => set({ selectedKeys: new Set(keys) }),
  setFocused: (key) => set({ focusedRowKey: key }),
  publish: (target) => set({ target }),
  publishFocusedRow: (row, target) => set({ focusedRow: row, target, focusedRowKey: row?.rowKey ?? null }),
  requestViewerFocus: () => set((s) => ({ viewerFocusRequests: s.viewerFocusRequests + 1 })),
  setDensity: (density) => set({ density }),
}));

/** Stable setters (usable in effect deps). */
function setRouteQuery(q: string): void {
  useGridLocalStore.getState().setRoute({ q });
}

function setRouteRow(rowRef: RowRef | null): void {
  useGridLocalStore.getState().setRoute({ rowRef });
}

function setRouteSort(sort: ServerSort | undefined): void {
  useGridLocalStore.getState().setRoute({ sort });
}

function setRouteCols(cols: string[] | undefined): void {
  useGridLocalStore.getState().setRoute({ cols: cols?.length ? cols : undefined });
}

export function useRoute() {
  const route = useGridLocalStore((s) => s.route);
  const setRoute = useGridLocalStore((s) => s.setRoute);
  return {
    ...route,
    setQuery: setRouteQuery,
    setRow: setRouteRow,
    setSort: setRouteSort,
    setCols: setRouteCols,
    navigate: (collection: CollectionRef, q = "") =>
      setRoute({ collection, q, rowRef: null, sort: undefined, cols: undefined }),
  };
}

export function useSelection() {
  const selectedKeys = useGridLocalStore((s) => s.selectedKeys);
  const select = useGridLocalStore((s) => s.select);
  const setFocused = useGridLocalStore((s) => s.setFocused);
  return { selectedKeys, select, setFocused };
}

export function useViewerTarget() {
  const target = useGridLocalStore((s) => s.target);
  const publish = useGridLocalStore((s) => s.publish);
  const publishFocusedRow = useGridLocalStore((s) => s.publishFocusedRow);
  const requestFocus = useGridLocalStore((s) => s.requestViewerFocus);
  return { target, publish, publishFocusedRow, requestFocus };
}

export function useDensity() {
  const density = useGridLocalStore((s) => s.density);
  const setDensity = useGridLocalStore((s) => s.setDensity);
  return { density, setDensity };
}

export const toast = {
  show(message: string, tone: "error" | "info" = "error"): void {
    pushToast(message, tone);
    announce(message, { politeness: tone === "error" ? "assertive" : "polite" });
  },
};

/**
 * Register a command locally (RowMenu/BatchBar lookups, tests) AND in the S1
 * registry (palette, help, CommandButton). Returns the unregister function.
 */
export function registerCommand(command: Command): () => void {
  const store = useGridLocalStore;
  store.getState().commands.set(command.id, command);
  let offShell: (() => void) | null = null;
  try {
    offShell = registerShellCommand(command);
  } catch (error) {
    // A second mounted grid (or a leaked test render) already owns the id.
    console.warn(error instanceof Error ? error.message : error);
  }
  return () => {
    offShell?.();
    const map = store.getState().commands;
    if (map.get(command.id) === command) map.delete(command.id);
  };
}

/** Register a command for the grid's own menus only (not the palette/shortcut registry). */
export function registerLocalCommand(command: Command): () => void {
  const map = useGridLocalStore.getState().commands;
  map.set(command.id, command);
  return () => {
    const current = useGridLocalStore.getState().commands;
    if (current.get(command.id) === command) current.delete(command.id);
  };
}

export function getRegisteredCommand(id: string): Command | undefined {
  return useGridLocalStore.getState().commands.get(id);
}
