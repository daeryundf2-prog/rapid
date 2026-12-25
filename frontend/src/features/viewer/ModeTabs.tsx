import { type KeyboardEvent, type ReactNode, useRef } from "react";
import type { ViewerMode, ViewerModeState } from "../../contracts/viewer";
import { MODE_LABELS } from "./modes";

/** Id of the panel shown when there are no mode tabs (empty viewer). */
export const VIEWER_PANEL_ID = "viewer-panel";

export function tabId(mode: ViewerMode): string {
  return `viewer-tab-${mode}`;
}

/** Each tab controls its own tabpanel; only the active one is rendered visible. */
export function panelId(mode: ViewerMode): string {
  return `viewer-panel-${mode}`;
}

const LAST_TABS: ReadonlySet<ViewerMode> = new Set(["hex", "meta"]);

export function tabModes(modes: readonly ViewerModeState[], best: ViewerMode | null): ViewerModeState[] {
  const usable = modes.filter((m) => m.available);
  if (!best || LAST_TABS.has(best)) return usable;
  return [...usable.filter((m) => m.mode === best), ...usable.filter((m) => m.mode !== best)];
}

interface ModeTabsProps {
  tabs: ViewerModeState[];
  loading: boolean;
  active: ViewerMode;
  onSelect: (mode: ViewerMode) => void;
  children?: ReactNode;
}

export function ModeTabs({ tabs, loading, active, onSelect, children }: ModeTabsProps) {
  const refs = useRef(new Map<ViewerMode, HTMLButtonElement>());

  const focusAt = (index: number) => {
    const count = tabs.length;
    if (count === 0) return;
    const next = tabs[((index % count) + count) % count];
    if (!next) return;
    refs.current.get(next.mode)?.focus();
    onSelect(next.mode);
  };

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.altKey) return; // Alt+←/→ = viewer history.
    const current = tabs.findIndex(
      (m) => m.mode === (document.activeElement as HTMLElement | null)?.dataset.mode,
    );
    const index = current >= 0 ? current : tabs.findIndex((m) => m.mode === active);
    switch (event.key) {
      case "ArrowRight":
        event.preventDefault();
        focusAt(index + 1);
        break;
      case "ArrowLeft":
        event.preventDefault();
        focusAt(index - 1);
        break;
      case "Home":
        event.preventDefault();
        focusAt(0);
        break;
      case "End":
        event.preventDefault();
        focusAt(tabs.length - 1);
        break;
      default:
        break;
    }
  };

  return (
    <div className="viewer-tabs-row">
      {tabs.length ? (
        <div className="viewer-tabs" role="tablist" aria-label="보기 모드" onKeyDown={onKeyDown}>
          {tabs.map((state) => {
            const selected = state.mode === active;
            return (
              <button
                key={state.mode}
                ref={(element) => {
                  if (element) refs.current.set(state.mode, element);
                  else refs.current.delete(state.mode);
                }}
                type="button"
                role="tab"
                id={tabId(state.mode)}
                data-mode={state.mode}
                className="viewer-tab"
                aria-selected={selected}
                data-viewer-focus={selected ? "" : undefined}
                // Every tab controls its own panel (inactive panels are rendered `hidden`
                // and empty), and each panel is labelled by its tab.
                aria-controls={panelId(state.mode)}
                tabIndex={selected ? 0 : -1}
                onClick={() => onSelect(state.mode)}
              >
                {MODE_LABELS[state.mode]}
              </button>
            );
          })}
        </div>
      ) : null}
      {loading ? <span className="viewer-tabs-loading">보기 확인 중…</span> : null}
      {children}
    </div>
  );
}
