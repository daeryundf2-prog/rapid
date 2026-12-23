import { type ReactNode, useEffect } from "react";
import { DisabledReason } from "../a11y";
import { effectiveView, VIEW_DEFS, viewAvailability } from "../features/views/availability";
import { registerViewCommands, switchView } from "../features/views/commands";
import { ToolbarLeadContext } from "../features/views/toolbarSlot";
import { Icon, type IconName } from "../icons";
import type { ExplorerView } from "../router";
import { keyLabel } from "../shortcuts";
import { useRoute } from "../state/hooks";
import "../features/views/views.css";
import { lazyFeature } from "../components/lazyFeature";

const ThumbnailView = lazyFeature(() =>
  import("../features/views/ThumbnailView").then((m) => m.ThumbnailView),
);
const ChatView = lazyFeature(() => import("../features/views/ChatView").then((m) => m.ChatView));
const HistogramView = lazyFeature(() =>
  import("../features/views/HistogramView").then((m) => m.HistogramView),
);
const MapView = lazyFeature(() => import("../features/views/MapView").then((m) => m.MapView));
const TimelineStrip = lazyFeature(() =>
  import("../features/views/TimelineStrip").then((m) => m.TimelineStrip),
);

const preloadView: Partial<Record<ExplorerView, () => void>> = {
  thumbnails: ThumbnailView.preload,
  chat: ChatView.preload,
  histogram: HistogramView.preload,
  map: MapView.preload,
};

const VIEW_ICONS: Record<ExplorerView, IconName> = {
  columns: "columns",
  thumbnails: "image",
  chat: "message",
  histogram: "bar-chart",
  map: "map-pin",
};

export function ViewSwitch({ children }: { children: ReactNode }) {
  const { route, patchRoute } = useRoute();
  const scope = { id: route.collection, kind: route.kind };
  const availability = viewAvailability(scope);
  const active = effectiveView(route.view, scope);
  // A node that can only show the column view (리뷰보드, 산출물) gets no switch at all (S2).
  const onlyColumns = VIEW_DEFS.every((def) => def.id === "columns" || Boolean(availability[def.id]));
  const showBar = Boolean(route.runId && route.collection && route.collection !== "intake") && !onlyColumns;

  useEffect(() => registerViewCommands(), []);

  // A `view=` the node cannot show (stale link, node changed) is dropped from the URL.
  useEffect(() => {
    if (route.view && route.view !== active) patchRoute({ view: undefined }, { replace: true });
  }, [route.view, active, patchRoute]);

  const activeLabel = VIEW_DEFS.find((def) => def.id === active)?.label ?? "";
  const bar = showBar ? (
    <div className="view-switch segmented" role="toolbar" aria-label="보기 전환">
      {VIEW_DEFS.map((def) => (
        <DisabledReason key={def.id} reason={availability[def.id]}>
          <button
            type="button"
            className="view-switch-button"
            aria-label={def.label}
            aria-pressed={active === def.id}
            aria-keyshortcuts={def.shortcut}
            title={`${def.label} (${keyLabel(def.shortcut)})`}
            onPointerEnter={availability[def.id] ? undefined : preloadView[def.id]}
            onFocus={availability[def.id] ? undefined : preloadView[def.id]}
            onClick={() => switchView(def.id)}
          >
            <Icon name={VIEW_ICONS[def.id]} />
            {active === def.id ? <span className="view-switch-active">{activeLabel}</span> : null}
          </button>
        </DisabledReason>
      ))}
    </div>
  ) : null;

  return (
    <div className="view-switch-host">
      {active !== "columns" && bar ? <div className="view-switch-row">{bar}</div> : null}
      <div className="view-switch-body">
        {active === "thumbnails" ? (
          <ThumbnailView />
        ) : active === "chat" ? (
          <ChatView />
        ) : active === "histogram" ? (
          <HistogramView />
        ) : active === "map" ? (
          <MapView />
        ) : (
          // The column view: the switch sits on the grid's filter-bar line; the timeline keeps
          // its time overview strip above the rows (fe-audit A1).
          <ToolbarLeadContext.Provider value={bar}>
            {route.collection === "timeline" && route.runId ? <TimelineStrip runId={route.runId} /> : null}
            {children}
          </ToolbarLeadContext.Provider>
        )}
      </div>
    </div>
  );
}
