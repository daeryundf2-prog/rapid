import { type ReactNode, useEffect } from "react";
import { effectiveView, VIEW_DEFS, viewAvailability } from "../features/views/availability";
import { registerViewCommands, switchView } from "../features/views/commands";
import { ToolbarLeadContext } from "../features/views/toolbarSlot";
import { Icon, type IconName } from "../icons";
import { AI_CHAT_KINDS, type ExplorerView } from "../router";
import { keyLabel } from "../shortcuts";
import { useRoute } from "../state/hooks";
import "../features/views/views.css";
import { lazyFeature } from "../components/lazyFeature";

const ThumbnailView = lazyFeature(() =>
  import("../features/views/ThumbnailView").then((m) => m.ThumbnailView),
);
const ChatView = lazyFeature(() => import("../features/views/ChatView").then((m) => m.ChatView));
const AiChatView = lazyFeature(() => import("../features/views/AiChatView").then((m) => m.AiChatView));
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
  const views = VIEW_DEFS.filter((def) => !availability[def.id]);
  const showBar =
    Boolean(route.runId && route.collection && route.collection !== "intake") && views.length > 1;

  useEffect(() => registerViewCommands(), []);

  // A `view=` the node cannot show (stale link, node changed) is dropped from the URL.
  useEffect(() => {
    if (route.view && route.view !== active) patchRoute({ view: undefined }, { replace: true });
  }, [route.view, active, patchRoute]);

  const activeLabel = VIEW_DEFS.find((def) => def.id === active)?.label ?? "";
  const bar = showBar ? (
    <div className="view-switch segmented" role="toolbar" aria-label="보기 전환">
      {views.map((def) => (
        <button
          key={def.id}
          type="button"
          className="view-switch-button"
          aria-label={def.label}
          aria-pressed={active === def.id}
          aria-keyshortcuts={def.shortcut}
          title={`${def.label} (${keyLabel(def.shortcut)})`}
          onPointerEnter={preloadView[def.id]}
          onFocus={preloadView[def.id]}
          onClick={() => switchView(def.id)}
        >
          <Icon name={VIEW_ICONS[def.id]} />
          {active === def.id ? <span className="view-switch-active">{activeLabel}</span> : null}
        </button>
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
          route.kind && AI_CHAT_KINDS.includes(route.kind) ? (
            <AiChatView />
          ) : (
            <ChatView />
          )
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
