import { QueryClient } from "@tanstack/react-query";
import { renderHook } from "@testing-library/react";
import { caseOpenCommands, registerBuiltinCommands } from "../src/commands/builtin";
import { getCommands } from "../src/commands/registry";
import { actionCommands } from "../src/features/actions/ActionsHost";
import { analysisCommands } from "../src/features/analysis/commands";
import { buildCaseCommands } from "../src/features/case/commands";
import { derivedCommands } from "../src/features/derived/commands";
import { explorerCommands } from "../src/features/explorers/commands";
import { buildGridCommands, type GridCommandHost } from "../src/features/grid/gridCommands";
import { reviewToolCommands } from "../src/features/review/commands";
import { buildReviewToolGridCommands } from "../src/features/review/gridTools";
import { homeListCommand } from "../src/features/search/homeList";
import { stageCommands } from "../src/features/stages/stages";
import { buildTreeCommands } from "../src/features/tree/commands";
import { MARK_LABELS, MARK_ORDER } from "../src/features/viewer/citation";
import {
  buildViewerCommands,
  HEADER_VERDICTS,
  VIEWER_COMMAND_IDS,
  type ViewerController,
} from "../src/features/viewer/commands";
import { popoutCommands } from "../src/features/viewer/popout/host";
import { viewCommands } from "../src/features/views/commands";
import { useTimelineCommands } from "../src/features/views/timelineCommands";
import { buildPaletteGroups } from "../src/shell/paletteGroups";

const run = "/api/runs/{runId}";
const reviewBatch = "POST /api/case-db/review-batch";
const reviewWrites = [reviewBatch, `POST ${run}/bookmarks`];
const directApi: Record<string, string[]> = {
  "search.query": [`POST ${run}/search/query`],
  "timeline.jump": [`GET ${run}/timeline`],
  "case.sample": ["POST /api/sample-case/run"],
  "case.doctor": ["GET /api/doctor"],
  "case.cancel": [`POST ${run}/cancel`],
  "case.retry": [`POST ${run}/retry`],
  "run.resume": [`POST ${run}/retry`],
  "run.plan.cancelAll": [`POST ${run}/plan/control`],
  "run.plan.finish": [`POST ${run}/plan/control`],
  "analysis.cancel": [`POST ${run}/analyses/{analysisId}/cancel`],
  "derived.load-more": [`GET ${run}/derived/{table}`],
  "derived.rebuild": [`POST ${run}/analyses`],
  "grid.copyCitation": [`GET ${run}/processing-snapshot`],
  "grid.exportSelectionCsv": [`GET ${run}/export-context`],
  "grid.openHex": [`GET ${run}/source-hex-range`],
  "grid.openSource": [`GET ${run}/source-preview`],
  "grid.batch.extract": [`POST ${run}/extract`],
  "grid.batch.tag": [],
  "viewer.open-original": [`GET ${run}/source-file`],
  "viewer.cite": [`GET ${run}/source-metadata`, `GET ${run}/processing-snapshot`],
  "viewer.hash": [`GET ${run}/source-metadata`],
  "review.tags.propagateByHash": [reviewBatch],
  "review.tags.manage": ["GET /api/cases/{caseId}/tags"],
  "viewer.notePanel": [`GET ${run}/review-history`],
  "export.case-report": [`POST ${run}/case-report`, `GET ${run}/case-report/file/{format}`],
  "export.reviewer-bundle": [`POST ${run}/reviewer-bundle`, `GET ${run}/reviewer-bundle/file`],
  "export.submission-manifest": [`GET ${run}/submission-manifest`, `GET ${run}/submission-manifest/file`],
  "export.validation-package": [`GET ${run}/validation-package`, `GET ${run}/validation-package/file`],
};

function apisFor(id: string) {
  if (id in directApi) return directApi[id] ?? [];
  if (/^(review\.(mark\.|clear$|unreport$|undo$|priority\.|tagKey\.)|viewer\.mark\.|grid\.batch\.)/.test(id))
    return reviewWrites;
  return [];
}

function paletteRoute(id: string) {
  if (id.startsWith("analysis.snapshot.")) return "/v2/#/case/{runId}/explore/analysis/vsc";
  const view = id.startsWith("timeline.")
    ? "timeline"
    : id.startsWith("derived.")
      ? "derived"
      : id === "grid.openHomeList"
        ? "search"
        : "files";
  return `/v2/#/case/{runId}/explore/${view}`;
}

const markIds = new Set(MARK_ORDER.map(VIEWER_COMMAND_IDS.mark));

type CommandFeature = {
  readonly kind: "action";
  readonly label: string;
  readonly selector: { readonly testId: string } | { readonly role: string; readonly name: string };
  readonly route: string;
  readonly prerequisite: string;
  readonly shortcut: string | null;
  readonly api: string[];
};

export function commandFeatures() {
  const client = new QueryClient();
  const unregister = registerBuiltinCommands(client);
  const timeline = renderHook(() =>
    useTimelineCommands({ current: { range: null, extent: null, tz: "utc" } }),
  );
  try {
    const grid = {
      get current(): GridCommandHost {
        throw new Error("Command discovery must not access a live grid");
      },
    };
    const viewer = new Proxy({} as ViewerController, {
      get() {
        throw new Error("Command discovery must not access a live viewer");
      },
    });
    const commands = [
      ...getCommands(),
      ...stageCommands(),
      ...popoutCommands(),
      ...explorerCommands(),
      ...caseOpenCommands([{ run_id: "{runId}", status: "completed" }]),
      ...buildCaseCommands({ reportCandidates: undefined }),
      ...analysisCommands(client),
      ...derivedCommands(client),
      ...viewCommands(),
      ...reviewToolCommands(),
      ...actionCommands(),
      ...buildGridCommands(grid),
      ...buildReviewToolGridCommands(grid),
      ...buildViewerCommands(viewer).filter((command) => !markIds.has(command.id)),
      ...buildTreeCommands("{runId}", [
        { id: "{nodeId}", label: "{nodeLabel}", route: { collection: "files" } },
      ]),
      homeListCommand(),
    ];
    const items = buildPaletteGroups(commands, "", () => undefined).flatMap((group) => group.items);
    // WHY: A typed query or timestamp adds palette actions that an empty registry search cannot discover.
    const typedItems = [
      { key: "search.query", label: "‘{query}’ 전체 검색", shortcut: undefined },
      { key: "timeline.jump", label: "입력한 날짜나 시각으로 타임라인 이동", shortcut: undefined },
    ];
    const paletteEntries = [...items, ...typedItems].map(
      (item) =>
        [
          `command.${item.key}`,
          {
            kind: "action" as const,
            label: item.label,
            selector: { testId: `palette-${item.key}` },
            route: paletteRoute(item.key),
            prerequisite: "command-palette",
            shortcut: item.shortcut?.replace("Ctrl+", "Control+") ?? null,
            api: apisFor(item.key),
          },
        ] as const,
    );
    const viewerMarks = MARK_ORDER.map((action) => {
      const id = VIEWER_COMMAND_IDS.mark(action);
      const inHeader = HEADER_VERDICTS.includes(action);
      const shell = commands.find((command) => command.id === `review.mark.${action}`);
      const label = MARK_LABELS[action];
      return [
        `command.${id}`,
        {
          kind: "action" as const,
          label,
          selector: inHeader ? { role: "button", name: label } : { testId: `menu-item-${id}` },
          route: "/v2/#/case/{runId}/explore/files?row={row}",
          prerequisite: inHeader ? "viewer-region" : "viewer-actions-menu",
          shortcut: shell?.shortcut?.replace("Ctrl+", "Control+") ?? null,
          api: apisFor(id),
        },
      ] as const;
    });
    return Object.fromEntries<CommandFeature>([...paletteEntries, ...viewerMarks]);
  } finally {
    timeline.unmount();
    unregister();
    client.clear();
  }
}
