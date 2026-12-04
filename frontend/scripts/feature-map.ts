import { readdirSync, readFileSync } from "node:fs";
import { basename, join } from "node:path";
import { type ElementFeature, elements } from "../src/featureMap/elements";
import { collectionDef } from "../src/features/grid/columns";
import { STAGE_DEFS } from "../src/features/stages/stages";
import { MODE_LABELS, MODE_ORDER } from "../src/features/viewer/modes";
import { VIEW_DEFS } from "../src/features/views/availability";
import { COLLECTION_IDS, type Route, serializeRoute } from "../src/router";
import { actionApis } from "./feature-map-api";

import { commandFeatures } from "./feature-map-commands";

type Selector = ElementFeature["selector"];
interface Feature {
  label: string;
  kind: string;
  route: string;
  selector: Selector;
  shortcut: string | null;
  api: string[];
  context?: string;
}

const root = "/v2/";
const route = (collection: Route["collection"], rest: Partial<Route> = {}) =>
  root + serializeRoute({ runId: "RUN_ID", collection, ...rest }).replace("RUN_ID", "{runId}");
const runApi = "/api/runs/{runId}";
const get = (...paths: string[]) => paths.map((p) => `GET ${runApi}/${p}`);
const post = (path: string) => `POST ${runApi}/${path}`;
const caseApi = "/api/cases/{caseId}";
const reviewApi = ["POST /api/case-db/review-batch"];
const exportApi = [
  post("case-report"),
  post("reviewer-bundle"),
  ...get("submission-manifest", "validation-package"),
];

const screenApis: Record<string, string[]> = {
  intake: get("dashboard", "summary", "processing-snapshot"),
  process: get("plan", "analyses"),
  analysis: get("analyses"),
  derived: get("derived", "derived/{table}"),
  registry: get("registry-tree", "registry-values"),
  search: [...get("search"), post("search/query"), post("search/count")],
  review: get("review-map", "case", "review-counts"),
  outputs: get("output-files", "review-map", "case", "review-counts"),
};

const screenSelectors: Record<string, Selector> = {
  intake: { testId: "intake-pane" },
  process: { testId: "process-page" },
  outputs: { testId: "report-page" },
  registry: { testId: "registry-explorer" },
  derived: { testId: "derived-pane" },
  analysis: { role: "region", name: "분석 결과" },
};

const viewRoutes = {
  columns: route("files"),
  thumbnails: route("files", { view: "thumbnails" }),
  chat: route("artifacts", { kind: "mobile-export", view: "chat" }),
  histogram: route("timeline", { view: "histogram" }),
  cards: route("files", { view: "cards" }),
  map: route("artifacts", { view: "map" }),
};

const modeApis = {
  source: get("source-preview", "source-text"),
  hex: get("source-hex-range"),
  sqlite: get("source-sqlite-table", "source-sqlite-wal-preview"),
  image: get("source-image-gallery", "source-ocr-translation"),
  document: get("source-preview"),
  email: get("source-preview", "source-email-attachment"),
  media: get("source-preview", "source-media-cue"),
  archive: get("source-archive-entries"),
  meta: get("source-metadata"),
};

function locationFor(file: string, component: string): string {
  if (file.includes("/popout/")) return `${root}?popout=viewer`;
  if (file.includes("/viewer/")) return `${route("artifacts")}?row={row}`;
  if (file.includes("/dashboard/") || file.includes("IntakePane")) return route("intake");
  if (file.includes("/analysis/")) {
    if (component === "Overview") return route("analysis");
    if (component === "AnalysisDialog") return route("process", { kind: "ocr-batch" });
    return route("analysis", { kind: component === "SnapshotActions" ? "vsc" : "ocr-batch" });
  }
  if (/ProcessStage|RunPlanTable/.test(file)) return route("process");
  if (file.includes("ReviewReportStage")) return route(component.startsWith("Report") ? "outputs" : "review");
  if (file.includes("ReportDialog")) return route("outputs");
  if (file.includes("RegistryExplorer")) return route("registry");
  if (/FsExplorer|ExplorerTree/.test(file)) return route("files", { dir: "" });
  if (file.includes("/derived/")) return route("derived");
  if (/SearchOptions|\/search\//.test(file)) return route("search");
  if (file.includes("/views/")) {
    const key = (
      {
        ThumbnailView: "thumbnails",
        ChatView: "chat",
        HistogramView: "histogram",
        CardView: "cards",
        MapView: "map",
      } as const
    )[basename(file, ".tsx") as "CardView"];
    if (key) return viewRoutes[key];
    if (file.includes("Timeline")) return route("timeline");
  }
  if (/TimelineCells|BaselineHistogram/.test(file)) return route("timeline");
  if (/FileCells/.test(file)) return route("files");
  if (file.endsWith("/grid/EmptyHintLink.tsx")) return route("files");
  if (file.includes("/review/")) return route("review");
  if (/Landing|TokenGate|CaseWizard|RunDialog|ImportDialog|DoctorDialog|CasePicker/.test(file)) return root;
  if (file.includes("/case/")) return route("intake");
  return route("artifacts");
}

const apiById: Record<string, string[]> = {
  "wizard-submit": ["POST /api/cases", `POST ${caseApi}/evidence`, `POST ${caseApi}/runs`],
  "analysis-submit": [post("analyses")],
  "analysis-cancel": [post("analyses/{analysisId}/cancel")],
  "analysis-chip-cancel": [post("analyses/{analysisId}/cancel")],
  "analysis-pane": get("analyses"),
  "run-cancel": [post("cancel")],
  "run-resume": [post("retry")],
  "run-retry": [post("retry")],
  "process-cancel-all": [post("plan/control")],
  "process-finish": [post("plan/control")],
  "process-resume": [post("retry")],
  "process-restart": [post("retry")],
  "report-include-relevant": reviewApi,
  "report-export-primary": [post("case-report"), ...get("case-report/file/{format}")],
  "export-submit": exportApi,
  "case-picker": ["GET /api/runs", "GET /api/cases"],
  "landing-sample": ["POST /api/sample-case/run"],
  "case-info": [`GET ${caseApi}`],
  "case-memo": [`GET ${caseApi}/notes`],
  "case-evidence": [`GET ${caseApi}/evidence`],
  snapshot: get("processing-snapshot"),
  problems: get("problems"),
  "case-notes-card.button.button-primary": [`PUT ${runApi}/case-notes`],
  "registry-key-details": get("registry-values"),
  "registry-explorer-tree": get("registry-tree"),
  "fs-explorer-tree": get("fs-tree"),
  "derived-grid": get("derived/{table}"),
  "derived-rows": get("derived/{table}/rows"),
  "search-compare": [post("search/count")],
  "search-bar": [post("search/query")],
  "case-memo-card.button.remove-mutate": [`DELETE ${caseApi}/notes/{noteId}`],
  "case-memo-card.button.button-primary": [`POST ${caseApi}/notes`],
  "evidence-hash-button.button.rehash-mutate": [`POST ${caseApi}/evidence/{citationId}/hash`],
  "seal-details.button.rehash-mutate": [`POST ${caseApi}/evidence/{citationId}/hash`],
  "note-panel": get("review-history"),
  "integrity-seal": [`GET ${caseApi}`],
  "related-media": get("related-media"),
  "report-preview": get("review-map", "case"),
  "run-plan-groups": ["GET /api/run-plan/preview"],
  "archive-search": get("source-archive-entries"),
  "hex-scroll": get("source-hex-range"),
  "sqlite-wal-banner": get("source-sqlite-wal-preview"),
};
const apiByDialog: Record<string, string[]> = {
  "환경 점검": ["GET /api/doctor"],
  "케이스 전환": ["GET /api/cases", "GET /api/runs"],
  "케이스 만들기": ["GET /api/run-plan/preview"],
  "사건 정보 편집": [`GET ${caseApi}`],
  "증거 추가": [`GET ${caseApi}`],
  "케이스에 연결": ["GET /api/cases"],
  "런 추가": [`GET ${caseApi}`, "GET /api/run-plan/preview"],
  "보고서 내보내기": get("review-counts"),
  "케이스 없이 빠른 런": ["GET /api/collect/profiles", "GET /api/run-plan/preview"],
  "태그 관리": [`GET ${caseApi}/tags`],
  "처리 문제 · {reasonLabel}": get("problems"),
};

const locationOverrides: Readonly<Record<string, { readonly selector?: Selector; readonly route?: string }>> =
  {
    "EvidenceTail.link.원본 아티팩트 행으로 이동": {
      selector: { role: "link", name: "원본 아티팩트 행으로 이동" },
      route: `${route("timeline")}?row={row}&mode=meta`,
    },
    "FilterBar.textbox.태그": {
      selector: { role: "combobox", name: "태그" },
      route: route("review"),
    },
    "FilterPopoverBody.textbox.태그": {
      selector: { role: "combobox", name: "태그" },
    },
    "Field.button.찾아보기": { route: route("process", { kind: "ntfs-meta" }) },
    "cross-case-current": { route: route("process", { kind: "cross-case" }) },
    "cross-case-ineligible": { route: route("process", { kind: "cross-case" }) },
    "empty-action.button.action-command": { route: route("analysis", { kind: "carve" }) },
    "field.button.set-show-ineligible": { route: route("process", { kind: "cross-case" }) },
    "field.checkbox.on-change": { route: route("process", { kind: "ocr-batch" }) },
    "field.checkbox.toggle": { route: route("process", { kind: "ocr-batch" }) },
    "field.combobox.id": { route: route("process", { kind: "vsc" }) },
    "field.combobox.id-2": { route: route("process", { kind: "ntfs-meta" }) },
    "field.textbox.id": { route: route("process", { kind: "ocr-batch" }) },
    "field.textbox.id-2": { route: route("process", { kind: "memory-import" }) },
    "snapshot-loading": { route: route("process", { kind: "vsc" }) },
  };

export function generateMap(src: string) {
  const features: Record<string, Feature> = {};
  const commands = commandFeatures();
  for (const file of readdirSync(src, { recursive: true, encoding: "utf8" }).sort()) {
    if (!file.endsWith(".tsx") || /(?:\.test|testSupport|testUtils)\.tsx$/.test(file)) continue;
    const portable = file.replaceAll("\\", "/");
    for (const { selector, component, label, kind, shortcut, command } of elements(
      file,
      readFileSync(join(src, file), "utf8"),
    ).features) {
      const id = "testId" in selector ? selector.testId : `${component}.${selector.role}.${selector.name}`;
      const binding = command ? commands[`command.${command}`] : undefined;
      const location = locationOverrides[id];
      features[id] ??= {
        label,
        kind,
        selector: location?.selector ?? selector,
        route: location?.route ?? locationFor(portable, component),
        shortcut: shortcut ?? binding?.shortcut ?? null,
        api:
          actionApis[id] ??
          apiById[id] ??
          binding?.api ??
          (kind === "dialog" ? apiByDialog[label] : undefined) ??
          [],
        context: `${portable}#${component}`,
      };
    }
  }
  function entry(
    id: string,
    kind: string,
    label: string,
    selector: Selector,
    url: string,
    api: string[] = [],
    shortcut: string | null = null,
  ) {
    features[id] = { label, kind, route: url, selector, shortcut, api };
  }
  for (const id of COLLECTION_IDS) {
    const label = collectionDef(id).label;
    entry(
      `screen.${id}`,
      "screen",
      label,
      screenSelectors[id] ?? { role: "grid", name: `${label} 목록` },
      route(id),
      screenApis[id] ?? get(id),
    );
  }
  entry("screen.landing", "screen", "케이스 시작", { testId: "landing" }, root, [
    "GET /api/runs",
    "GET /api/cases",
  ]);
  entry("screen.token", "screen", "연결", { testId: "token-gate" }, root, ["GET /api/runs"]);
  entry("screen.viewer-window", "screen", "뷰어 창", { testId: "popout-shell" }, `${root}?popout=viewer`);
  for (const stage of Object.values(STAGE_DEFS))
    entry(
      `stage.${stage.id}`,
      "action",
      stage.label,
      { role: "button", name: stage.label },
      route(stage.home),
      features[`screen.${stage.home}`]?.api,
      stage.shortcut,
    );
  for (const view of VIEW_DEFS)
    entry(
      `view.${view.id}`,
      "action",
      view.label,
      { role: "button", name: view.label },
      viewRoutes[view.id],
      [],
      view.shortcut,
    );
  for (const mode of MODE_ORDER)
    entry(
      `viewer.tab.${mode}`,
      "panel",
      MODE_LABELS[mode],
      { role: "tab", name: MODE_LABELS[mode] },
      `${route("artifacts")}?row={row}&mode=${mode}`,
      modeApis[mode],
    );
  entry(
    "filter.query",
    "action",
    "이 목록에서 찾기",
    { role: "searchbox", name: "이 목록에서 찾기" },
    route("files"),
    get("files"),
    "/",
  );
  entry("menu.item", "action", "열린 메뉴 항목", { testId: "menu-item-{id}" }, route("files"));
  for (const role of ["menuitem", "menuitemradio", "menuitemcheckbox"])
    entry(`menu.${role}`, "action", "열린 메뉴의 표시 이름", { role, name: "{label}" }, route("files"));
  entry("grid.rows", "action", "행 선택", { role: "row" }, route("files"), [], "Space");
  for (const name of ["선택 항목 분석", "관련 항목 표시"])
    entry(`dialog.${name}`, "dialog", name, { role: "dialog", name }, route("artifacts"));
  for (const [id, key] of Object.entries({
    "palette-button": "Control+k",
    "help-button": "?",
    "tree-drawer-toggle": "Alt+0",
    "viewer-popout-return": "Control+Shift+v",
  })) {
    if (features[id]) features[id].shortcut = key;
  }
  for (const [id, feature] of Object.entries(commands)) {
    if (features[id]) throw new Error(`Duplicate feature id: ${id}`);
    features[id] = feature;
  }
  return {
    version: 1,
    usage: {
      route:
        "Canonical URL or one example host route. Substitute named parameters; select a row or open the enclosing panel/dialog before acting.",
      selector:
        "Playwright exact accessible role and name, or test ID. A repeated control is scoped to its visible row, menu or dialog. Braces mark values supplied by the case.",
      api: "Feature-specific requests (conditional on case, inputs and cache). [] indicates local UI or delegated work; destination screens and command entries list their requests. Background polling is shared.",
    },
    features: Object.fromEntries(Object.entries(features).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))),
  };
}
