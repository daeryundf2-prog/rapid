import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { expect, it } from "vitest";
import { generateMap } from "../scripts/feature-map";
import { elements, withFeatureSelectors } from "./featureMap/elements";
import { parseHash } from "./router";

const frontend = dirname(dirname(fileURLToPath(import.meta.url)));
const mapPath = join(frontend, "feature-map.json");

it("keeps the checked-in console feature map synchronized with routes, controls and commands", () => {
  const map = generateMap(join(frontend, "src"));
  if (process.env.UPDATE_CONSOLE_FEATURE_MAP === "1")
    writeFileSync(mapPath, `${JSON.stringify(map, null, 2)}\n`);
  expect(JSON.parse(readFileSync(mapPath, "utf8"))).toEqual(map);
});

it("routes feature-map actions to the screens that render them", () => {
  const { features } = generateMap(join(frontend, "src"));
  const routeOf = (id: string, row = "timeline||/events/2|") => {
    const feature = features[id];
    if (!feature) throw new Error(`Missing feature-map action: ${id}`);
    const path = feature.route.replace("{runId}", "synthetic").replace("{row}", encodeURIComponent(row));
    const url = new URL(path, "http://localhost");
    return parseHash(url.hash);
  };
  expect(routeOf("overview.link.stage-link")).toEqual({ runId: "synthetic", collection: "analysis" });
  for (const action of ["compare", "extract"]) {
    for (const id of [
      `snapshot-actions.button.analysis-snapshot-${action}`,
      `command.analysis.snapshot.${action}`,
    ]) {
      expect(routeOf(id), id).toEqual({ runId: "synthetic", collection: "analysis", kind: "vsc" });
    }
    expect(routeOf(`command.analysis.run.vsc-${action}`)).toEqual({
      runId: "synthetic",
      collection: "files",
    });
  }
  expect(routeOf("analysis-process-link")).toEqual({
    runId: "synthetic",
    collection: "analysis",
    kind: "ocr-batch",
  });
  for (const [id, kind] of [
    ["AnalysisDialog.button.취소", "ocr-batch"],
    ["Field.button.찾아보기", "ntfs-meta"],
    ["field.button.set-show-ineligible", "cross-case"],
    ["field.combobox.id", "vsc"],
    ["field.combobox.id-2", "ntfs-meta"],
    ["field.textbox.id-2", "memory-import"],
    ["field.checkbox.toggle", "ocr-batch"],
  ] as const) {
    expect(routeOf(id), id).toEqual({ runId: "synthetic", collection: "process", kind });
  }
  expect(routeOf("explorer-more-{id}")).toEqual({ runId: "synthetic", collection: "files", dir: "" });
  expect(routeOf("empty-action.button.action-command")).toEqual({
    runId: "synthetic",
    collection: "analysis",
    kind: "carve",
  });
  expect(routeOf("empty-hint-link.button.event-stop-propagation")).toEqual({
    runId: "synthetic",
    collection: "files",
  });
  expect(routeOf("EvidenceTail.link.원본 아티팩트 행으로 이동")).toMatchObject({
    runId: "synthetic",
    collection: "timeline",
    row: { collection: "timeline", locator: "/events/2" },
    mode: "meta",
  });
  expect(routeOf("command.viewer.mark.relevant", "files||/files/2|")).toMatchObject({
    runId: "synthetic",
    collection: "files",
    row: { collection: "files", locator: "/files/2" },
  });
  expect(routeOf("command.review.mark.relevant")).toEqual({
    runId: "synthetic",
    collection: "files",
  });
});

it("keeps an ambiguous action's selector across unrelated insertions", () => {
  const action = "<button onClick={saveDraft}>{label}</button>";
  const render = (other: string) => `function Editor(){return <>${other}${action}</>}`;
  const id = elements("Editor.tsx", render("")).features[0]?.selector;
  expect(id).toEqual({ testId: "editor.button.save-draft" });
  expect(withFeatureSelectors("Editor.tsx", render("<button onClick={cancel}>{other}</button>"))).toContain(
    'data-testid="editor.button.save-draft"',
  );
});

it("gives a password input a DOM hook usable on the guest screen", () => {
  const source = 'function TokenForm(){return <input type="password" aria-label="API 토큰" />}';
  const selector = elements("TokenForm.tsx", source).features[0]?.selector;
  expect(selector).toEqual({ testId: "token-form.input.api-토큰" });
  expect(withFeatureSelectors("TokenForm.tsx", source)).toContain('data-testid="token-form.input.api-토큰"');
});

// WHY: Only a test ID assigned in the shipped JavaScript is evidence of a hook. The same text can survive in unrelated strings.
it("resolves mapped test hooks and accessible-name text against the shipped chunks", () => {
  const assets = join(frontend, "../rapidtriage/web/static/v2/assets");
  const ids = new Set<string>();
  const patterns: RegExp[] = [];
  const text = new Set<string>();
  const nameTemplates: string[][] = [];
  const roles = new Set<string>();
  const htmlTags = new Set<string>();
  for (const name of readdirSync(assets).filter((name) => name.endsWith(".js"))) {
    const source = ts.createSourceFile(
      name,
      readFileSync(join(assets, name), "utf8"),
      ts.ScriptTarget.Latest,
      true,
      ts.ScriptKind.JS,
    );
    function visit(node: ts.Node) {
      if (ts.isStringLiteralLike(node)) text.add(node.text.trim().replace(/\s+/g, " "));
      if (ts.isCallExpression(node) && node.arguments[0] && ts.isStringLiteralLike(node.arguments[0]))
        htmlTags.add(node.arguments[0].text);
      if (
        ts.isPropertyAssignment(node) &&
        node.name.getText().replace(/["']/g, "") === "role" &&
        ts.isStringLiteralLike(node.initializer)
      )
        roles.add(node.initializer.text);
      if (ts.isTemplateExpression(node))
        nameTemplates.push([node.head.text, ...node.templateSpans.map((s) => s.literal.text)]);
      if (
        ts.isPropertyAssignment(node) &&
        /^(?:data-testid|testId)$/.test(node.name.getText().replace(/["']/g, ""))
      ) {
        const expr = node.initializer;
        if (ts.isStringLiteralLike(expr)) ids.add(expr.text);
        if (ts.isTemplateExpression(expr)) {
          const pieces = [expr.head.text, ...expr.templateSpans.map((span) => span.literal.text)];
          if (pieces.some(Boolean))
            patterns.push(
              new RegExp(`^${pieces.map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join(".+")}$`),
            );
        }
      }
      ts.forEachChild(node, visit);
    }
    visit(source);
  }
  const roleTags: Record<string, string[]> = {
    button: ["button", "summary"],
    textbox: ["input", "textarea"],
    searchbox: ["input"],
    combobox: ["select"],
    slider: ["input"],
    spinbutton: ["input"],
    checkbox: ["input"],
    radio: ["input"],
    link: ["a"],
    list: ["ul", "ol"],
    region: ["section"],
    navigation: ["nav"],
    group: ["fieldset", "details"],
    table: ["table"],
    complementary: ["aside"],
    main: ["main"],
    search: ["search"],
  };
  const map: ReturnType<typeof generateMap> = JSON.parse(readFileSync(mapPath, "utf8"));
  const missing = Object.entries(map.features)
    .filter(([, { selector }]) => {
      if ("testId" in selector)
        return !ids.has(selector.testId) && !patterns.some((p) => p.test(selector.testId));
      if (!roles.has(selector.role) && !roleTags[selector.role]?.some((tag) => htmlTags.has(tag)))
        return true;
      if (!selector.name || /^\{\w+\}$/.test(selector.name) || text.has(selector.name)) return false;
      const name = selector.name;
      return !nameTemplates.some((parts) => {
        if (!parts.some((p) => p.trim())) return false;
        const escaped = parts.map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
        const match = new RegExp(`^${escaped.join("(.+)")}$`).exec(name);
        return !!match && match.slice(1).every((value) => /^\{\w+\}$/.test(value) || text.has(value));
      });
    })
    .map(([key]) => key);
  expect(missing, "Rebuild the console, then regenerate the map if the public selector changed").toEqual([]);
}, 30_000);

it("keeps both published SQLite paging selectors on the same actions after a reset is inserted", () => {
  const file = "features/viewer/views/SqliteView.tsx";
  const code = readFileSync(join(frontend, "src", file), "utf8");
  const at = code.lastIndexOf("<button", code.indexOf("disabled={offset === 0}"));
  expect(at).toBeGreaterThan(-1);
  const reset = "<button onClick={() => setOffset(0)}>{resetLabel}</button>";
  for (const source of [code, code.slice(0, at) + reset + code.slice(at)]) {
    const output = withFeatureSelectors(file, source) ?? source;
    for (const [id, label] of [
      ["set-offset", "이전"],
      ["set-offset-2", "다음"],
    ] as const) {
      const buttons = [
        ...output.matchAll(
          new RegExp(`<button[^<]*?data-testid="sqlite-view.button.${id}"[^<]*?</button>`, "g"),
        ),
      ];
      expect(buttons.map(([button]) => button.includes(label))).toEqual([true]);
    }
  }
});

it("requires explicit test hooks for controls that share an inferred ID", () => {
  const node = (arg: string) => `<button onClick={() => update(${arg})}>{label}</button>`;
  expect(() => elements("Editor.tsx", `function Editor(){return <>${node("a")}${node("b")}</>}`)).toThrow(
    /editor.button.update/,
  );
});

it("discovers the column resize handle and all five operable panel separators", () => {
  const { features } = generateMap(join(frontend, "src"));
  expect(features["grid-resize-{id}"]).toMatchObject({
    kind: "action",
    selector: { testId: "grid-resize-{id}" },
  });
  const separators = Object.values(features).filter(
    ({ context, selector }) =>
      context?.startsWith("shell/Layout.tsx#") && "role" in selector && selector.role === "separator",
  );
  expect(separators).toHaveLength(5);
  for (const feature of separators)
    expect(feature).toMatchObject({ kind: "action", selector: { name: expect.any(String) } });
});

it("excludes permanently hidden wizard controls while keeping conditionally visible actions", () => {
  const { features } = generateMap(join(frontend, "src"));
  expect(features["case-wizard.button.button"]).toBeUndefined();
  const source =
    "function Editor(){return <><button hidden={true}>Hidden</button><button hidden={busy}>Save</button></>}";
  expect(elements("Editor.tsx", source).features.map((feature) => feature.label)).toEqual(["Save"]);
});
