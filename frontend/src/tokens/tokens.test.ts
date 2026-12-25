import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
// @ts-expect-error untyped node script (the check:contrast gate); its checks are reused here
import * as gate from "../../scripts/check-contrast.mjs";

const {
  contrastChecks,
  contrastMinimum,
  cvdDelta,
  deltaE2000,
  dimViolations,
  MODES,
  parseThemes,
  STATUS_SEPARATION,
  statusSeparation,
} = gate;

const read = (path: string) => readFileSync(resolve(__dirname, path), "utf8");
const tokens = read("./tokens.css");
const themes = parseThemes(tokens) as Record<string, Record<string, string>>;

interface Separation {
  a: string;
  b: string;
  ok: boolean;
  margin: number;
  delta: Record<string, number>;
}

const failingPairs = (vars: Record<string, string>, mode = "dark") =>
  (statusSeparation(vars, mode) as Separation[]).filter((r) => !r.ok).map((r) => `${r.a}/${r.b}`);

describe("colour modes", () => {
  it("tokens.css has one complete block per mode (dark, light, high contrast ×2, 색약 안전, 저조도) plus print", () => {
    expect(Object.keys(themes).sort()).toEqual([...MODES].sort());
    const colours = Object.keys(themes.dark ?? {}).filter((k) =>
      /^#[0-9a-f]{6}$/i.test(themes.dark?.[k] ?? ""),
    );
    for (const [mode, vars] of Object.entries(themes)) {
      const missing = colours.filter((k) => !/^#[0-9a-f]{6}$/i.test(vars[k] ?? ""));
      expect(missing, mode).toEqual([]);
    }
  });

  it("every mode passes its contrast gate; high-contrast modes hold text to 7:1 and lines to 4.5:1", () => {
    for (const [mode, vars] of Object.entries(themes)) {
      const failing = (contrastChecks(vars, mode) as { ok: boolean; label: string; bgTok: string }[])
        .filter((c) => !c.ok)
        .map((c) => `${mode} ${c.label} on ${c.bgTok}`);
      expect(failing).toEqual([]);
    }
    expect(contrastMinimum("hc-dark", "text")).toBe(7);
    expect(contrastMinimum("hc-light", "line")).toBe(4.5);
    expect(contrastMinimum("dark", "text")).toBe(4.5);
  });

  it("ships the segmented control with the edge that high contrast draws", () => {
    const staticRoot = "../../../rapidtriage/web/static";
    const page = new DOMParser().parseFromString(read(`${staticRoot}/v2/index.html`), "text/html");
    const borders = Array.from(page.querySelectorAll<HTMLLinkElement>('link[rel~="stylesheet"]')).flatMap(
      (link) => {
        const sheet = new CSSStyleSheet();
        sheet.replaceSync(read(`${staticRoot}${link.getAttribute("href")}`));
        return Array.from(sheet.cssRules).flatMap((rule) =>
          rule instanceof CSSStyleRule && rule.selectorText === ".segmented" ? [rule.style.border] : [],
        );
      },
    );
    expect(borders).toEqual(["1px solid var(--quiet-edge)"]);
    expect(themes["hc-dark"]?.["--quiet-edge"]).toBe("var(--line)");
    expect(themes["hc-light"]?.["--quiet-edge"]).toBe("var(--line)");
  });

  it("저조도 stays dim and warm; the dark palette would not", () => {
    expect(dimViolations(themes.dim)).toEqual([]);
    expect(dimViolations(themes.dark).length).toBeGreaterThan(0);
  });

  it("the print palette is the light palette on white paper", () => {
    const hexes = (vars: Record<string, string> = {}) =>
      Object.fromEntries(
        Object.entries(vars).filter(([k, v]) => k !== "--surface-0" && /^#[0-9a-f]{6}$/i.test(v)),
      );
    expect(themes.print?.["--surface-0"]).toBe("#ffffff");
    expect(hexes(themes.print)).toEqual(hexes(themes.light));
  });

  it("text on component tints is gated: the 35% search hit in 저조도 and a 16% print info badge fail (review #109)", () => {
    type Check = { ok: boolean; label: string; ratio: number };
    const failing = (vars: Record<string, string>, mode: string) =>
      (contrastChecks(vars, mode) as Check[]).filter((c) => !c.ok).map((c) => c.label);
    const dim35 = { ...themes.dim, "--hit-bg": "color-mix(in srgb, var(--warn) 35%, transparent)" };
    expect(failing(dim35, "dim")).toEqual(["search hit text (.viewer-hit)"]);
    const print16 = {
      ...themes.print,
      "--info": "#2063d5",
      "--badge-info-bg": "color-mix(in srgb, var(--info) 16%, var(--surface-1))",
    };
    expect([...new Set(failing(print16, "print"))]).toEqual(["badge info text"]);
    const hit = (contrastChecks(themes.dim, "dim") as Check[]).find((c) => c.label.startsWith("search hit"));
    expect(hit?.ratio).toBeGreaterThan(5);
    // WHY: a transparent 12% badge tint over a hovered (surface-2) or selected row fell under the text minimum (https://www.w3.org/TR/WCAG21/#contrast-minimum) in light, 저조도 and dark high contrast (review #109 follow-up).
    const transparent = (vars: Record<string, string> = {}) => ({
      ...vars,
      "--badge-info-bg": "color-mix(in srgb, var(--info) 12%, transparent)",
      "--badge-danger-bg": "color-mix(in srgb, var(--danger) 12%, transparent)",
    });
    const onRows = (mode: string) =>
      (contrastChecks(transparent(themes[mode]), mode) as (Check & { bgTok: string })[])
        .filter((c) => !c.ok && c.label.startsWith("badge"))
        .map((c) => `${c.label} on ${c.bgTok}`);
    expect(onRows("light")).toContain("badge danger text on --badge-danger-bg@--surface-2");
    expect(onRows("dim")).toContain("badge info text on --badge-info-bg@--surface-2");
    expect(onRows("hc-dark")).toContain("badge info text on --badge-info-bg@--surface-2");
  });

  it("print redeclares every token a mode block sets, so no mode's tint reaches paper (review #109 follow-up)", () => {
    const css = tokens.replace(/\/\*[\s\S]*?\*\//g, "");
    const declared = (body: string) => [...body.matchAll(/(--[\w-]+)\s*:/g)].map((m) => m[1]);
    const print = css.slice(css.indexOf("@media print"));
    const printBody = print.slice(print.indexOf("{", print.indexOf(":root")) + 1, print.indexOf("}"));
    const onPaper = new Set(declared(printBody));
    const leaks = [...css.matchAll(/:root\[data-theme="([\w-]+)"\]\s*\{([^}]*)\}/g)].flatMap(
      ([, mode, body]) =>
        declared(body ?? "")
          .filter((name) => !onPaper.has(name))
          .map((name) => `${mode} ${name}`),
    );
    expect(leaks).toEqual([]);
  });

  it("light-surface rules outside tokens.css cover 고대비 라이트 too (review #109: #98's folded tree strip)", () => {
    const src = resolve(__dirname, "..");
    const lightOnly = (readdirSync(src, { recursive: true }) as string[])
      .filter((file) => file.endsWith(".css") && !file.endsWith("tokens.css"))
      .flatMap((file) =>
        readFileSync(resolve(src, file), "utf8")
          .split("\n")
          .filter(
            (line) => line.includes('[data-theme="light"]') && !line.includes('[data-theme="hc-light"]'),
          )
          .map((line) => `${file}: ${line.trim()}`),
      );
    expect(lightOnly).toEqual([]);
  });
});

describe("review-status colours (F1)", () => {
  it("every mode keeps the statuses apart from each other, danger/warn/accent, --ok and the tags for every vision", () => {
    for (const [mode, vars] of Object.entries(themes)) {
      const results = statusSeparation(vars, mode) as Separation[];
      // 5 statuses: 10 status pairs + 15 status × danger/warn/accent + 45 status × --ok/--tag-1…8.
      expect(results, mode).toHaveLength(70);
      expect(failingPairs(vars, mode).map((p) => `${mode} ${p}`)).toEqual([]);
      // ΔE00 10 is the floor: every pair clears it by at least 1 for normal, deutan, protan and tritan.
      for (const r of results) {
        for (const vision of ["normal", "deutan", "protan", "tritan"])
          expect(r.delta[vision], `${mode} ${r.a}/${r.b} ${vision}`).toBeGreaterThanOrEqual(11);
      }
    }
  });

  it("관련 있음 is not the danger red in any mode", () => {
    for (const [mode, vars] of Object.entries(themes)) {
      expect(vars["--status-relevant"], mode).not.toBe(vars["--danger"]);
      const pair = (statusSeparation(vars, mode) as Separation[]).find(
        (r) => r.a === "--status-relevant" && r.b === "--danger",
      );
      expect(pair?.delta.normal ?? 0, mode).toBeGreaterThanOrEqual(STATUS_SEPARATION.relevantVsDanger);
    }
  });

  it("the gate fails the old palette (relevant = danger red, report ≈ accent for deutans)", () => {
    const old = {
      ...themes.light,
      "--accent": "#2063d5",
      "--status-relevant": "#b63131",
      "--status-report": "#6c4bbf",
      "--status-excluded": "#a5520c",
    };
    const failing = failingPairs(old);
    expect(failing).toContain("--status-relevant/--danger");
    expect(failing).toContain("--status-report/--accent");
  });

  it("the margin rule fails the #99 palette that sat 0.5–0.9 above the floor (review #99 P3)", () => {
    const pr99Dark = {
      ...themes.dark,
      "--status-relevant": "#e024b7",
      "--status-bookmark": "#38bd92",
      "--status-needs-review": "#00dcf8",
      "--status-report": "#7c65fa",
      "--ok": "#4cc468",
      "--tag-3": "#4cc468",
    };
    expect(failingPairs(pr99Dark)).toEqual(
      expect.arrayContaining([
        "--status-relevant/--status-report", // protan 10.9
        "--status-bookmark/--status-needs-review", // tritan 10.9
        "--status-bookmark/--ok", // normal 10.5, tritan 2.1
        "--status-bookmark/--tag-3",
      ]),
    );
  });

  it("색약 안전 asks red-green viewers for the same ΔE 20 between verdicts that normal vision gets", () => {
    const cvd = themes.cvd ?? {};
    const strict = (statusSeparation(cvd, "cvd") as (Separation & { kind: string })[]).filter(
      (r) => r.kind !== "neighbour",
    );
    for (const r of strict) {
      expect(r.delta.deutan, `${r.a}/${r.b}`).toBeGreaterThanOrEqual(STATUS_SEPARATION.cvdMode);
      expect(r.delta.protan, `${r.a}/${r.b}`).toBeGreaterThanOrEqual(STATUS_SEPARATION.cvdMode);
    }
    // The default dark palette does not meet that bar.
    expect(failingPairs(themes.dark ?? {}, "cvd").length).toBeGreaterThan(0);
  });

  it("CIEDE2000 matches the Sharma et al. reference pairs and the simulation keeps greys grey", () => {
    // Sharma, Wu & Dalal (2005) test data, pairs 1 and 17.
    expect(deltaE2000([50, 2.6772, -79.7751], [50, 0, -82.7485])).toBeCloseTo(2.0425, 3);
    expect(deltaE2000([50, 2.5, 0], [73, 25, -18])).toBeCloseTo(27.1492, 3);
    expect(cvdDelta("#808080", "#808080", "deutan")).toBeCloseTo(0, 5);
    // Red and green collapse for deuteranopes far more than for normal vision.
    expect(cvdDelta("#d03030", "#30a030", "deutan")).toBeLessThan(
      cvdDelta("#d03030", "#30a030", "normal") / 2,
    );
  });
});

describe("type scale (F4) and surfaces (F5)", () => {
  const px = (name: string) => {
    const m = new RegExp(`${name}:\\s*([\\d.]+)rem`).exec(tokens);
    return m ? Number(m[1]) * 16 : Number.NaN;
  };

  it("body 14, table and aux 13, title steps at least 1.25× apart", () => {
    expect(px("--fs-body")).toBe(14);
    expect(px("--fs-table")).toBe(13);
    expect(px("--fs-table-aux")).toBe(13);
    expect(px("--fs-aux")).toBe(13);
    expect(px("--fs-screen-title") / px("--fs-panel-title")).toBeGreaterThanOrEqual(1.25);
    expect(px("--fs-case") / px("--fs-screen-title")).toBeGreaterThanOrEqual(1.25);
    expect(px("--fs-figure")).toBeGreaterThan(px("--fs-case"));
  });

  it("dense surfaces use the table size; the opened file's name is the large text beside the list, not the stage", () => {
    expect(read("../features/grid/grid.css")).toMatch(/\.grid-root \{[^}]*font-size: var\(--fs-table\)/);
    expect(read("../features/views/views.css")).toMatch(
      /\.view-switch-host \{[^}]*font-size: var\(--fs-table\)/,
    );
    expect(read("../features/stages/stages.css")).toMatch(
      /\.stage-heading \{[^}]*font-size: var\(--fs-panel-title\)/,
    );
    expect(read("../features/viewer/styles/frame.css")).toMatch(
      /\.viewer-title \{[^}]*font-size: var\(--fs-screen-title\)/,
    );
  });

  it("input edges are the full control line (checked ≥ 3:1 by check:contrast)", () => {
    expect(tokens).toMatch(/--field-edge: var\(--line\);/);
    expect(read("./controls.css")).not.toMatch(/--field-edge:/);
  });
});

describe("verdict is a glyph, never a tint (F2) and the cursor is its own mark (F3)", () => {
  it("no review-status background tints on rows, cards, thumbnails or chat bubbles", () => {
    for (const file of ["grid.css", "gridStates.css", "gridColumns.css"]) {
      const grid = read(`../features/grid/${file}`);
      expect(grid, file).not.toMatch(/data-mark=/);
      expect(grid, file).not.toMatch(/--row-bg/);
    }
    for (const file of ["../features/views/mapView.css", "../features/views/views.css"]) {
      const css = read(file);
      expect(css, file).not.toMatch(/\[data-review=/);
      expect(css, file).not.toMatch(/color-mix\(in srgb, var\(--status-/);
    }
  });

  it("the cursor row has a bar above the sticky cells, a ring under keyboard focus; selection is the tint", () => {
    const grid = read("../features/grid/grid.css");
    expect(grid).toMatch(
      /\.grid-row\.is-focused::after,\s*\.grid-row:focus-visible::after \{[^}]*z-index: 3;[^}]*box-shadow: inset 3px 0 0 var\(--focus\);/,
    );
    expect(grid).toMatch(
      /\.grid-row:focus-visible::after \{\s*box-shadow: inset 0 0 0 var\(--focus-width\) var\(--focus\);/,
    );
    expect(grid).toMatch(
      /\.grid-row:is\(\.is-selected, \.is-focused\) \{\s*background: var\(--bg-selected\);\s*\}/,
    );
    expect(grid).toMatch(/\.grid-verdict \{[^}]*width: 14px;/);
  });
});
