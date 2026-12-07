import type { ByRoleMatcher, ByRoleOptions } from "@testing-library/react";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
// @ts-expect-error The Node scenario driver is plain JavaScript.
import { compileScenario, performStep } from "../../e2e/drive-actions.mjs";
import scenario from "../../e2e/scenarios/palette-search.json";
import map from "../../feature-map.json";
import { CommandButton } from "../commands/CommandButton";
import { registerCommand, resetCommandRegistry } from "../commands/registry";
import { KEY_MAP } from "../contracts/command";
import { registerCaseCommands } from "../features/case/commands";
import { buildTreeCommands } from "../features/tree/commands";
import { resetAppStore, useAppStore } from "../state/store";
import { CommandPalette } from "./CommandPalette";
import { HelpOverlay } from "./HelpOverlay";

function setup() {
  const opener = document.createElement("button");
  opener.textContent = "opener";
  document.body.append(opener);
  opener.focus();
  const go = vi.fn();
  const theme = vi.fn();
  registerCommand({ id: "navigate.timeline", label: "이동: 타임라인", group: "navigate", run: go });
  registerCommand({ id: "app.theme.toggle", label: "테마 전환", group: "app", run: theme });
  registerCommand({
    id: "case.cancel",
    label: "런 취소",
    group: "case",
    run: vi.fn(),
    disabledReason: () => "실행 중인 런이 아닙니다",
  });
  render(<CommandPalette />);
  act(() => useAppStore.getState().setOverlay("palette", true));
  return { opener, go, theme };
}

const input = () => screen.getByRole("combobox");
const options = () => screen.getAllByRole("option");
const activeOption = () => {
  const id = input().getAttribute("aria-activedescendant");
  return id ? document.getElementById(id) : null;
};

beforeEach(() => {
  resetCommandRegistry();
  window.history.replaceState(null, "", "/v2/");
  resetAppStore({ route: { runId: null, collection: null } });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  resetCommandRegistry();
  document.body.innerHTML = "";
});

describe("CommandPalette", () => {
  it.each(["button", "palette"])("submits one sample request when %s starts it", async (first) => {
    let finish!: (reply: Response) => void;
    const request = new Promise<Response>((resolve) => {
      finish = resolve;
    });
    const post = vi.fn(() => request);
    vi.stubGlobal("fetch", post);
    registerCaseCommands({ reportCandidates: 0 });
    render(
      <>
        <CommandButton command="case.sample" />
        <CommandPalette />
      </>,
    );
    const button = screen.getByRole("button", { name: "샘플 케이스 실행" });
    function enterSample() {
      act(() => useAppStore.getState().setOverlay("palette", true));
      fireEvent.change(input(), { target: { value: "샘플 케이스 실행" } });
      fireEvent.keyDown(input(), { key: "Enter" });
    }
    if (first === "button") {
      fireEvent.click(button);
      enterSample();
    } else {
      enterSample();
      fireEvent.click(button);
    }
    expect(post).toHaveBeenCalledTimes(1);
    expect(post).toHaveBeenCalledWith("/api/sample-case/run", expect.objectContaining({ method: "POST" }));
    expect(button.getAttribute("aria-busy")).toBe("true");
    await act(async () => finish(Response.json({ run: { run_id: "sample-run" } })));
    expect(button.hasAttribute("aria-busy")).toBe(false);
    expect(useAppStore.getState().route.runId).toBe("sample-run");
  });

  it("is a labelled modal dialog with a combobox driving a grouped listbox", () => {
    setup();
    const dialog = screen.getByRole("dialog");
    expect(dialog.getAttribute("aria-modal")).toBe("true");
    expect(dialog.getAttribute("aria-labelledby")).toBeTruthy();
    expect(document.activeElement).toBe(input());
    const listbox = screen.getByRole("listbox");
    expect(input().getAttribute("aria-controls")).toBe(listbox.id);
    expect(screen.getAllByRole("group").length).toBe(3);
    expect(activeOption()?.getAttribute("aria-selected")).toBe("true");
  });

  it("fuzzy-filters, moves with arrows and runs with Enter, then returns focus", () => {
    const { opener, theme } = setup();
    fireEvent.change(input(), { target: { value: "테마" } });
    expect(options().map((o) => o.textContent)).toEqual([
      "테마 전환",
      "‘테마’ 전체 검색케이스를 먼저 선택하세요",
    ]);
    fireEvent.change(input(), { target: { value: "" } });
    const first = activeOption()?.textContent;
    fireEvent.keyDown(input(), { key: "ArrowDown" });
    expect(activeOption()?.textContent).not.toBe(first);
    fireEvent.keyDown(input(), { key: "ArrowUp" });
    expect(activeOption()?.textContent).toBe(first);
    fireEvent.change(input(), { target: { value: "theme" } });
    fireEvent.keyDown(input(), { key: "Enter" });
    expect(theme).toHaveBeenCalledTimes(1);
    expect(useAppStore.getState().paletteOpen).toBe(false);
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.activeElement).toBe(opener);
  });

  it.each(["keyboard", "pointer"])("focuses the active tree item via palette %s", async (method) => {
    useAppStore.getState().navigate({ runId: "r1", collection: "files" });
    setup();
    const tree = document.createElement("ul");
    tree.setAttribute("role", "tree");
    const item = document.createElement("li");
    item.setAttribute("role", "treeitem");
    item.tabIndex = 0;
    tree.append(item);
    document.body.append(tree);
    act(() => {
      for (const command of buildTreeCommands("r1", [])) registerCommand(command);
    });
    fireEvent.change(input(), { target: { value: "tree.focus" } });
    if (method === "keyboard") fireEvent.keyDown(input(), { key: "Enter" });
    else fireEvent.click(screen.getByRole("option", { name: "탐색 트리로 포커스 이동" }));

    await new Promise<void>((resolve) => window.requestAnimationFrame(() => resolve()));
    expect(document.activeElement).toBe(item);
  });

  it("keeps disabled commands visible with their reason and does not run them", () => {
    setup();
    fireEvent.change(input(), { target: { value: "런 취소" } });
    const option = options()[0];
    expect(option?.getAttribute("aria-disabled")).toBe("true");
    expect(option?.textContent).toContain("실행 중인 런이 아닙니다");
    fireEvent.keyDown(input(), { key: "Enter" });
    expect(useAppStore.getState().paletteOpen).toBe(true);
  });

  it("offers a global search entry for free text when a case is open", () => {
    useAppStore.getState().navigate({ runId: "r1", collection: "files" });
    setup();
    fireEvent.change(input(), { target: { value: "powershell" } });
    expect(options().at(-1)?.textContent).toContain("‘powershell’ 전체 검색");
    fireEvent.keyDown(input(), { key: "ArrowUp" });
    fireEvent.keyDown(input(), { key: "Enter" });
    expect(window.location.hash).toBe("#/case/r1/explore/search?q=powershell");
  });

  it("puts a typed date-time first and opens the timeline around it", () => {
    useAppStore.getState().navigate({ runId: "r1", collection: "files" });
    setup();
    fireEvent.change(input(), { target: { value: "2026-04-18 14:30" } });
    expect(activeOption()?.textContent).toContain("전후 30분 보기");
    fireEvent.keyDown(input(), { key: "Enter" });
    const route = useAppStore.getState().route;
    expect(route.collection).toBe("timeline");
    expect(route.from).toBe(new Date(2026, 3, 18, 14, 0).toISOString());
    expect(route.to).toBe(new Date(new Date(2026, 3, 18, 15, 0).getTime() - 1).toISOString());
  });

  it("lists runnable commands of a group before the disabled ones", () => {
    setup();
    registerCommand({ id: "case.open.a", label: "하 케이스 열기", group: "case", run: vi.fn() });
    fireEvent.change(input(), { target: { value: " " } });
    const caseOptions = options().filter((o) => /케이스 열기|런 취소/.test(o.textContent ?? ""));
    expect(caseOptions.map((o) => o.getAttribute("aria-disabled"))).toEqual([null, "true"]);
  });

  it("closes on Escape and restores focus", () => {
    const { opener } = setup();
    fireEvent.keyDown(input(), { key: "Escape" });
    expect(useAppStore.getState().paletteOpen).toBe(false);
    expect(document.activeElement).toBe(opener);
  });
});

describe("HelpOverlay", () => {
  it("renders every canonical key from the registry", () => {
    registerCommand({ id: "app.help", label: "단축키 도움말", group: "app", shortcut: "?", run: vi.fn() });
    render(<HelpOverlay />);
    act(() => useAppStore.getState().setOverlay("help", true));
    expect(screen.getByRole("dialog").textContent).toContain("단축키 도움말");
    expect(screen.getAllByRole("row").length).toBe(Object.keys(KEY_MAP).length + 1); // header + every KEY_MAP entry
    fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" });
    expect(useAppStore.getState().helpOpen).toBe(false);
  });
});

it("exposes the mapped command selector after palette filtering", async () => {
  const { commandFeatures } = await import("../../scripts/feature-map-commands");
  const feature = commandFeatures()["command.app.theme.toggle"];
  if (!feature || !("testId" in feature.selector)) throw new Error("Theme palette selector missing");
  const { theme } = setup();
  fireEvent.change(input(), { target: { value: "테마" } });
  const option = screen.getByTestId(feature.selector.testId);
  expect(option.getAttribute("role")).toBe("option");
  fireEvent.click(option);
  expect(theme).toHaveBeenCalledOnce();
});

it("resolves both data-dependent command selectors in a palette with a typed date", async () => {
  const { commandFeatures } = await import("../../scripts/feature-map-commands");
  const features = commandFeatures();
  useAppStore.getState().navigate({ runId: "r1", collection: "files" });
  setup();
  fireEvent.change(input(), { target: { value: "2026-04-18" } });
  for (const key of ["search.query", "timeline.jump"]) {
    const feature = features[`command.${key}`];
    if (!feature || !("testId" in feature.selector)) throw new Error(`Missing palette selector: ${key}`);
    expect(screen.getByTestId(feature.selector.testId).getAttribute("role")).toBe("option");
  }
});

it("drives a typed date to search by clicking the non-default palette command", async () => {
  useAppStore.getState().navigate({ runId: "r1", collection: "files" });
  setup();
  const page = {
    getByRole: (role: ByRoleMatcher, options: ByRoleOptions) => ({
      fill: (value: string) => fireEvent.change(screen.getByRole(role, options), { target: { value } }),
      press: (key: string) => fireEvent.keyDown(screen.getByRole(role, options), { key }),
    }),
    getByTestId: (id: string) => ({ click: () => fireEvent.click(screen.getByTestId(id)) }),
  };
  const [, , fill, click] = compileScenario(scenario, map.features, "r1");
  await performStep(page, fill, {});
  expect(activeOption()).toBe(screen.getByTestId("palette-timeline.jump"));
  await performStep(page, click, {});
  expect(window.location.hash).toBe("#/case/r1/explore/search?q=2026-04-18");
});
