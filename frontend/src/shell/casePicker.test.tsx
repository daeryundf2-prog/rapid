import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { RunListItem } from "../api/runs";
import { statusLabel } from "../components/Badge";
import { isMacPlatform, keyLabel } from "../shortcuts";
import { resetAppStore, useAppStore } from "../state/store";
import { CasePickerCombobox } from "./CasePickerCombobox";
import { casePickerOptions, moveActiveIndex, shortDateTime } from "./casePicker";

const runs: RunListItem[] = [
  {
    run_id: "old11111",
    status: "completed",
    created_at: "2026-10-01T09:00:00Z",
    request: { root: "C:/cases/alpha.E01", mode: "fraud" } as RunListItem["request"],
  },
  {
    run_id: "new22222",
    status: "failed",
    created_at: "2026-10-12T09:00:00Z",
    request: { root: "D:/evidence/beta", mode: "hacking" } as RunListItem["request"],
  },
  { run_id: "mid33333", status: "running", created_at: "2026-10-05T09:00:00Z" },
];

describe("case picker model (review #5)", () => {
  it("lists the most recent case first with name, mode, date, run id and a status tone", () => {
    const options = casePickerOptions(runs, "utc");
    expect(options.map((o) => o.runId)).toEqual(["new22222", "mid33333", "old11111"]);
    expect(options[0]).toMatchObject({ name: "beta", mode: "침해사고", status: "failed", tone: "danger" });
    expect(options[1]).toMatchObject({ name: "mid33333", mode: "케이스", tone: "info" });
    expect(options[2]?.tone).toBe("ok");
    expect(options[0]?.date).toBe("2026-10-12 09:00");
    expect(shortDateTime(undefined, "utc")).toBe("");
    expect(shortDateTime("not a time", "utc")).toBe("");
  });

  it("writes the date in the display timezone, not the browser's", () => {
    expect(shortDateTime("2026-10-12T09:00:00Z", "utc")).toBe("2026-10-12 09:00");
    expect(shortDateTime("2026-10-12T09:00:00Z", "Asia/Seoul")).toBe("2026-10-12 18:00");
    expect(casePickerOptions(runs, "Asia/Seoul")[0]?.date).toBe("2026-10-12 18:00");
  });

  it("names a run that left something out in Korean", () => {
    expect(statusLabel("partial")).toBe("일부 완료");
  });

  it("does not show a finished run as complete after a later run in its folder stopped", () => {
    const [stopped] = casePickerOptions(
      [{ run_id: "r", status: "completed", plan_outcome: "rerun-stopped" }],
      "utc",
    );
    expect([stopped?.status, stopped?.tone]).toEqual(["rerun-stopped", "warn"]);
  });

  it("narrows by every search term against name, mode and run id", () => {
    expect(casePickerOptions(runs, "utc", "alpha").map((o) => o.runId)).toEqual(["old11111"]);
    expect(casePickerOptions(runs, "utc", "침해").map((o) => o.runId)).toEqual(["new22222"]);
    expect(casePickerOptions(runs, "utc", "mid3").map((o) => o.runId)).toEqual(["mid33333"]);
    expect(casePickerOptions(runs, "utc", "beta 부정")).toEqual([]);
  });

  it("moves the active row with wrap-around", () => {
    expect(moveActiveIndex(-1, 1, 3)).toBe(0);
    expect(moveActiveIndex(-1, -1, 3)).toBe(2);
    expect(moveActiveIndex(2, 1, 3)).toBe(0);
    expect(moveActiveIndex(0, -1, 3)).toBe(2);
    expect(moveActiveIndex(0, 1, 0)).toBe(-1);
  });
});

describe("case combobox (review #5)", () => {
  beforeEach(() => {
    resetAppStore();
    act(() => useAppStore.getState().setRuns(runs as never));
  });
  afterEach(cleanup);

  const open = () => {
    fireEvent.click(screen.getByTestId("case-picker"));
    return screen.getByRole("combobox", { name: "케이스 검색" });
  };

  it("opens a popover with search on top; ↓ / ↑ move, Enter opens the case", () => {
    render(<CasePickerCombobox />);
    const trigger = screen.getByTestId("case-picker");
    expect(trigger.getAttribute("aria-haspopup")).toBe("dialog");
    const search = open();
    expect(trigger.getAttribute("aria-expanded")).toBe("true");
    expect(document.activeElement).toBe(search);
    const list = screen.getByRole("listbox", { name: "케이스" });
    const options = within(list).getAllByRole("option");
    expect(options.map((o) => o.querySelector(".case-picker-option-name")?.textContent)).toEqual([
      "beta",
      "mid33333",
      "alpha.E01",
    ]);
    expect(options[0]?.getAttribute("aria-selected")).toBe("true");
    expect(search.getAttribute("aria-activedescendant")).toBe(options[0]?.id);
    fireEvent.keyDown(search, { key: "ArrowDown" });
    fireEvent.keyDown(search, { key: "ArrowDown" });
    expect(search.getAttribute("aria-activedescendant")).toBe(options[2]?.id);
    fireEvent.keyDown(search, { key: "ArrowUp" });
    fireEvent.keyDown(search, { key: "Enter" });
    expect(useAppStore.getState().route).toMatchObject({ runId: "mid33333", collection: "intake" });
    expect(screen.queryByRole("listbox")).toBeNull();
    expect(document.activeElement).toBe(trigger);
  });

  it("Esc closes and returns focus; typing on the closed trigger starts the search (typeahead)", () => {
    render(<CasePickerCombobox />);
    const trigger = screen.getByTestId("case-picker");
    const search = open();
    fireEvent.keyDown(search, { key: "Escape" });
    expect(screen.queryByRole("listbox")).toBeNull();
    expect(document.activeElement).toBe(trigger);
    fireEvent.keyDown(trigger, { key: "a" });
    const typed = screen.getByRole("combobox", { name: "케이스 검색" }) as HTMLInputElement;
    expect(typed.value).toBe("a");
    const names = within(screen.getByRole("listbox"))
      .getAllByRole("option")
      .map((o) => o.querySelector(".case-picker-option-name")?.textContent);
    expect(names).toEqual(["beta", "alpha.E01"]);
  });

  it("shows the current case on the trigger and marks it in the list", () => {
    act(() => useAppStore.getState().navigate({ runId: "old11111", collection: "intake" }));
    render(<CasePickerCombobox />);
    expect(screen.getByTestId("case-picker").textContent).toContain("alpha.E01 · 문서·부정 조사");
    open();
    const current = screen.getByRole("option", { current: true });
    expect(current.getAttribute("aria-selected")).toBe("true");
    expect(current.querySelector(".status-dot.ok")?.getAttribute("aria-label")).toBe("완료");
  });

  it("names a partly finished run 일부 완료, not the raw token", () => {
    act(() =>
      useAppStore.getState().setRuns([{ ...runs[0], status: "completed", plan_outcome: "partial" }] as never),
    );
    render(<CasePickerCombobox />);
    open();
    const dot = screen.getByRole("listbox").querySelector(".status-dot");
    expect(dot?.getAttribute("aria-label")).toBe("일부 완료");
    expect(dot?.getAttribute("title")).toBe("일부 완료");
  });

  it("keeps the keyboard row on the same case when a poll reorders the list", () => {
    render(<CasePickerCombobox />);
    const search = open();
    fireEvent.keyDown(search, { key: "ArrowDown" });
    expect(search.getAttribute("aria-activedescendant")).toContain("mid33333");
    const finished = {
      run_id: "mid33333",
      status: "completed",
      created_at: "2026-10-05T09:00:00Z",
      updated_at: "2026-10-20T09:00:00Z",
    };
    act(() =>
      useAppStore.getState().setRuns([...runs.filter((run) => run.run_id !== "mid33333"), finished] as never),
    );
    expect(search.getAttribute("aria-activedescendant")).toContain("mid33333");
    fireEvent.keyDown(search, { key: "Enter" });
    expect(useAppStore.getState().route).toMatchObject({ runId: "mid33333", collection: "intake" });
  });

  it("opens the first match the examiner saw when a poll reorders the list after typing", () => {
    render(<CasePickerCombobox />);
    const search = open();
    fireEvent.change(search, { target: { value: "a" } });
    expect(search.getAttribute("aria-activedescendant")).toContain("new22222");
    const later = runs.map((run) =>
      run.run_id === "old11111" ? { ...run, updated_at: "2026-10-20T09:00:00Z" } : run,
    );
    act(() => useAppStore.getState().setRuns(later as never));
    fireEvent.keyDown(search, { key: "Enter" });
    expect(useAppStore.getState().route).toMatchObject({ runId: "new22222" });
  });
});

describe("palette key label (review #14)", () => {
  it("is ⌘K on Apple platforms and Ctrl K everywhere else", () => {
    expect(isMacPlatform("MacIntel")).toBe(true);
    expect(isMacPlatform("iPhone")).toBe(true);
    expect(isMacPlatform("Win32")).toBe(false);
    expect(isMacPlatform("Linux x86_64")).toBe(false);
    expect(keyLabel("Ctrl+K", true)).toBe("⌘K");
    expect(keyLabel("Ctrl+K", false)).toBe("Ctrl K");
    expect(keyLabel("Alt+ArrowLeft", true)).toBe("Alt ←");
  });
});
