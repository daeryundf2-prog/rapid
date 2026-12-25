import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ErrorBoundary } from "../components/ErrorBoundary";
import { registerSlot, Slot } from "./slots";

let unregisters: Array<() => void> = [];

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  for (const fn of unregisters.splice(0).reverse()) fn();
  cleanup();
  vi.restoreAllMocks();
});

describe("Slot error isolation", () => {
  it("isolates a crashing slot, keeps sibling slots visible, and recovers on retry", () => {
    let broken = true;
    function TreeOk() {
      return <div>트리 정상</div>;
    }
    function ViewerOk() {
      return <div>뷰어 정상</div>;
    }
    function GridMaybeCrash() {
      if (broken) throw new Error("synthetic grid render crash");
      return <div>목록 정상</div>;
    }

    unregisters = [
      registerSlot("tree", TreeOk),
      registerSlot("grid", GridMaybeCrash),
      registerSlot("viewer", ViewerOk),
    ];

    render(
      <div>
        <Slot name="tree" />
        <Slot name="grid" />
        <Slot name="viewer" drawer={false} />
      </div>,
    );

    expect(screen.getByText("트리 정상")).toBeTruthy();
    expect(screen.getByText("뷰어 정상")).toBeTruthy();

    const alert = screen.getByTestId("error-state");
    expect(alert.textContent).toContain("목록 표시 중 오류가 발생했습니다");
    expect(alert.textContent).toContain("synthetic grid render crash");

    broken = false;
    fireEvent.click(within(alert).getByRole("button", { name: "다시 불러오기" }));

    expect(screen.queryByTestId("error-state")).toBeNull();
    expect(screen.getByText("목록 정상")).toBeTruthy();
    expect(screen.getByText("트리 정상")).toBeTruthy();
    expect(screen.getByText("뷰어 정상")).toBeTruthy();
  });

  it("recovers at the outermost ErrorBoundary without rendering a blank screen, and is spoken", async () => {
    let broken = true;
    function RootChild() {
      if (broken) throw new Error("root render failure");
      return <div>루트 정상</div>;
    }

    render(
      <ErrorBoundary label="화면" outermost>
        <RootChild />
      </ErrorBoundary>,
    );

    const alert = screen.getByTestId("error-state");
    expect(alert.textContent).toContain("화면 표시 중 오류가 발생했습니다");
    expect(alert.textContent).toContain("root render failure");
    await waitFor(() =>
      expect(screen.getByTestId("live-assertive").textContent).toContain("root render failure"),
    );

    broken = false;
    fireEvent.click(within(alert).getByRole("button", { name: "다시 불러오기" }));
    expect(screen.queryByTestId("error-state")).toBeNull();
    expect(screen.getByText("루트 정상")).toBeTruthy();

    const mainSource = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "main.tsx"), "utf8");
    expect(mainSource).toMatch(/<ErrorBoundary [^>]*outermost/);
  });
});
