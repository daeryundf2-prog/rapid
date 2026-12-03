import { act, cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { StrictMode } from "react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { LiveRegion } from "../../a11y";
import { resetAnnouncer } from "../../a11y/announcer";
import { useGridLocalStore } from "./adapter";
import { DataGrid } from "./DataGrid";
import {
  filesHandler,
  installFetch,
  mockLayout,
  renderWithClient,
  resetGridStore,
  WAIT_FOR,
} from "./testSupport";

let restoreLayout: () => void;
beforeEach(() => {
  resetGridStore();
  resetAnnouncer();
  restoreLayout = mockLayout();
});
afterEach(() => {
  cleanup();
  resetAnnouncer();
  restoreLayout();
  vi.unstubAllGlobals();
});

it.each([
  { total: 1000, explanation: "범위 1,000행의 목록을 불러오는 중입니다", count: 1000 },
  { total: 6000, explanation: "범위가 커서 5,000행까지 불러와 선택합니다", count: 5000 },
])(
  "announces why Shift+End loads a range before its selected count ($total rows)",
  async ({ total, explanation, count }) => {
    const files = filesHandler(total);
    let release!: () => void;
    const laterPages = new Promise<void>((resolve) => {
      release = resolve;
    });
    installFetch({
      "/files": async (url, init) => {
        if (Number(url.searchParams.get("offset")) >= 250) await laterPages;
        return files(url, init);
      },
    });
    renderWithClient(
      <StrictMode>
        <DataGrid />
        <LiveRegion />
      </StrictMode>,
    );
    const region = screen.getByTestId("live-polite");
    try {
      const first = await waitFor(() => {
        const row = document.querySelector<HTMLElement>('[role="row"][data-index="0"]');
        if (!row) throw new Error("Waiting for the first file");
        return row;
      }, WAIT_FOR);
      fireEvent.keyDown(first, { key: "End", shiftKey: true });
      expect(useGridLocalStore.getState().selectedKeys.size).toBe(250);
      await waitFor(() => expect(region.textContent).toMatch(/^(범위|선택)/), WAIT_FOR);
      expect(region.textContent?.trim()).toBe(explanation);

      await act(async () => release());
      await waitFor(
        () => expect(region.textContent?.trim()).toBe(`선택 ${count.toLocaleString("ko-KR")}건`),
        WAIT_FOR,
      );
      fireEvent.keyDown(screen.getByRole("grid"), { key: "Escape" });
      expect(region.textContent).toBe("");
    } finally {
      release();
    }
  },
);
