import { cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mockFetch, type RecordedCall, renderWithQuery } from "../features/case/testUtils";
import { currentReviewer, setReviewer } from "../features/review/author";
import { useAppStore } from "../state/store";
import { SettingsMenu } from "./SettingsMenu";

const base = {
  "GET /api/health": { status: "ok", version: "9.8.7" },
  "GET /api/whoami": { actor: null, source: null, per_user_tokens: false },
  "GET /api/telemetry/settings": { recording: true, reason: "이 PC에만 저장합니다.", locked: false },
};

function open(routes: Record<string, unknown> = {}) {
  const mocked = mockFetch({ ...base, ...routes });
  renderWithQuery(<SettingsMenu />);
  fireEvent.click(screen.getByRole("button", { name: "설정" }));
  return mocked;
}

beforeEach(() => {
  localStorage.clear();
  setReviewer("");
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  useAppStore.getState().setTheme(null);
});

describe("settings", () => {
  it("shows the version, the manual and the support file", async () => {
    open();
    expect((await screen.findByText("버전 9.8.7")).dataset.testid).toBe("settings-version");
    expect(screen.getByTestId("settings-manual").getAttribute("href")).toBe("/manual");
    expect(screen.getByTestId("support-file")).toBeTruthy();
  });

  it("changes the colour mode and returns focus to the button on Escape", () => {
    open();
    expect(document.activeElement).toBe(screen.getByTestId("settings-theme-system"));
    fireEvent.click(screen.getByLabelText("고대비 다크"));
    expect(document.documentElement.dataset.theme).toBe("hc-dark");
    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "설정" }));
  });

  it("turns usage records off and shows the server's state", async () => {
    const { calls } = open({
      "PUT /api/telemetry/settings": (call: RecordedCall) => ({
        recording: (call.body as { enabled: boolean }).enabled,
        reason: "설정에서 껐습니다.",
        locked: false,
      }),
    });
    const toggle = screen.getByRole("switch", { name: "사용 기록 남기기" });
    await waitFor(() => expect(toggle.getAttribute("aria-checked")).toBe("true"));
    fireEvent.click(toggle);
    await waitFor(() => expect(toggle.getAttribute("aria-checked")).toBe("false"));
    expect(calls.find((call) => call.method === "PUT")?.body).toEqual({ enabled: false });
    const state = screen.getByTestId("settings-telemetry-state").textContent;
    expect(state).toContain("설정에서 껐습니다.");
    expect(state).toContain("이 PC에만");
  });

  it("does not try to change a locked setting and gives the reason", async () => {
    const { calls } = open({
      "GET /api/telemetry/settings": { recording: false, reason: "환경 변수가 껐습니다.", locked: true },
    });
    await screen.findByText(/환경 변수가 껐습니다/);
    const toggle = screen.getByRole("switch", { name: "사용 기록 남기기" });
    expect(toggle.getAttribute("aria-disabled")).toBe("true");
    fireEvent.click(toggle);
    expect(calls.some((call) => call.method === "PUT")).toBe(false);
  });

  it("remembers the reviewer name; a name set by the server is only shown", async () => {
    open();
    fireEvent.change(screen.getByLabelText("검토자 이름"), { target: { value: "김검토" } });
    expect(currentReviewer()).toBe("김검토");
    cleanup();
    open({ "GET /api/whoami": { actor: "kim", source: "env", per_user_tokens: false } });
    const field = screen.getByLabelText<HTMLInputElement>("검토자 이름");
    await waitFor(() => expect(field.value).toBe("kim"));
    expect(field.readOnly).toBe(true);
  });
});
