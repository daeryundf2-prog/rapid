import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { resetAppStore, useAppStore } from "../state/store";
import { ConnectionLost } from "./ConnectionLost";

afterEach(() => {
  cleanup();
  resetAppStore();
});

describe("ConnectionLost", () => {
  it("is shown while the program does not answer, not on the first load or the token screen", () => {
    useAppStore.setState({ runsStatus: "loading", runsUnauthorized: false });
    const { rerender } = render(<ConnectionLost />);
    expect(screen.queryByTestId("connection-lost")).toBeNull();
    useAppStore.setState({ runsStatus: "error" });
    rerender(<ConnectionLost />);
    expect(screen.getByTestId("connection-lost").textContent).toContain("연결이 끊겼습니다");
    useAppStore.setState({ runsUnauthorized: true });
    rerender(<ConnectionLost />);
    expect(screen.queryByTestId("connection-lost")).toBeNull();
  });
});
