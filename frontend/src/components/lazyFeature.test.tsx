import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { lazyFeature } from "./lazyFeature";

afterEach(cleanup);

function Loaded({ label }: { label: string }) {
  return <p>{label}</p>;
}

describe("lazyFeature (PR #164 review P3-1/P3-3)", () => {
  it("forgets a failed load, so the next mount imports again", async () => {
    let calls = 0;
    const Feature = lazyFeature<{ label: string }>(async () => {
      calls += 1;
      if (calls === 1) throw new TypeError("Failed to fetch dynamically imported module");
      return Loaded;
    });
    Feature.preload();
    // Let the speculative load settle (fail) before anything mounts.
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(calls).toBe(1);
    render(<Feature label="열림" />);
    expect(await screen.findByText("열림")).toBeTruthy();
    expect(calls).toBe(2);
  });

  it("shows the error with 다시 시도 (imports again) and 새로고침", async () => {
    let calls = 0;
    const Feature = lazyFeature<{ label: string }>(async () => {
      calls += 1;
      if (calls === 1) throw new TypeError("offline");
      return Loaded;
    });
    render(<Feature label="열림" />);
    expect((await screen.findByRole("alert")).textContent).toContain("화면을 불러오지 못했습니다");
    expect(screen.getByRole("button", { name: "새로고침" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "다시 시도" }));
    expect(await screen.findByText("열림")).toBeTruthy();
    expect(calls).toBe(2);
  });

  it("renders a loaded feature in the first render, without a loading placeholder", async () => {
    const Feature = lazyFeature<{ label: string }>(async () => Loaded);
    render(<Feature label="처음" />);
    expect(await screen.findByText("처음")).toBeTruthy();
    cleanup();
    render(<Feature label="다시" />);
    expect(screen.getByText("다시")).toBeTruthy();
    expect(screen.queryByRole("status")).toBeNull();
  });
});
