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

  it("a failed script asks for a reload, without a retry that could not help", async () => {
    const Feature = lazyFeature<{ label: string }>(() =>
      Promise.reject(new TypeError("Failed to fetch dynamically imported module")),
    );
    render(<Feature label="열림" />);
    expect((await screen.findByRole("alert")).textContent).toContain("새로고침이 필요합니다");
    expect(screen.getByRole("button", { name: "새로고침" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "다시 시도" })).toBeNull();
  });

  it("a failed stylesheet offers 다시 시도, which fetches the stylesheet again and imports", async () => {
    const link = document.createElement("link");
    link.rel = "stylesheet";
    link.href = "/v2/assets/Feature-test.css";
    document.head.append(link);
    let calls = 0;
    const Feature = lazyFeature<{ label: string }>(async () => {
      calls += 1;
      if (calls === 1) {
        link.dispatchEvent(new Event("error"));
        throw new Error("Unable to preload CSS for /v2/assets/Feature-test.css");
      }
      return Loaded;
    });
    render(<Feature label="열림" />);
    await screen.findByRole("alert");
    fireEvent.click(screen.getByRole("button", { name: "다시 시도" }));
    // The failed link is replaced by a fresh one; the import waits for it to load.
    const fresh = document.head.querySelector<HTMLLinkElement>('link[href="/v2/assets/Feature-test.css"]');
    expect(fresh).not.toBe(link);
    fresh?.dispatchEvent(new Event("load"));
    expect(await screen.findByText("열림")).toBeTruthy();
    expect(calls).toBe(2);
    fresh?.remove();
  });

  it("the placeholder is not a live region; a loaded feature renders without one", async () => {
    const Feature = lazyFeature<{ label: string }>(async () => Loaded);
    const { container } = render(<Feature label="처음" />);
    const placeholder = container.querySelector(".skeleton");
    expect(placeholder?.getAttribute("aria-hidden")).toBe("true");
    expect(screen.queryByRole("status")).toBeNull();
    expect(await screen.findByText("처음")).toBeTruthy();
    cleanup();
    const again = render(<Feature label="다시" />);
    expect(screen.getByText("다시")).toBeTruthy();
    expect(again.container.querySelector(".skeleton")).toBeNull();
  });
});
