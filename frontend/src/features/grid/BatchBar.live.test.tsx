import { act, cleanup, render } from "@testing-library/react";
import { StrictMode } from "react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { announce, LiveRegion } from "../../a11y";
import { ANNOUNCE_DEBOUNCE_MS, resetAnnouncer, subscribeAnnouncer } from "../../a11y/announcer";
import type { CommandContext } from "../../contracts/command";
import { BatchBar } from "./BatchBar";

function view(count: number, mounted = true) {
  return (
    <StrictMode>
      <LiveRegion />
      {mounted && (
        <BatchBar
          selectedCount={count}
          visible={count >= 2}
          context={{} as CommandContext}
          onDisabled={() => {}}
          onClear={() => {}}
          onTag={() => {}}
          tagPromptOpen={false}
          onTagPromptChange={() => {}}
        />
      )}
    </StrictMode>
  );
}

const publish = () => act(() => vi.advanceTimersByTime(ANNOUNCE_DEBOUNCE_MS.polite));

beforeEach(() => {
  vi.useFakeTimers();
  resetAnnouncer();
});

afterEach(() => {
  cleanup();
  resetAnnouncer();
  vi.useRealTimers();
});

it.each(["pending", "published"])("clears a %s selection announcement when hidden", (state) => {
  const bar = render(view(0));
  bar.rerender(view(2));
  const region = bar.getByTestId("live-polite");
  if (state === "published") {
    publish();
    expect(region.textContent?.trim()).toBe("선택 2건");
  }
  bar.rerender(view(0));
  expect(bar.queryByRole("toolbar")).toBeNull();
  expect(region.textContent).toBe("");
  publish();
  expect(region.textContent).toBe("");
});

it("withdraws a pending count when leaving the grid", () => {
  const bar = render(view(2));
  bar.rerender(view(0, false));
  publish();
  expect(bar.getByTestId("live-polite").textContent).toBe("");
});

it.each(["pending", "published"])("preserves another producer's %s polite message", (state) => {
  const bar = render(view(2));
  publish();
  // The same words from a different producer must survive the selection cleanup.
  announce("선택 2건");
  if (state === "published") publish();
  bar.rerender(view(0));
  publish();
  expect(bar.getByTestId("live-polite").textContent?.trim()).toBe("선택 2건");
});

it("keeps the held stage message when a waiting selection count is withdrawn", () => {
  const bar = render(view(0));
  announce("단계 변경", { hold: true });
  bar.rerender(view(2));
  publish();
  bar.rerender(view(0));
  act(() => vi.runAllTimers());
  expect(bar.getByTestId("live-polite").textContent?.trim()).toBe("단계 변경");
});

it("publishes once per visible count through StrictMode mount and unrelated renders", () => {
  const updates = vi.fn();
  const unsubscribe = subscribeAnnouncer(updates);
  try {
    const bar = render(view(2));
    publish();
    expect(updates).toHaveBeenCalledTimes(1);
    expect(bar.getByTestId("live-polite").textContent?.trim()).toBe("선택 2건");
    bar.rerender(view(2));
    publish();
    expect(updates).toHaveBeenCalledTimes(1);
    bar.rerender(view(1234));
    publish();
    expect(updates).toHaveBeenCalledTimes(2);
    expect(bar.getByTestId("live-polite").textContent?.trim()).toBe("선택 1,234건");
  } finally {
    unsubscribe();
  }
});
