// biome-ignore-all lint/a11y: the bar is a toolbar driven through its own controls
import { cleanup, render } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { announce } from "../../a11y";
import type { CommandContext } from "../../contracts/command";
import { BatchBar } from "./BatchBar";

vi.mock("../../a11y", async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  return { ...actual, announce: vi.fn() };
});

beforeEach(() => vi.mocked(announce).mockClear());
afterEach(() => {
  cleanup();
  vi.mocked(announce).mockClear();
});

function renderBar(count: number, visible = true) {
  return render(
    <BatchBar
      selectedCount={count}
      visible={visible}
      context={{} as CommandContext}
      onDisabled={() => {}}
      onClear={() => {}}
      onTag={() => {}}
      tagPromptOpen={false}
      onTagPromptChange={() => {}}
    />,
  );
}

describe("BatchBar selection count", () => {
  it("reads out how many rows the selection holds", () => {
    renderBar(3);
    expect(vi.mocked(announce).mock.calls.map(([text]) => String(text))).toContain("선택 3건");
  });

  it("says nothing while the bar is hidden", () => {
    renderBar(1, false);
    expect(vi.mocked(announce).mock.calls.map(([text]) => String(text))).not.toContain("선택 1건");
  });
});
