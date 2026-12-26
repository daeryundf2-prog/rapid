import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { makeRow } from "../grid/columns/common";
import { getViewerTarget, resetViewerAdapter, setViewerRouteMode, setViewerTarget } from "./adapter";
import { hexRangeHandler, installFetch, metadata, preview, target } from "./testSupport";
import { Viewer } from "./Viewer";

beforeEach(resetViewerAdapter);
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const tab = (name: string) => screen.getByRole("tab", { name });

/** WHY: a row's source offset must reach the hex view even when 메타 is chosen by hand; the preview answers after `gate`. */
function openMeta(gate?: Promise<void>) {
  const calls = installFetch({
    "source-preview": async () => {
      await gate;
      return preview({ preview_type: "text", extension: ".txt", text: "synthetic", size: 9000 });
    },
    "source-metadata": () => metadata("C:/evidence/file.bin", 9000),
    "source-hex-range": hexRangeHandler(9000),
  });
  const selected = target();
  const row = makeRow(
    selected.ref,
    { title: "file.bin", sourcePath: selected.sourcePath },
    { sourceOffset: 8229 },
  );
  // WHY: a link with mode=meta chooses 메타, where the byte offset is, before the preview has answered.
  setViewerRouteMode("meta");
  render(<Viewer />);
  act(() => setViewerTarget(selected, row));
  return { calls, selected };
}

async function expectHexAtOffset({ calls, selected }: ReturnType<typeof openMeta>) {
  expect(tab("헥스").getAttribute("aria-selected")).toBe("true");
  expect(document.activeElement).toBe(tab("헥스"));
  expect(getViewerTarget()?.highlight).toEqual({ offset: 8229, length: 1 });
  expect(getViewerTarget()?.ref).toEqual(selected.ref);
  await vi.waitFor(() =>
    expect(calls.some(({ url }) => Number(url.searchParams.get("offset")) === 8192)).toBe(true),
  );
}

it("opens hex at the byte offset of the evidence section, although 메타 was chosen by hand", async () => {
  const opened = openMeta();
  // WHY: the 헥스 (byte) tab exists only once the preview has loaded.
  await screen.findByRole("tab", { name: "헥스" });
  const offset = await screen.findByRole("button", { name: "0x2025 (8,229)" });
  offset.focus();

  fireEvent.click(offset);

  await expectHexAtOffset(opened);
});

it("opens hex once the preview arrives when the offset is clicked before that", async () => {
  let answer = () => {};
  const opened = openMeta(
    new Promise<void>((resolve) => {
      answer = resolve;
    }),
  );
  const offset = await screen.findByRole("button", { name: "0x2025 (8,229)" });
  offset.focus();

  fireEvent.click(offset);
  expect(screen.queryByRole("tab", { name: "헥스" })).toBeNull();
  answer();

  await vi.waitFor(() => expect(document.activeElement).toBe(tab("헥스")));
  await expectHexAtOffset(opened);
});
