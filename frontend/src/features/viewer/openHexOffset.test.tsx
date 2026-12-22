import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { GridRow } from "../../contracts/collection";
import { getViewerTarget, resetViewerAdapter, setViewerTarget } from "./adapter";
import { hexRangeHandler, installFetch, metadata, preview, target } from "./testSupport";
import { Viewer } from "./Viewer";

beforeEach(resetViewerAdapter);
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const tab = (name: string) => screen.getByRole("tab", { name });

it("opens hex at the byte offset of the evidence section, although 메타 was chosen by hand", async () => {
  const calls = installFetch({
    "source-preview": () =>
      preview({ preview_type: "text", extension: ".txt", text: "synthetic", size: 9000 }),
    "source-metadata": () => metadata("C:/evidence/file.bin", 9000),
    "source-hex-range": hexRangeHandler(9000),
  });
  const selected = target();
  const row: GridRow = {
    rowKey: "files:/candidates/7",
    ref: selected.ref,
    title: "file.bin",
    sourcePath: selected.sourcePath,
    timestamp: null,
    artifactType: null,
    provider: null,
    sha256: null,
    reviewStatus: null,
    tags: [],
    fields: { sourceOffset: 8229 },
  };
  render(<Viewer />);
  act(() => setViewerTarget(selected, row));
  fireEvent.click(tab("메타"));
  const offset = await screen.findByRole("button", { name: "0x2025 (8,229)" });
  offset.focus();

  fireEvent.click(offset);

  expect(tab("헥스").getAttribute("aria-selected")).toBe("true");
  expect(document.activeElement).toBe(tab("헥스"));
  expect(getViewerTarget()?.highlight).toEqual({ offset: 8229, length: 1 });
  expect(getViewerTarget()?.ref).toEqual(selected.ref);
  await vi.waitFor(() =>
    expect(calls.some(({ url }) => Number(url.searchParams.get("offset")) === 8192)).toBe(true),
  );
});
