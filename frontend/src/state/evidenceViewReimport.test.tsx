import { cleanup, renderHook, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { installFetch, jsonResponse, queryWrapper } from "../features/grid/testSupport";
import { importedJob, REIMPORTS, replaceRun } from "../features/viewer/reimport.testSupport";
import { isRecovered, resetEvidenceView, shownPath, useEvidenceView } from "./evidenceView";
import { resetAppStore } from "./store";

beforeEach(() => {
  resetAppStore({ runs: [importedJob("first")] });
  resetEvidenceView("run-1");
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it.each(REIMPORTS)("names files by the replaced evidence after a %s", async (change) => {
  let evidence = "before.dd";
  let recovered: Record<string, unknown> = { "Users/": ["30-a.txt"] };
  installFetch({
    "/runs/import": () => jsonResponse(importedJob("first")),
    "/evidence-paths": () =>
      jsonResponse({ evidence, roots: ["D:\\out"], extracted: true, recovered, final: true }),
  });
  const { wrapper } = queryWrapper();
  const stored = "D:\\out\\_deleted_mft\\30-a.txt";
  const open = () => renderHook(() => useEvidenceView("run-1"));
  const first = open();
  await waitFor(() => expect(shownPath(stored, "run-1")).toContain("before.dd"));
  expect(isRecovered(stored, "run-1")).toBe(true);
  first.unmount();
  evidence = "after.dd";
  recovered = {};
  await replaceRun(change, wrapper);
  open();
  await waitFor(() => expect(shownPath(stored, "run-1")).toContain("after.dd"));
});
