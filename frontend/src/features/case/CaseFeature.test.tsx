import { cleanup, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { disabledReasonOf, getCommand, resetCommandRegistry } from "../../commands/registry";
import { CaseFeature } from "./CaseFeature";
import { mockFetch, renderWithQuery } from "./testUtils";

const ctx = {
  runId: "r1",
  collection: null,
  selectedRowKeys: [],
  focusedRowKey: null,
  viewerHasTarget: false,
  runIsActive: false,
};

beforeEach(() => {
  resetCommandRegistry();
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  resetCommandRegistry();
});

it("an unreadable review list keeps the report exports disabled with the server's reason", async () => {
  mockFetch({
    "GET /api/runs/r1/review-counts": () =>
      new Response(JSON.stringify({ detail: "판정 목록을 읽지 못했습니다: file is not a database" }), {
        status: 503,
        headers: { "content-type": "application/json" },
      }),
  });
  renderWithQuery(<CaseFeature runId="r1" />);
  await waitFor(() => {
    const command = getCommand("export.case-report");
    expect(command && disabledReasonOf(command, ctx)).toContain(
      "판정 목록을 읽지 못했습니다: file is not a database",
    );
  });
  const bundle = getCommand("export.reviewer-bundle");
  expect(bundle && disabledReasonOf(bundle, ctx)).toContain("보고서 포함 건수를 확인하지 못했습니다");
  const validation = getCommand("export.validation-package");
  expect(validation && disabledReasonOf(validation, ctx)).toBeUndefined();
});
