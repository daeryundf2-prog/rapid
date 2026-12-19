import { afterEach, describe, expect, it, vi } from "vitest";
import { REPORT_MAX_ITEMS } from "../contracts/report";
import { getSubmissionManifest } from "./reports";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("getSubmissionManifest", () => {
  it("asks for the server's report cap by default, not 500", async () => {
    const fetchMock = vi.fn(async (_url: string) => new Response("{}", { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    await getSubmissionManifest("run-1");
    expect(REPORT_MAX_ITEMS).toBe(5000);
    expect(String(fetchMock.mock.calls[0]?.[0])).toContain(`max_items=${REPORT_MAX_ITEMS}`);
  });
});
