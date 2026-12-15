// WHY: covers the new artifact-export kind's workbook download flow end to end, like the case-report/reviewer-bundle kinds.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mockFetch } from "./testUtils";

describe("artifact export action", () => {
  beforeEach(() => {
    vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:mock");
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);
  });
  afterEach(() => {
    vi.restoreAllMocks();
    vi.resetModules();
  });

  it("is listed among the export actions", async () => {
    const { EXPORT_ACTIONS } = await import("./exports");
    const action = EXPORT_ACTIONS.find((item) => item.kind === "artifact-export");
    expect(action).toBeDefined();
    expect(action?.needsCandidates).toBe(false);
  });

  it("creates then downloads the workbook, and records the export in history", async () => {
    const { calls } = mockFetch({
      "POST /api/runs/run-1/artifact-export": { status: "queued" },
      "GET /api/runs/run-1/artifact-export/status": { status: "completed" },
      "GET /api/runs/run-1/artifact-export/file": new Response(new Blob(["x"]), {
        status: 200,
        headers: { "content-disposition": 'attachment; filename="artifact-export.xlsx"' },
      }),
    });

    const { performExport, useExportHistory } = await import("./exports");
    const fileName = await performExport("artifact-export", "run-1");

    expect(fileName).toBe("artifact-export.xlsx");
    expect(calls.some((call) => call.method === "POST" && call.url.endsWith("/artifact-export"))).toBe(true);
    expect(calls.some((call) => call.method === "GET" && call.url.endsWith("/artifact-export/status"))).toBe(
      true,
    );
    expect(calls.some((call) => call.method === "GET" && call.url.endsWith("/artifact-export/file"))).toBe(
      true,
    );

    const [latest] = useExportHistory.getState().records;
    expect(latest?.kind).toBe("artifact-export");
    expect(latest?.fileName).toBe("artifact-export.xlsx");
  });

  it("records output_downloaded with the xlsx format and artifact_export source, never a file name", async () => {
    const { calls } = mockFetch({
      "POST /api/runs/run-1/artifact-export": { status: "queued" },
      "GET /api/runs/run-1/artifact-export/status": { status: "completed" },
      "GET /api/runs/run-1/artifact-export/file": new Response(new Blob(["x"]), {
        status: 200,
        headers: { "content-disposition": 'attachment; filename="artifact-export.xlsx"' },
      }),
      "POST /api/telemetry/events": { recorded: true },
    });

    // WHY: this event's schema check below needs auth/telemetry state set on the same fresh module instances performExport() will use after vi.resetModules in afterEach, not a stale reference.
    const { setAuthToken } = await import("../../api/client");
    const { setTelemetryEnabled } = await import("../../telemetry/telemetry");
    setAuthToken("t");
    setTelemetryEnabled(true);
    const { performExport } = await import("./exports");
    await performExport("artifact-export", "run-1");

    const telemetryCall = calls.find((call) => call.url.endsWith("/api/telemetry/events"));
    expect(telemetryCall?.body).toEqual({
      event: "output_downloaded",
      run_id: "run-1",
      props: { format: "xlsx", source: "artifact_export" },
    });
    expect(JSON.stringify(telemetryCall?.body)).not.toMatch(/artifact-export\.xlsx/);
  });

  it("stops polling and rejects when the background job fails", async () => {
    mockFetch({
      "POST /api/runs/run-1/artifact-export": { status: "queued" },
      "GET /api/runs/run-1/artifact-export/status": { status: "failed", error: "테스트 실패" },
    });

    const { performExport } = await import("./exports");
    await expect(performExport("artifact-export", "run-1")).rejects.toThrow("테스트 실패");
  });
});
