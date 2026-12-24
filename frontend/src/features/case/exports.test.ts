// WHY: covers the new artifact-export kind's workbook download flow end to end, like the case-report/reviewer-bundle kinds.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { REPORT_MAX_ITEMS } from "../../contracts/report";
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

// WHY: the report/bundle/manifest request schema (CaseReportCreateRequest max_items le=5000) caps one export; asking for 500 refused every larger report with 409.
describe("report item cap", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.resetModules();
  });

  it("asks the server for its cap, not 500, for the report, bundle and manifest (and their files)", async () => {
    vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:mock");
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);
    const file = () => new Response(new Blob(["x"]), { status: 200 });
    const { calls } = mockFetch({
      "POST /api/runs/run-1/case-report": { markdown: "" },
      "GET /api/runs/run-1/case-report/file/html": file,
      "POST /api/runs/run-1/reviewer-bundle": {},
      "GET /api/runs/run-1/reviewer-bundle/file": file,
      "GET /api/runs/run-1/submission-manifest": {},
      "GET /api/runs/run-1/submission-manifest/file": file,
    });
    const { performExport } = await import("./exports");
    expect(REPORT_MAX_ITEMS).toBe(5000);
    await performExport("case-report", "run-1", { format: "html" });
    await performExport("reviewer-bundle", "run-1");
    await performExport("submission-manifest", "run-1");
    const report = calls.find((call) => call.method === "POST" && call.url.endsWith("/case-report"));
    const bundle = calls.find((call) => call.method === "POST" && call.url.endsWith("/reviewer-bundle"));
    const manifest = calls.find((call) => call.url.includes("/submission-manifest?"));
    expect(report?.body).toMatchObject({ max_items: 5000 });
    expect(bundle?.body).toMatchObject({ max_items: 5000 });
    expect(manifest?.url).toContain("max_items=5000");
    const bundleFile = calls.find((call) => call.url.includes("/reviewer-bundle/file"));
    const manifestFile = calls.find((call) => call.url.includes("/submission-manifest/file"));
    expect(bundleFile?.url).toContain("max_items=5000");
    expect(manifestFile?.url).toContain("max_items=5000");
  });

  it("refuses before export above the cap, naming how many fit and how many to remove", async () => {
    const { EXPORT_ACTIONS, exportDisabledReason, reportCapNotice } = await import("./exports");
    const state = { runId: "run-1", runIsActive: false, reportMaxItems: 5000 };
    const report = EXPORT_ACTIONS[0];
    if (!report) throw new Error("no report action");
    expect(exportDisabledReason(report, { ...state, reportCandidates: 5000 })).toBeUndefined();
    const reason = exportDisabledReason(report, { ...state, reportCandidates: 5003 });
    expect(reason).toContain("5,003건");
    expect(reason).toContain("5,000건");
    expect(reason).toContain("3건");
    expect(reason).not.toContain("모두");
    expect(reportCapNotice(5000, 5000)).toBeUndefined();
    // WHY: the cap is the server's, in the same response schema as the count: nothing is refused before both are known.
    expect(reportCapNotice(5003, undefined)).toBeUndefined();
    expect(exportDisabledReason(report, { ...state, reportCandidates: 120, reportMaxItems: 100 })).toContain(
      "100건까지",
    );
    const validation = EXPORT_ACTIONS.find((action) => action.kind === "validation-package");
    if (!validation) throw new Error("no validation action");
    expect(exportDisabledReason(validation, { ...state, reportCandidates: 9000 })).toBeUndefined();
  });
});
