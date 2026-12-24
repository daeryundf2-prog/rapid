import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fetchReviewRows } from "../../api/collections";
import { getExportContext } from "../../api/reviewTools";
import { normalizeCatalog, setCatalog } from "../flags/catalog";
import fallback from "../flags/families.fallback.json";
import { csvCell } from "../review/csv";
import { resetCaseTagStore, useCaseTagStore } from "../review/tagStore";
import { reviewCollection } from "./columns/review";
import { draftRow } from "./reportDraft";
import { applyReviewAction, notifyReviewApplied } from "./reviewActions";
import { installFetch, jsonResponse } from "./testSupport";

const raw = {
  _store: "case-db",
  collection: "artifacts",
  kind: "mobile-export",
  target_type: "artifact",
  target_id: "12",
  target_kind: "mobile-message",
  locator: "/artifacts/0",
  tags: ["북마크", "orange"],
  path: "/synthetic/a.csv",
};
const row = (extra = {}) => reviewCollection.mapRow({ ...raw, ...extra }, 0, { ref: { id: "review" } });

beforeEach(() => setCatalog(normalizeCatalog(fallback)));
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  resetCaseTagStore();
  setCatalog(null);
});

describe("tagged exports", () => {
  it("uses only the same run, case and evidence link, never a forced link", async () => {
    const local = { run_id: "r", case_id: "run-db", case_number: null, evidence_number: "internal" };
    const linked = {
      source: "case-db",
      case_id: "a",
      run_id: "r",
      evidence_citation_id: "e",
      case: { case_id: "a", case_number: "A" },
      evidence: { case_id: "a", citation_id: "e", evidence_number: "E" },
      snapshot: {},
    };
    let current = linked;
    installFetch({
      "/export-context": () => jsonResponse(local),
      "/processing-snapshot": () => jsonResponse(current),
    });
    expect(await getExportContext("r", true)).toMatchObject({
      case_id: "run-db",
      case_number: "A",
      evidence_number: "E",
    });
    for (const change of [
      { run_id: "b" },
      { case_id: "b" },
      { evidence_citation_id: "x" },
      { snapshot: { forced_link: {} } },
    ]) {
      current = { ...linked, ...change };
      expect(await getExportContext("r", true)).toEqual(local);
    }
    expect(await getExportContext("r")).toEqual(local);
  });
  it("keeps a tag literal across leading control characters", () => {
    const value = " \u200B\u0001=1+2";
    expect(csvCell(value)).toBe(`'${value}`);
  });
  it("lists every mark past the old 50,000 ceiling by reading the review map in pages", async () => {
    const total = 60_007;
    const calls = installFetch({
      "/review-map": (url) => {
        const after = Number(url.searchParams.get("after"));
        const limit = Number(url.searchParams.get("limit"));
        const end = Math.min(total, after + limit);
        return jsonResponse({
          marks: Array.from({ length: end - after }, (_, i) => ({
            ...raw,
            target_id: String(after + i),
            locator: `/artifacts/${after + i}`,
          })),
          truncated: false,
          next_after: end < total ? end : null,
        });
      },
      "/case": () => jsonResponse({ case: null }),
    });
    expect((await fetchReviewRows("r")).total).toBe(total);
    // WHY: 10,000 verdict marks per page, so 60,007 marks are seven page requests and none is left out.
    expect(calls.filter((call) => call.url.includes("/review-map"))).toHaveLength(7);
  });
  it("does not quietly export a partial case after a storage error", async () => {
    installFetch({
      "/review-map": () => jsonResponse({ detail: "판정 목록을 읽지 못했습니다." }, 503),
      "/case": () => jsonResponse({ case: null }),
    });
    await expect(fetchReviewRows("r")).rejects.toThrow();
  });
  it("keeps an unreadable case distinct from a case without legacy bookmarks", async () => {
    installFetch({
      "/review-map": () => jsonResponse({ marks: [raw] }),
      "/case": () => jsonResponse({ detail: "unreadable" }, 409),
    });
    await expect(fetchReviewRows("r")).rejects.toThrow();
  });
  it("deduplicates a legacy tag by exact source, kind, path and pointer only", async () => {
    const legacy = (kind: string) => ({
      tags: ["orange"],
      reference: {
        command: "artifacts",
        file: `rapidtriage-artifacts-${kind}.json`,
        pointer: raw.locator,
      },
      snapshot: { path: raw.path },
    });
    installFetch({
      "/review-map": () => jsonResponse({ marks: [raw] }),
      "/case": () => jsonResponse({ case: { bookmarks: [legacy(raw.kind), legacy("other")] } }),
    });
    const page = await fetchReviewRows("r");
    expect(page.rows.filter((r) => Array.isArray(r.tags) && r.tags.includes("orange"))).toHaveLength(2);
  });
  it("keeps exact provenance and the typed evidence profile, not arbitrary title text", () => {
    const rec = draftRow(
      row({
        title: "NEVER_EXPORT",
        report: {
          details: {
            service: "SMS",
            sender: "SYNTH",
            timestamp: "2026-01-01T00:00:00Z",
            message_text_preview: "safe",
            password: "NEVER_EXPORT",
          },
          source: { hashes: { sha256: "f".repeat(64) } },
        },
      }),
      "case-a",
    );
    expect(Object.values(rec)).toHaveLength(11);
    expect(rec.type).toContain("문자");
    expect(rec.summary).toContain("safe");
    expect(rec.who).toContain("SYNTH");
    expect(rec.time).toContain("2026-01-01");
    expect(rec.digest).toContain("f".repeat(64));
    expect(rec.review).toContain("orange");
    expect(rec.provenance).toContain("case-a");
    expect(rec.output).toContain(raw.locator);
    expect(JSON.stringify(rec)).not.toContain("NEVER_EXPORT");
  });
  it("retains both locators for one whole original, rejects partial inputs", async () => {
    const calls = installFetch({ "/extract": () => jsonResponse({ summary: { extracted_count: 1 } }) });
    const second = row({ target_id: "15", locator: "/artifacts/3" });
    await applyReviewAction("r", [row(), second], "extract");
    expect(calls[0]?.body).toMatchObject({
      rows: [
        {
          path: raw.path,
          requested_records: [
            { item_id: row().rowKey, locator: raw.locator },
            { item_id: second.rowKey, locator: "/artifacts/3" },
          ],
        },
      ],
    });
    await expect(
      applyReviewAction("r", [row(), row({ target_id: "14", path: null })], "extract"),
    ).rejects.toThrow();
    expect(calls).toHaveLength(1);
  });
  it("does not let a pending mark refresh replace another run's tags", async () => {
    vi.useFakeTimers();
    const calls = installFetch({ "/review-counts": () => jsonResponse({ exists: false }) });
    useCaseTagStore.setState({ runId: "a", status: "ready" });
    notifyReviewApplied("a");
    useCaseTagStore.setState({ runId: "b", status: "ready" });
    await vi.runOnlyPendingTimersAsync();
    expect(useCaseTagStore.getState().runId).toBe("b");
    expect(calls).toHaveLength(0);
  });
});
