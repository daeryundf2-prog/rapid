import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { CollectionId } from "../../../contracts/collection";
import { applyColumnFilters } from "../../filters/columnFilters";
import { EMPTY_CATALOG_FOR_TESTS, setCatalog } from "../../flags/catalog";
import { fullRecordKey } from "../../viewer/fullRecord";
import { buildViewerTarget } from "../gridCommands";
import { indexFromRef } from "../gridUtils";
import { bookmarkTarget } from "../reviewActions";
import { COLLECTIONS, presetColumnIds } from "./index";

const SHA = "a".repeat(64);

function map(id: CollectionId, raw: Record<string, unknown>, index = 0, kind?: string) {
  return COLLECTIONS[id].mapRow(raw, index, { ref: kind ? { id, kind } : { id } });
}

describe("API row -> GridRow mapping", () => {
  it("files: locator is /candidates/{global index}", () => {
    const row = map(
      "files",
      {
        path: "C:/ev/a.docx",
        name: "a.docx",
        extension: ".docx",
        size: 2048,
        modified_at: "2026-02-01T10:00:00Z",
        sha256: SHA,
      },
      894,
    );
    expect(row.rowKey).toBe("files:/candidates/894");
    expect(row.ref).toEqual({ collection: "files", locator: "/candidates/894" });
    expect(row.title).toBe("a.docx");
    expect(row.sourcePath).toBe("C:/ev/a.docx");
    expect(row.timestamp).toBe("2026-02-01T10:00:00Z");
    expect(row.sha256).toBe(SHA);
    expect(row.fields.size).toBe(2048);
  });

  it("docs: /results/{index}, title from the path, keywords joined", () => {
    const row = map(
      "docs",
      { path: "C:/ev/x/report.pdf", kind: "pdf", matched_keywords: ["a", "b"], preview: "hi", size: 5 },
      3,
    );
    expect(row.rowKey).toBe("docs:/results/3");
    expect(row.title).toBe("report.pdf");
    expect(row.fields.keywords).toBe("a, b");
    expect(row.fields.keywordCount).toBe(2);
  });

  it("docs: 글자 수 is a default column, so an empty document sorts away from a real one", () => {
    const stub = map(
      "docs",
      { path: "C:/ev/empty.docx", kind: "docx", size: 2_000_000, text_status: "no-text", text_length: 0 },
      0,
    );
    const real = map(
      "docs",
      { path: "C:/ev/plan.docx", kind: "docx", size: 40_000, text_status: "ok", text_length: 18_422 },
      1,
    );
    expect(stub.fields.textLength).toBe(0);
    expect(real.fields.textLength).toBe(18422);
    // A row whose collector recorded no length is null, not 0: "모름" and "비었음" are different.
    expect(map("docs", { path: "C:/ev/old.pdf", kind: "pdf" }, 2).fields.textLength).toBeNull();
    const column = COLLECTIONS.docs.columns.find((c) => c.id === "textLength");
    expect(column?.header).toBe("글자 수");
    expect(column?.presets).toContain("analysis");
    expect(column?.value(stub)).toBe(0);
    expect(column?.value(real)).toBe(18422);
    expect(column?.format?.(real)).toBe("18,422");
    expect(column?.format?.(stub)).toBe("0");
  });

  // core/docs.py writes text_length = 0 for every document whose text was never read: a 51 MB
  // ledger (too-large), an encrypted or HWP-unsupported file, a parse error. A scan (no-text,
  // image-only pages) and a numbers-only .xls (no-text, only its sheet names read) hold content
  // too. Those are 모름, not a count.
  it.each([
    ["too-large", "csv file exceeds text extraction size limit", "크기 초과", 0],
    ["encrypted", "암호화/배포용 문서: 본문 복호화 불가", "암호화", 0],
    ["unsupported", "지원하지 않는 형식", "지원 안 함", 0],
    ["binary-rejected", "비인쇄 문자 비율 80% > 30%", "본문 아님(이진)", 0],
    ["error", "BadZipFile: File is not a zip file", "추출 오류", 0],
    ["no-text", "텍스트 레이어 없음(이미지 전용 페이지 1/1): OCR 필요", "이미지만", 0],
    ["no-text", "문자열 셀 없음(숫자만 있거나 빈 통합 문서)", "숫자만", 4],
  ])(
    "docs: 글자 수 of a %s document (%s) is unknown (with the reason), never a count",
    (status, reason, label, length) => {
      const row = map(
        "docs",
        {
          path: "C:/ev/ledger-big.csv",
          kind: "csv",
          size: 51_004_000,
          text_status: status,
          text_reason: reason,
          text_length: length,
        },
        0,
      );
      expect(row.fields.textLength).toBeNull();
      const column = COLLECTIONS.docs.columns.find((c) => c.id === "textLength");
      expect(column?.value(row)).toBeNull();
      expect(column?.format?.(row)).toBe("모름");
      expect(column?.tooltip?.(row)).toBe(`본문을 추출하지 못해 글자 수를 모릅니다. ${label}: ${reason}`);
      // The suggested 글자 수 filter (cf=textLength>500) keeps it: an unread document is not a hollow one.
      const resolve = (id: string) => COLLECTIONS.docs.columns.find((c) => c.id === id);
      const stub = map(
        "docs",
        {
          path: "C:/ev/s.docx",
          text_status: "no-text",
          text_reason: "추출 가능한 텍스트 없음",
          text_length: 0,
        },
        1,
      );
      const filter = [{ col: "textLength", op: ">" as const, value: "500" }];
      expect(applyColumnFilters([row, stub], filter, resolve)).toEqual([row]);
    },
  );

  it("docs: a row with no text_status and 0 characters is unknown too (older runs could not tell)", () => {
    const row = map("docs", { path: "C:/ev/old.pdf", kind: "pdf", text_length: 0 }, 0);
    expect(row.fields.textLength).toBeNull();
    expect(map("docs", { path: "C:/ev/old.pdf", text_length: 12 }, 0).fields.textLength).toBe(12);
  });

  it.each([
    ["ok", "", "키워드 일치 없음"],
    ["no-text", "추출 가능한 텍스트 없음", "키워드 일치 없음 (본문 없음)"],
    ["encrypted", "암호", "본문을 읽지 못해 키워드를 찾지 못한 문서 (암호화)"],
    ["no-text", "이미지 전용 페이지 3: OCR 필요", "본문을 읽지 못해 키워드를 찾지 못한 문서 (이미지만)"],
  ])("docs: an unmatched %s document (%s) reads %s", (status, reason, expected) => {
    const row = map(
      "docs",
      { path: "C:/ev/a.pdf", matched: false, text_status: status, text_reason: reason },
      0,
    );
    const column = COLLECTIONS.docs.columns.find((c) => c.id === "matched");
    expect(column?.tooltip?.(row)).toBe(expected);
  });

  it("timeline: /events/{index}, summary is the title", () => {
    const row = map(
      "timeline",
      {
        timestamp: "2026-01-02T00:00:00Z",
        source: "artifacts",
        event_type: "evtx",
        path: "C:/a.evtx",
        summary: "로그온",
      },
      278261,
    );
    expect(row.rowKey).toBe("timeline:/events/278261");
    expect(row.title).toBe("로그온");
    expect(row.provider).toBe("artifacts");
    expect(row.artifactType).toBe("evtx");
  });

  it("indicators: /indicators/{index}, value is the title, first source path", () => {
    const row = map(
      "indicators",
      {
        type: "domain",
        value: "evil.example",
        count: 4,
        classification: "suspicious",
        sources: [{ path: "C:/x.db" }],
      },
      7,
    );
    expect(row.rowKey).toBe("indicators:/indicators/7");
    expect(row.title).toBe("evil.example");
    expect(row.sourcePath).toBe("C:/x.db");
    expect(row.fields.count).toBe(4);
  });

  it("indicators: a filtered page row keeps its record_index locator, not its page position", () => {
    const row = map("indicators", { type: "domain", value: "evil.com", record_index: 523 }, 0);
    expect(row.rowKey).toBe("indicators:/indicators/523");
    expect(map("indicators", { value: "x", record_index: -1 }, 3).rowKey).toBe("indicators:/indicators/3");
  });

  it("artifacts: /artifacts/{kind-local index} with kind; hoisted details and record hash used", () => {
    const row = map(
      "artifacts",
      {
        provider: "windows-eventlog",
        artifact_type: "evtx_event",
        path: "C:/Windows/System32/winevt/Security.evtx",
        details: { message: "An account was logged on", timestamp: "2026-03-01T01:02:03Z" },
        artifact_record: { source: { source_path: "C:/x", hashes: { sha256: SHA } }, confidence: 0.9 },
        _kind: "eventlog",
        _index: 12345,
      },
      0,
    );
    expect(row.rowKey).toBe("artifacts:eventlog:/artifacts/12345");
    expect(row.ref).toEqual({ collection: "artifacts", kind: "eventlog", locator: "/artifacts/12345" });
    expect(row.title).toBe("An account was logged on");
    expect(row.timestamp).toBe("2026-03-01T01:02:03Z");
    expect(row.provider).toBe("windows-eventlog");
    expect(row.sha256).toBe(SHA);
  });

  it("artifacts: provider objects ({name}) and missing details fall back to type/path", () => {
    const row = map(
      "artifacts",
      {
        provider: { name: "p" },
        artifact_type: "prefetch",
        path: "C:/a/B.pf",
        details: {},
        _kind: "prefetch",
      },
      4,
    );
    expect(row.provider).toBe("p");
    expect(row.title).toBe("B.pf");
    expect(row.rowKey).toBe("artifacts:prefetch:/artifacts/4");
  });

  it("search: locator is source-qualified so identical pointers do not collide", () => {
    const a = map(
      "search",
      {
        source: "artifacts",
        kind: "eventlog",
        pointer: "/artifacts/3",
        path: "C:/a.evtx",
        title: "t",
        preview: "p",
        matched_keywords: ["k"],
      },
      0,
    );
    const b = map(
      "search",
      {
        source: "artifacts",
        kind: "browser",
        pointer: "/artifacts/3",
        path: "C:/b.db",
        title: "t",
        preview: "p",
      },
      1,
    );
    const c = map("search", { source: "files", pointer: "/candidates/3", path: "C:/c.txt", title: "t" }, 2);
    expect(a.rowKey).toBe("search:artifacts:eventlog:/artifacts/3");
    expect(a.rowKey).not.toBe(b.rowKey);
    expect(c.rowKey).toBe("search:files:/candidates/3");
    expect(a.fields.pointer).toBe("/artifacts/3");
    expect(a.fields.keywords).toBe("k");
  });

  it("search hits keep the verbatim API pointer as ref.locator so they can be marked", () => {
    const hit = map(
      "search",
      { source: "artifacts", kind: "eventlog", pointer: "/artifacts/3", path: "C:/a.evtx", title: "t" },
      0,
    );
    expect(hit.ref).toEqual({
      collection: "search",
      kind: "eventlog",
      locator: "/artifacts/3",
      source: "artifacts",
    });
    expect(bookmarkTarget(hit)).toEqual({ source: "artifacts:eventlog", pointer: "/artifacts/3" });
    const file = map(
      "search",
      { source: "files", pointer: "/candidates/894", path: "C:/f.txt", title: "f" },
      1,
    );
    expect(file.ref.locator).toBe("/candidates/894");
    expect(bookmarkTarget(file)).toEqual({ source: "files", pointer: "/candidates/894" });
    const docs = map(
      "search",
      { source: "docs-index", pointer: "docs-index:/results/7", path: "C:/d.pdf", title: "d" },
      2,
    );
    expect(docs.ref.locator).toBe("/results/7");
    expect(bookmarkTarget(docs)).toEqual({ source: "docs", pointer: "/results/7" });
  });

  it("search index hits keep their record's address, so marks and the viewer treat them as that record", () => {
    const artifact = map("search", {
      doc_id: 7,
      collection: "artifacts",
      kind: "eventlog",
      locator: "/artifacts/12",
      domain: "eventlog",
      artifact_type: "eventlog-event",
      title: "4688 · Security",
      path: "C:/Windows/Security.evtx",
      ts: "2025-05-01T00:01:03.000+00:00",
      fields: { event_id: "4688" },
      snippet: { text: "…AnyDesk.exe --service", marks: [[1, 8]] },
      matched: [
        { term: "AnyDesk", field: "kw" },
        { term: "service", field: "kw" },
      ],
    });
    expect(artifact.ref).toEqual({
      collection: "artifacts",
      kind: "eventlog",
      locator: "/artifacts/12",
      source: "artifacts",
    });
    expect(artifact.rowKey).toBe("artifacts:eventlog:/artifacts/12");
    expect(bookmarkTarget(artifact)).toEqual({ source: "artifacts:eventlog", pointer: "/artifacts/12" });
    expect(artifact).toMatchObject({
      title: "4688 · Security",
      timestamp: "2025-05-01T00:01:03.000+00:00",
      artifactType: "eventlog-event",
      sourcePath: "C:/Windows/Security.evtx",
    });
    expect(artifact.fields).toMatchObject({
      keywords: "AnyDesk, service",
      preview: "…AnyDesk.exe --service",
    });
    // The index keeps a few fields only: the viewer loads the full record of an artifact hit.
    expect(fullRecordKey(artifact, "r1")).not.toBeNull();
    // Its locator is the record's own, never a position in the search results.
    expect(indexFromRef(artifact.ref)).toBeNull();

    const doc = map("search", {
      doc_id: 9,
      collection: "docs",
      kind: "",
      locator: "/candidates/3",
      domain: "media",
      title: "a.txt",
      path: "/Users/a.txt",
      hashes: { sha256: SHA },
    });
    expect(doc.ref).toEqual({ collection: "docs", locator: "/candidates/3", source: "docs" });
    expect(bookmarkTarget(doc)).toEqual({ source: "docs", pointer: "/candidates/3" });
    expect(doc.sha256).toBe(SHA);
  });

  it("review: bookmark id locator, status mapping, tags", () => {
    const row = map(
      "review",
      {
        bookmark_id: "bm-1",
        summary: "의심 파일",
        tags: ["a", "b"],
        note: "메모",
        review: { status: "not-relevant", include_in_report: false },
        reference: { command: "files", file: "files.json", pointer: "/candidates/5" },
        snapshot: { path: "C:/x", hash: SHA, timestamp: "2026-01-01T00:00:00Z", summary: "s" },
      },
      0,
    );
    expect(row.rowKey).toBe("review:bookmark:bm-1");
    expect(row.reviewStatus).toBe("excluded");
    expect(row.tags).toEqual(["a", "b"]);
    expect(row.sha256).toBe(SHA);
    expect(row.fields.pointer).toBe("/candidates/5");
    expect(bookmarkTarget(row)).toEqual({ source: "files", pointer: "/candidates/5" });
    const included = map("review", {
      bookmark_id: "b2",
      review: { status: "unreviewed", include_in_report: true },
    });
    expect(included.reviewStatus).toBe("include-in-report");
  });

  it("outputs: output:{name} locator, path and size", () => {
    const row = map("outputs", {
      name: "timeline",
      path: "C:/out/timeline.json",
      exists: true,
      size: 10,
      download_url: "/api/runs/r/outputs/timeline/file",
    });
    expect(row.rowKey).toBe("outputs:output:timeline");
    expect(row.sourcePath).toBe("C:/out/timeline.json");
    expect(row.fields.exists).toBe(true);
  });

  it("every collection defines columns, the first one is the title and visible in every preset", () => {
    for (const def of Object.values(COLLECTIONS)) {
      expect(def.columns.length).toBeGreaterThan(0);
      for (const preset of ["analysis", "compact", "source"] as const) {
        expect(presetColumnIds(def.columns, preset).length).toBeGreaterThan(0);
      }
    }
    expect(presetColumnIds(COLLECTIONS.artifacts.columns, "compact")).not.toEqual(
      presetColumnIds(COLLECTIONS.artifacts.columns, "source"),
    );
  });
});

describe("artifact-kind-aware summaries and record locators", () => {
  // KIND_COLUMNS layouts: a catalogue that does not claim these kinds (the fallback path);
  // catalogue family layouts are covered by families.test.ts.
  beforeEach(() => setCatalog(EMPTY_CATALOG_FOR_TESTS, "server"));
  afterEach(() => setCatalog(null));
  const evtx = {
    provider: "windows-eventlog",
    artifact_type: "eventlog-event",
    path: "C:/Windows/System32/winevt/Logs/Application.evtx",
    details: {
      event_id: "1531",
      provider_name: "Microsoft-Windows-User Profiles Service",
      event_tags: ["category:event", "channel:application"],
      event_message:
        "provider=X | channel=Application | computer=PC | user=u | 4 | 0 | 1531 | body text here",
      evtx_record_offset: 4608,
      evtx_record_size: 1568,
    },
    _kind: "eventlog",
    _index: 0,
  };

  it("eventlog: title is id channel provider, type stays separate, message preview is its own field", () => {
    const row = map("artifacts", evtx, 0, "eventlog");
    expect(row.title).toBe("1531 application Microsoft-Windows-User Profiles Service");
    expect(row.artifactType).toBe("eventlog-event");
    expect(row.fields.eventId).toBe("1531");
    expect(row.fields.channel).toBe("application");
    expect(String(row.fields.detail)).toBe("4 | 0 | 1531 | body text here");
    const cols = COLLECTIONS.artifacts.columnsFor?.({ id: "artifacts", kind: "eventlog" }) ?? [];
    expect(cols.map((c) => c.header)).toEqual(expect.arrayContaining(["이벤트ID", "채널", "메시지", "유형"]));
  });

  it("eventlog: a rendered message keeps its own key=value text (D30-9)", () => {
    const cells = ["denied", "granted"].map((decision) => {
      const details = { ...evtx.details, event_message: `decision=${decision} | request finished` };
      return String(map("artifacts", { ...evtx, details }, 0, "eventlog").fields.detail);
    });
    expect(cells).toEqual(["decision=denied | request finished", "decision=granted | request finished"]);
  });

  it("prefetch / registry / recent-files / media titles come from the record", () => {
    const pf = map(
      "artifacts",
      {
        artifact_type: "prefetch-file",
        path: "C:/Prefetch/A.pf",
        details: { executable_hint: "ADOBEARM.EXE", run_count: 3, last_run_at: "2025-05-29T23:26:25Z" },
      },
      0,
      "windows-prefetch",
    );
    expect(pf.title).toBe("ADOBEARM.EXE");
    expect(pf.fields.detail).toBe("실행 3회 · 최근 2025-05-29T23:26:25Z");
    expect(pf.timestamp).toBe("2025-05-29T23:26:25Z");
    const reg = map(
      "artifacts",
      {
        artifact_type: "registry-key-tree-node",
        path: "C:/NTUSER.DAT",
        details: { key_path: "ROOT/Software/X", name: "Run" },
      },
      0,
      "windows-registry",
    );
    expect(reg.title).toBe(`ROOT/Software/X ${String.fromCharCode(92)} Run`);
    const rf = map(
      "artifacts",
      {
        artifact_type: "recent-shortcut",
        path: "C:/Recent/a.lnk",
        details: { target_path: "F:/x/y.txt", entry_name: "a.lnk" },
      },
      0,
      "recent-files",
    );
    expect(rf.title).toBe("F:/x/y.txt");
    const img = map(
      "artifacts",
      {
        artifact_type: "media-image",
        path: "C:/p/128.png",
        details: { entry_name: "128.png", width: 128, height: 64 },
      },
      0,
      "media-image",
    );
    expect(img.title).toBe("128.png");
    expect(img.fields.detail).toBe("128×64");
  });

  it("record locator goes into the ViewerTarget highlight and artifact rows open on the record", () => {
    const row = map("artifacts", evtx, 0, "eventlog");
    expect(row.fields.highlight).toEqual({ offset: 4608, length: 1568 });
    const target = buildViewerTarget("r1", row);
    expect(target.highlight).toEqual({ offset: 4608, length: 1568 });
    expect(target.record).toBe(true);
    expect(target.preferredMode).toBeUndefined();
    expect(buildViewerTarget("r1", row, "hex").preferredMode).toBe("hex");
    const sqlite = map(
      "artifacts",
      {
        artifact_type: "notification-row-candidate",
        path: "C:/n.db",
        details: { table: "Notification", rowid: 7 },
      },
      0,
      "windows-system",
    );
    expect(sqlite.fields.highlight).toEqual({ table: "Notification", rowid: 7 });
    const file = map("files", { path: "C:/a.txt" }, 0);
    expect(buildViewerTarget("r1", file).preferredMode).toBeUndefined();
  });
});

describe("bookmarkTarget", () => {
  it("maps locator prefixes to the bookmark source alias", () => {
    expect(bookmarkTarget(map("docs", { path: "C:/a.pdf" }, 2))).toEqual({
      source: "docs",
      pointer: "/results/2",
    });
    expect(bookmarkTarget(map("timeline", { summary: "x" }, 9))).toEqual({
      source: "timeline",
      pointer: "/events/9",
    });
    expect(bookmarkTarget(map("artifacts", { _kind: "eventlog", _index: 5, details: {} }))).toEqual({
      source: "artifacts:eventlog",
      pointer: "/artifacts/5",
    });
    expect(bookmarkTarget(map("outputs", { name: "x" }))).toBeNull();
  });
});

it("keeps an unverified legacy header in the event message cell", () => {
  const text = "provider=sample | channel=System | body";
  const column = COLLECTIONS.artifacts
    .columnsFor?.({ id: "artifacts", kind: "eventlog" })
    ?.find((item) => item.id === "detail");
  const cell = (details: Record<string, unknown>) =>
    column?.value(map("artifacts", { artifact_type: "eventlog-event", details }, 0, "eventlog"));
  expect(cell({ event_message: text })).toBe(text);
  expect(
    cell({
      event_message: text,
      message_rendering: { message_source: "binxml-rendered-preview" },
      native_indicators: { provider_name: "sample", channel: "System" },
    }),
  ).toBe("body");
});
