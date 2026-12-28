/** F11: search hits read as match context (never JSON), the matched field, Korean labels. */
import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { matchContextCell } from "./SearchCells";
import { searchCollection, searchTypeLabel } from "./search";
import { contextAround, contextText, keywordFinder, looksLikeJson, searchMatch } from "./searchMatch";

const docText =
  "RapidTriage sample evidence. Invoice INV-2026-0424 shows a wire transfer, account review, password reset, credential";

/** Hit shapes of the synthetic run (`GET /search?keyword=invoice`, core/search.py). */
const documentHit = {
  source: "documents",
  kind: "docx",
  path: "/tmp/rd-data/evidence/Users/alice/Documents/breach-summary.docx",
  title: "breach-summary.docx",
  matched_keywords: ["invoice"],
  search_match: { mode: "exact" },
  pointer: "/results/2",
  preview: docText,
  metadata: {
    path: "/tmp/rd-data/evidence/Users/alice/Documents/breach-summary.docx",
    matched_keywords: ["invoice"],
  },
};
const mailHit = {
  ...documentHit,
  kind: "pst",
  path: "D:/a.pst::보낸 편지함/0x8064",
  title: "견적 송부",
  metadata: { title: "견적 송부", item_kind: "message" },
};
const fileHit = {
  source: "files",
  kind: "documents",
  path: "/tmp/rd-data/evidence/Users/alice/Documents/invoice-wire-transfer.txt",
  title: "invoice-wire-transfer.txt",
  matched_keywords: ["invoice"],
  search_match: { mode: "exact" },
  pointer: "/candidates/8",
  preview: "/tmp/rd-data/evidence/Users/alice/Documents/invoice-wire-transfer.txt",
  metadata: { name: "invoice-wire-transfer.txt", extension: ".txt" },
};
const artifactHit = {
  source: "artifacts",
  kind: "recent-files",
  path: "/tmp/rd-data/evidence/Users/alice/AppData/Roaming/Microsoft/Windows/Recent/Invoice Review.lnk",
  title: "recent-shortcut-invalid-content",
  matched_keywords: ["invoice"],
  search_match: { mode: "exact" },
  pointer: "/artifacts/0",
  preview: '{"artifact_record": {"artifact_family": "recent-files", "artifact_id": "artifact-7828"...',
  metadata: { artifact_type: "recent-shortcut-invalid-content", details: { note: "header failed" } },
};
const timelineHit = {
  source: "timeline",
  kind: "artifact-bam-entry-run",
  path: "/tmp/rd-data/evidence/Users/alice/AppData/Roaming/Microsoft/Windows/Recent/Invoice Review.lnk",
  title: "Artifact event: bam-entry invoice-wire-transfer.txt (합성 30)",
  matched_keywords: ["invoice"],
  search_match: { mode: "exact" },
  pointer: "/events/30",
  preview: '{"event_type": "artifact-bam-entry-run", "path": "/tmp/rd-data/..."}',
  metadata: {
    event_type: "artifact-bam-entry-run",
    source: "artifacts",
    summary: "Artifact event: bam-entry invoice-wire-transfer.txt (합성 30)",
    timestamp: "2026-10-18T06:10:00+00:00",
  },
};

describe("searchMatch", () => {
  it("a document hit: 본문 context ±40 characters around the hit, case-insensitive", () => {
    const match = searchMatch(documentHit);
    expect(match.fields).toEqual(["body"]);
    expect(match.context?.field).toBe("body");
    expect(match.context?.hit).toBe("Invoice");
    expect(match.context?.before).toBe("RapidTriage sample evidence. ");
    expect(match.context?.after.length).toBe(40);
    expect(match.context?.cutEnd).toBe(true);
  });

  it("a file hit: 이름 and 경로, context from the path (folders around the name)", () => {
    const match = searchMatch(fileHit);
    expect(match.fields).toEqual(["name", "path"]);
    expect(match.context?.field).toBe("path");
    expect(contextText(match.context)).toContain("Documents/invoice-wire-transfer.txt");
  });

  it("an artifact hit never shows its JSON preview: the path matched", () => {
    const match = searchMatch(artifactHit);
    expect(match.fields).toEqual(["name", "path"]);
    expect(contextText(match.context)).not.toContain("{");
    expect(match.context?.hit).toBe("Invoice");
  });

  it("a timeline hit reads its event summary as 본문", () => {
    const match = searchMatch(timelineHit);
    expect(match.fields).toEqual(["body", "path"]);
    expect(match.context?.field).toBe("body");
    expect(contextText(match.context)).toBe("Artifact event: bam-entry invoice-wire-transfer.txt (합성 30)");
  });

  it("a hit only in other record fields is a 메타 hit (query bookkeeping excluded)", () => {
    const match = searchMatch({
      source: "artifacts",
      path: "/x/y.db",
      matched_keywords: ["alice"],
      metadata: { matched_keywords: ["alice"], details: { user: "alice" } },
    });
    expect(match.fields).toEqual(["meta"]);
    expect(match.context?.hit).toBe("alice");
  });

  it("regex mode matches the expression; an invalid one is matched as text", () => {
    const find = keywordFinder(["inv-\\d+"], "regex");
    expect(contextAround("see INV-2026 here", find, "body")?.hit).toBe("INV-2026");
    const bad = keywordFinder(["a(b"], "regex");
    expect(contextAround("xx a(b yy", bad, "body")?.hit).toBe("a(b");
  });

  it("a fuzzy hit that is not literally present has no context", () => {
    expect(
      searchMatch({ ...documentHit, matched_keywords: ["invoyce"], search_match: { mode: "fuzzy" } }).context,
    ).toBe(null);
  });

  it("looksLikeJson", () => {
    expect(looksLikeJson('{"a": 1}')).toBe(true);
    expect(looksLikeJson(" [1]")).toBe(true);
    expect(looksLikeJson("Invoice {x}")).toBe(false);
  });
});

describe("search collection columns", () => {
  const ctx = { ref: { id: "search" as const } };
  it("Korean source and type labels; raw ids stay the tooltip", () => {
    const source = searchCollection.columns.find((c) => c.id === "source");
    const kind = searchCollection.columns.find((c) => c.id === "kind");
    const rows = [documentHit, fileHit, artifactHit, timelineHit].map((hit, i) =>
      searchCollection.mapRow(hit, i, ctx),
    );
    expect(rows.map((row) => source?.format?.(row))).toEqual(["문서", "파일", "아티팩트", "타임라인"]);
    expect(source?.tooltip?.(rows[0] as never)).toBe("documents");
    expect(kind?.format?.(rows[0] as never)).toBe("DOCX 문서");
    expect(kind?.format?.(rows[1] as never)).toBe("문서");
    expect(kind?.format?.(rows[3] as never)).toBe("BAM 실행 기록 · 실행");
    expect(kind?.tooltip?.(rows[3] as never)).toBe("artifact-bam-entry-run");
    expect(searchTypeLabel({ source: "ocr", kind: "png" })).toBe("OCR 텍스트");
  });

  it("항목: a timeline hit's target, an artifact hit's file name", () => {
    expect(searchCollection.mapRow(timelineHit, 0, ctx).title).toBe("invoice-wire-transfer.txt (합성 30)");
    expect(searchCollection.mapRow(artifactHit, 0, ctx).title).toBe("Invoice Review.lnk");
  });

  it("일치 위치 + 일치 문맥 columns; the cell marks the hit", () => {
    const row = searchCollection.mapRow(documentHit, 0, ctx);
    const headers = searchCollection.columns.map((c) => c.header);
    expect(headers).toContain("일치 위치");
    expect(headers).toContain("일치 문맥");
    expect(headers).toContain("판정");
    expect(row.fields.matchField).toBe("본문");
    const { container } = render(matchContextCell(row));
    expect(container.querySelector("mark")?.textContent).toBe("Invoice");
    expect(container.textContent).not.toContain("{");
  });

  it("selects ZIP member hits separately while citing the same archive record", () => {
    const archive = {
      collection: "artifacts",
      kind: "generic-documents",
      locator: "/artifacts/0",
      artifact_type: "archive-file",
      title: "box.zip",
      doc_id: 1,
    };
    const hits = [
      archive,
      ...["a.txt", "b.txt", "a.txt", "c.md", "d", "한글", "a/b", "E", ".f", "g h"].map((title, i) => ({
        ...archive,
        artifact_type: "archive-entry",
        doc_id: i + 2,
        title,
      })),
    ];
    const rows = hits.map((hit, i) => searchCollection.mapRow(hit, i, ctx));
    const again = hits.map((hit, i) => searchCollection.mapRow(hit, 20 - i, ctx));
    expect(new Set(rows.map((row) => row.rowKey)).size).toBe(11);
    for (const row of rows) expect(row.ref).toEqual(rows[0]?.ref);
    expect(again.map((row) => row.rowKey)).toEqual(rows.map((row) => row.rowKey));
  });

  it("marks the hit of an index snippet, counted in code points", () => {
    const raw = {
      doc_id: 1,
      locator: "/candidates/1",
      collection: "files",
      snippet: { text: "…😀 메모 invoice wire", marks: [[6, 13]] },
    };
    const { container } = render(matchContextCell(searchCollection.mapRow(raw, 0, ctx)));
    expect(container.querySelector("mark")?.textContent).toBe("invoice");
    expect(container.textContent).toBe("…😀 메모\u00a0invoice wire");
  });

  it("an artifact hit without a readable context falls back to text, never JSON", () => {
    const row = searchCollection.mapRow({ ...artifactHit, matched_keywords: ["zzz"] }, 0, ctx);
    expect(String(row.fields.preview)).not.toContain("{");
  });
});

describe("review P3-2 / P3-3", () => {
  it("never splits a surrogate pair at the context edges", () => {
    const text = `${"😀".repeat(30)}x invoice ${"😀".repeat(30)}`;
    const context = contextAround(text, keywordFinder(["invoice"], "text"), "body");
    const all = contextText(context);
    expect(all).not.toMatch(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/);
  });

  it("matches an NFD (macOS) Korean name with an NFC keyword", () => {
    const nfd = "/Users/a/보고서.docx".normalize("NFD");
    const context = contextAround(nfd, keywordFinder(["보고서"], "text"), "path");
    expect(context?.hit).toBe("보고서");
  });
});

describe("메일 검색 결과", () => {
  const cells = (raw: Record<string, unknown>) => {
    const row = searchCollection.mapRow(raw, 0, { ref: { id: "search" } });
    const text = (id: string) => {
      const column = searchCollection.columns.find((c) => c.id === id);
      return column?.format?.(row) ?? column?.value(row);
    };
    return [row.title, text("kind"), text("source")];
  };

  it("names a mail by its subject and an attachment by its file, with the mail as its source", () => {
    expect(cells(mailHit)).toEqual(["견적 송부", "메일", "문서"]);
    const attachment = { ...mailHit.metadata, matched_attachment: "계약.docx" };
    expect(cells({ ...mailHit, metadata: attachment })).toEqual(["계약.docx", "메일 첨부", "견적 송부"]);
    expect(cells({ ...mailHit, metadata: { item_kind: "message", title: "" } })[0]).toBe("제목 없는 메일");
    const row = {
      source: "artifacts",
      kind: "email",
      path: mailHit.path,
      title: "email-attachment",
      metadata: {
        artifact_type: "email-attachment",
        details: { filename: "계약.docx", message_subject: "견적 송부" },
      },
    };
    expect(cells(row)).toEqual(["계약.docx", "메일 첨부", "견적 송부"]);
  });

  it("reads an index hit the same way", () => {
    const hit = {
      doc_id: 3,
      collection: "docs",
      kind: "",
      locator: "/candidates/3",
      artifact_type: "document-pst",
      path: mailHit.path,
      title: "견적 송부",
      fields: { item_kind: "message" },
    };
    expect(cells(hit).slice(0, 2)).toEqual(["견적 송부", "메일"]);
    expect(cells({ ...hit, matched_attachment: "계약.docx" })).toEqual([
      "계약.docx",
      "메일 첨부",
      "견적 송부",
    ]);
  });
});
