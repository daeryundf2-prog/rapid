import { render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { GridRow } from "../contracts/collection";
import { matchesColumnFilter } from "../features/filters/columnFilters";
import { ANALYSIS_COLUMNS } from "../features/grid/columns/analysis";
import { artifactsCollection } from "../features/grid/columns/artifacts";
import { kindColumn } from "../features/grid/columns/artifacts/kindColumn";
import { catalogColumn } from "../features/grid/columns/families";
import { promotedColumn } from "../features/grid/columns/fieldColumns";
import { filesCollection } from "../features/grid/columns/files";
import { compareValues, displayText, matchesFilter } from "../features/grid/gridUtils";
import { draftRow } from "../features/grid/reportDraft";
import type { ColumnSpec } from "../features/grid/types";
import { buildSelectionCsv } from "../features/review/csv";
import { evidenceInfo } from "../features/viewer/evidenceInfo";
import { bytesLabel, hexLabel, numberLabel } from "../features/viewer/fieldFormat";
import { cloneable } from "../features/viewer/popout/protocol";
import { makeRecordField } from "../features/viewer/record";
import { recordHeadModel } from "../features/viewer/recordHeadModel";
import { MobileMessagePanel } from "../features/viewer/views/MobileMessagePanel";
import { EntryValue } from "../features/viewer/views/meta/EntryValue";
import { chatMessageFromRow } from "../features/views/chat";
import { resetAppStore } from "../state/store";
import { api } from "./client";

const BODY =
  '{"rows":[{"artifact_type":"usn-record","path":"E:\\\\$J","details":{' +
  '"usn":9007199254740993,"record_number":1688849860263937001,"chat_id":-9223372036854775807,' +
  '"parent":{"ref":18446744073709551615,"list":[9007199254740995,7]},"cursor":[9007199254740997, 9007199254740999],' +
  '"note":"id: 9007199254740993, \\"n\\":9007199254740993, \\\\","tail\\\\":9007199254741001,' +
  '"total_bytes":9007199254741011,"safe":9007199254740991,"ratio":0.1234567890123456,"ticks":"133485408000000007"}}]}';

function respond(body: string): void {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => new Response(body, { headers: { "content-type": "application/json" } })),
  );
}

type Rows = { rows: Record<string, unknown>[] };

async function loadRow(body = BODY): Promise<GridRow> {
  respond(body);
  const { rows } = await api<Rows>("/api/x");
  return artifactsCollection.mapRow(rows[0] ?? {}, 0, {
    ref: { id: "artifacts", kind: "windows-filesystem" },
  });
}

const csvOf = (row: GridRow, column: ColumnSpec) =>
  buildSelectionCsv([row], [column], null).split("\r\n")[1]?.split(",")[2];

describe("integers above 2^53 keep every digit", () => {
  beforeEach(() => resetAppStore({ timezone: "Asia/Seoul" }));
  afterEach(() => vi.unstubAllGlobals());

  it("an answer read and written again is the same JSON", async () => {
    respond(BODY);
    const payload = await api<Rows>("/api/x");
    expect(JSON.stringify(payload)).toBe(BODY.replace(", 9007199254740999", ",9007199254740999"));
    const details = payload.rows[0]?.details as Record<string, unknown>;
    expect(String(details.usn)).toBe("9007199254740993");
    expect(details.safe).toBe(9007199254740991);
    expect(details.ratio).toBe(0.1234567890123456);
    expect(details.note).toBe('id: 9007199254740993, "n":9007199254740993, \\');
  });

  it("a request carries the digits it was given", async () => {
    respond(BODY);
    const { rows } = await api<Rows>("/api/x");
    await api("/api/y", { method: "POST", body: JSON.stringify(rows[0]) });
    const calls = vi.mocked(fetch).mock.calls as unknown as [string, RequestInit][];
    expect(calls[1]?.[1].body).toContain('"record_number":1688849860263937001');
  });

  it("list cells, their filters and the CSV show the digits", async () => {
    const row = await loadRow();
    const added = promotedColumn("record_number");
    expect(displayText(added, row)).toBe("1688849860263937001");
    expect(csvOf(row, added)).toBe("1688849860263937001");
    const usn = kindColumn({ header: "USN", keys: ["usn"], number: true });
    expect(displayText(usn, row)).toBe("9007199254740993");
    expect(csvOf(row, usn)).toBe("9007199254740993");
    const bytes = kindColumn({ header: "크기", keys: ["total_bytes"], bytes: true });
    expect(displayText(bytes, row)).toMatch(/TB$/);
    expect(csvOf(row, bytes)).toMatch(/\(9007199254741011 B\)$/);
    const catalog = (format: string, key: string) => catalogColumn({ key, label: key, format });
    expect(displayText(catalog("number", "usn"), row)).toBe("9007199254740993");
    expect(displayText(catalog("hex", "usn"), row)).toBe("0x20000000000001");
    expect(csvOf(row, catalog("bytes", "total_bytes"))).toMatch(/\(9007199254741011 B\)$/);
    const chat = catalog("text", "chat_id");
    expect(displayText(chat, row)).toBe("-9223372036854775807");
    expect(chat.tooltip?.(row)).toContain("(이름 미해석)");
    expect(csvOf(row, chat)).toBe("-9223372036854775807");
    expect(matchesFilter(row, "1688849860263937001")).toBe(true);
    const filter = (op: ":" | ">" | "<", value: string) =>
      matchesColumnFilter(usn, row, { col: usn.id, op, value });
    expect(filter(":", "9007199254740993")).toBe(true);
    expect([filter(">", "9007199254740993"), filter(">", "9007199254740994")]).toEqual([true, false]);
    expect([filter("<", "9007199254740993"), filter("<", "9007199254740992")]).toEqual([true, false]);
  });

  it("columns sort by the exact number", async () => {
    respond("[9007199254740995,9007199254740993,12,9007199254740994,-9007199254740995]");
    const values = await api<(number | bigint)[]>("/api/x");
    expect([...values].sort(compareValues).map(String)).toEqual([
      "-9007199254740995",
      "12",
      "9007199254740993",
      "9007199254740994",
      "9007199254740995",
    ]);
  });

  it("a file size and an offset beyond 2^53 stay in the list and the CSV", async () => {
    respond(
      '{"rows":[{"path":"C:/a","size":9007199254740993,"recovery":{"source_offset":9007199254740995}}]}',
    );
    const { rows } = await api<Rows>("/api/x");
    const row = filesCollection.mapRow(rows[0] ?? {}, 0, { ref: { id: "files" } });
    const size = filesCollection.columns.find((column) => column.id === "size") as ColumnSpec;
    expect(displayText(size, row)).toMatch(/TB$/);
    expect(csvOf(row, size)).toMatch(/\(9007199254740993 B\)$/);
    expect(String(evidenceInfo(row).offset)).toBe("9007199254740995");
    expect(buildSelectionCsv([row], [], null)).toContain("오프셋 9007199254740995 (0x20000000000003)");
    const offset = ANALYSIS_COLUMNS.carve?.find((column) => column.keys[0] === "offset");
    respond("[9007199254740995]");
    const [value] = await api<unknown[]>("/api/x");
    expect(offset?.display?.(value, {})).toBe("0x20000000000003");
  });

  it("viewer values, nested values and copies show the digits", async () => {
    const row = await loadRow();
    const details = row.fields.details as Record<string, unknown>;
    expect(makeRecordField("usn", details.usn).full).toBe("9007199254740993");
    expect(makeRecordField("parent", details.parent).full).toBe(
      '{"ref":18446744073709551615,"list":[9007199254740995,7]}',
    );
    expect(makeRecordField("cursor", details.cursor).full).toBe("9007199254740997, 9007199254740999");
    expect(numberLabel(details.usn)).toBe("9,007,199,254,740,993");
    expect(bytesLabel(details.total_bytes)).toContain("9,007,199,254,741,011바이트");
    expect(hexLabel(details.usn)).toBe("0x20000000000001 (9,007,199,254,740,993)");
    expect(hexLabel("0x0005000000001235f")).toBe("0x5000000001235F (22,517,998,136,927,071)");
    expect(hexLabel("0x20000000000001")).toBe("0x20000000000001 (9,007,199,254,740,993)");
    const withFunction = cloneable({ details, run: () => 0 });
    expect(JSON.stringify(withFunction.details)).toBe(JSON.stringify(details));
    const entry = { key: "usn", label: "USN", raw: details.usn, aliases: [], fromDetails: true };
    render(<EntryValue entry={{ ...entry, format: "hex" }} fields={details} runId="run-1" />);
    expect(screen.getByText("0x20000000000001 (9,007,199,254,740,993)")).toBeTruthy();
  });

  it("a record names its own SQLite row", async () => {
    const row = await loadRow(
      '{"rows":[{"details":{"source_table":"messages","source_rowid":9007199254740993,"source_row_id":9007199254740993}}]}',
    );
    expect(JSON.stringify(row.fields.highlight)).toBe('{"table":"messages","rowid":9007199254740993}');
    const target = { runId: "run-1", sourcePath: "C:/a.db", ref: row.ref };
    expect(recordHeadModel(row, null, target, "utc", true).locator.join(" ")).toContain(
      "행 id 9007199254740993",
    );
  });

  it("message ids, chats and the report draft show the digits", async () => {
    respond(
      '{"rows":[{"artifact_type":"messenger-message","details":{"service":"telegram","message_id":9007199254740993,' +
        '"conversation_id":9007199254740995,"sender":9007199254740997,"message_text":"안녕","record_id":9007199254740999}}]}',
    );
    const { rows } = await api<Rows>("/api/x");
    const row = artifactsCollection.mapRow(rows[0] ?? {}, 0, { ref: { id: "artifacts", kind: "messenger" } });
    const fields = row.fields.details as Record<string, unknown>;
    render(<MobileMessagePanel fields={fields} partial={false} />);
    expect(screen.getByText("9007199254740993")).toBeTruthy();
    expect(screen.getByText("9007199254740997")).toBeTruthy();
    const message = chatMessageFromRow(row);
    expect([message.conversationId, message.sender]).toEqual(["9007199254740995", "9007199254740997"]);
    expect(draftRow(row, "run-1").location).toContain("레코드: 9007199254740999");
    expect(draftRow(row, "run-1").location).toContain("메시지 ID: 9007199254740993");
  });
});
