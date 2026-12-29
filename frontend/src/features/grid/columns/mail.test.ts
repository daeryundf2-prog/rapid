import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { GridRow } from "../../../contracts/collection";
import { useAppStore } from "../../../state/store";
import { familyById, setCatalog } from "../../flags/catalog";
import { FALLBACK_CATALOG } from "../../flags/fallbackCatalog";
import { artifactColumnsForKind } from "./artifacts";
import { cellTsKind, readColumn } from "./families";
import { COLLECTIONS } from "./index";
import { addressList, peopleText } from "./mail";

const TYPES = ["email-message"];
const FULL = "이영희 <lee@example.test>, 박민수 <park@example.test>, choi@example.test";

function mail(details: Record<string, unknown>, kind = "email", type = "email-message"): GridRow {
  return COLLECTIONS.artifacts.mapRow(
    { artifact_type: type, path: "D:/a.pst::받은 편지함/0x8064", details, _kind: kind, _index: 0 },
    0,
    { ref: { id: "artifacts", kind } },
  );
}

const column = (header: string, types: readonly string[] = TYPES) => {
  const found = artifactColumnsForKind("email", types).find((c) => c.header === header);
  if (!found) throw new Error(`no column ${header}`);
  return found;
};
const cell = (header: string, row: GridRow) => column(header).format?.(row) ?? column(header).value(row);

beforeEach(() => setCatalog(FALLBACK_CATALOG, "server"));
afterEach(() => {
  setCatalog(null);
  useAppStore.getState().setTimezone(null);
});

describe("메일 목록의 열", () => {
  it.each([
    ["email", TYPES],
    [undefined, ["email-message", "cloud-mail"]],
  ])("shows time, people, subject, attachments and folder (%s)", (kind, types) => {
    const shown = artifactColumnsForKind(kind, types)
      .filter((c) => c.presets.includes("analysis"))
      .map((c) => c.header);
    expect(shown.filter((header) => header !== "특이사항" && header !== "판정")).toEqual([
      "시각",
      "보낸 사람",
      "받는 사람",
      "제목",
      "첨부",
      "폴더",
    ]);
  });

  it("sorts the whole list by sender, subject and one time every mail source writes", () => {
    expect(["시각", "보낸 사람", "제목"].map((header) => column(header).sortKey)).toEqual([
      "timestamp",
      "details.from",
      "details.subject",
    ]);
  });

  it("shortens recipients in the cell only", () => {
    const row = mail({ to: FULL });
    const to = column("받는 사람");
    expect(to.format?.(row)).toBe("이영희 외 2명");
    expect([to.tooltip?.(row), to.value(row), to.exportFormat?.(row)]).toEqual([FULL, FULL, FULL]);
    expect(cell("받는 사람", mail({ to: "이영희 <lee@example.test>" }))).toBe("이영희 <lee@example.test>");
    const copied = mail({ to: "", cc: "park@example.test" });
    expect([cell("받는 사람", copied), to.tooltip?.(copied)]).toEqual([
      "park@example.test",
      "참조(CC): park@example.test",
    ]);
  });

  it("uses the clock selected by the mail reader for both the chip and tooltip", () => {
    const time = familyById("email")?.core_columns[0];
    if (!time) throw new Error("email time");
    const sent = "2024-05-01T01:02:03Z";
    const delivery = "2024-05-01T04:05:06Z";
    for (const [details, value, kind, label] of [
      [
        { sent_at: "", delivery_time: delivery, timestamp: delivery, timestamp_kind: "delivered" },
        delivery,
        "delivered",
        "배달 시각",
      ],
      [{ delivery_time: delivery }, delivery, "delivered", "배달 시각"],
      [{ timestamp: delivery, timestamp_kind: "received" }, delivery, "received", "받은 시각"],
      [
        { timestamp: sent, timestamp_kind: "sent", timestamp_source: "date" },
        sent,
        "sent",
        "내보내기의 날짜 열",
      ],
      [
        { timestamp: delivery, timestamp_kind: "mailbox-item-created" },
        delivery,
        "mailbox-item-created",
        "사서함 항목 생성",
      ],
      [{ timestamp: sent, timestamp_kind: "sent", delivery_time: delivery }, sent, "sent", "보낸 시각"],
    ] as const) {
      const hit = readColumn(details, time);
      expect(hit?.value).toBe(value);
      expect(cellTsKind(time, details, hit?.from ?? "")).toBe(kind);
      expect(column("시각").tooltip?.(mail(details))).toContain(label);
    }
  });

  it("says which time it shows and converts no time without a zone", () => {
    useAppStore.getState().setTimezone("Asia/Seoul");
    const at = "2026-01-05T00:30:00Z";
    const time = column("시각");
    const read = (details: Record<string, unknown>) => {
      const row = mail(details);
      return [time.format?.(row), time.tooltip?.(row)];
    };
    expect(read({ sent_at: at, submit_time: at })).toEqual([
      "2026-01-05 09:30:00 KST",
      "2026-01-05 09:30:00 KST · 보낸 시각(제출)",
    ]);
    expect(read({ sent_at: at, submit_time: "", delivery_time: at })[1]).toContain("배달 시각");
    expect(read({ sent_at: at, date: "Mon, 05 Jan 2026 09:30:00 +0900" })[1]).toContain("Date 헤더");
    expect(read({ sent_at: "2026-01-05T09:30:00" })[0]).toBe("2026-01-05 09:30:00 현지(미확정)");
  });

  it.each([
    ["an output without a zone label", { sent_at: "2026-01-05T09:30:00" }],
    ["an output that names the zone", { date: "2026-01-05T09:30:00", date_timezone: "local-unknown" }],
  ])("keeps a wall clock in the cell, tooltip, filter and CSV of %s", (_name, details) => {
    useAppStore.getState().setTimezone("Asia/Seoul");
    const row = mail(details);
    const time = column("시각");
    expect(time.format?.(row)).toBe("2026-01-05 09:30:00 현지(미확정)");
    expect(time.tooltip?.(row)).toBe("2026-01-05 09:30:00 현지(미확정) · Date 헤더(보낸 쪽이 적은 시각)");
    expect(time.sourceZone?.(row)).toBe("local-unknown");
    expect(time.exportFormat?.(row)).toBe("2026-01-05 09:30:00 (현지 시각·시간대 미확정)");
  });

  it("names a mail without a subject instead of its node id", () => {
    expect(mail({ subject: "" }).title).toBe("제목 없는 메일");
    expect(mail({ subject: "구글 백업" }, "cloud-export", "cloud-mail").title).toBe("구글 백업");
  });
});

describe("주소 목록", () => {
  it("keeps commas of names out of the count", () => {
    expect(addressList('"Kim, Chulsoo" <kim@example.test>, lee@example.test')).toHaveLength(2);
    expect(addressList("Kim, Chulsoo <kim@example.test>, Lee <lee@example.test>")).toHaveLength(2);
    expect(addressList("이영희; 박민수")).toEqual(["이영희", "박민수"]);
    expect(peopleText("<kim@example.test>, lee@example.test")).toBe("kim@example.test 외 1명");
    expect(peopleText("")).toBe("");
  });
});
