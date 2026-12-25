import { cleanup, render } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { GridRow } from "../../contracts/collection";
import { useAppStore } from "../../state/store";
import { COLLECTIONS } from "../grid/columns";
import { buildCitation } from "./citation";
import { layoutFields, recordLayout } from "./fieldSheets";
import { recordPivots, UNZONED_TIME_REASON } from "./pivots";
import { recordHeadModel } from "./recordHeadModel";
import { EntryValue } from "./views/meta/EntryValue";

const KST = "Asia/Seoul";
const WALL = "2026-01-05T09:30:00";
const AS_WRITTEN = "2026-01-05 09:30:00 (현지 시각·시간대 미확정)";

const mail = (type: string, details: Record<string, unknown>): GridRow =>
  COLLECTIONS.artifacts.mapRow({ artifact_type: type, path: "C:/e/a.eml", details }, 0, {
    ref: { id: "artifacts", kind: "email" },
  });

function texts(row: GridRow) {
  const target = { ref: row.ref, runId: "r1", sourcePath: row.sourcePath ?? "" };
  const fields = layoutFields(row);
  const sheet = recordLayout(row).core.map((entry) => {
    const { container } = render(
      <EntryValue entry={entry} fields={fields} artifactType={row.artifactType} runId="r1" />,
    );
    return [entry.label, container.textContent];
  });
  return {
    citation: buildCitation(target, null, row, KST),
    head: recordHeadModel(row, null, target, KST).time?.text,
    sheet: Object.fromEntries(sheet),
    window: recordPivots(row, "r1", KST).find((pivot) => pivot.id === "timeline-window"),
  };
}

beforeEach(() => useAppStore.setState({ timezone: KST }));
afterEach(cleanup);

describe("a mail time without a zone", () => {
  it.each([
    ["mail file, no label", "email-message", { sent_at: WALL }],
    ["mail file, labelled", "email-message", { sent_at: WALL, sent_at_timezone: "local-unknown" }],
    ["cloud export, no label", "cloud-mail", { timestamp: WALL }],
    ["cloud export, labelled", "cloud-mail", { timestamp: WALL, timestamp_timezone: "local-unknown" }],
  ])("%s: no view of the record reads it as UTC", (_name, type, details) => {
    const shown = texts(mail(type, details));
    expect(shown.citation).toContain(AS_WRITTEN);
    expect(shown.citation).not.toContain("UTC");
    expect(shown.head).toBe(AS_WRITTEN);
    expect(shown.sheet.시간대).toBe("현지 시각(시간대 미상)");
    if (type === "cloud-mail") expect(shown.sheet["내보내기에 적힌 시각"]).toContain(AS_WRITTEN);
    expect(shown.window).toMatchObject({ reason: UNZONED_TIME_REASON });
  });

  it("a mail time with an offset is still converted", () => {
    const shown = texts(mail("email-message", { sent_at: "2026-01-05T00:30:00+00:00" }));
    expect(shown.citation).toContain("2026-01-05 09:30:00 (KST+09:00) · UTC 00:30:00");
    expect(shown.sheet.시간대).toBeUndefined();
    expect(shown.window).toHaveProperty("route");
  });

  it("a search hit on the mail reads the same", () => {
    const hit = COLLECTIONS.search.mapRow(
      {
        source: "artifacts",
        kind: "email",
        pointer: "/artifacts/0",
        path: "C:/e/a.eml",
        timestamp: WALL,
        metadata: { artifact_type: "email-message", details: { sent_at: WALL } },
      },
      0,
      { ref: { id: "search" } },
    );
    expect(buildCitation({ ref: hit.ref, runId: "r1", sourcePath: "C:/e/a.eml" }, null, hit, KST)).toContain(
      AS_WRITTEN,
    );
  });
});
