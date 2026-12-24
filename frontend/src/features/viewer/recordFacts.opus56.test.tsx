import { cleanup, render } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import type { GridRow } from "../../contracts/collection";
import { DEVICES_DOMAIN } from "../tree/domains/devices";
import { recordCitationParts } from "./citation";
import { recordLayout, sheetForType } from "./fieldSheets";
import { recordPivots } from "./pivots";
import { MetaView } from "./views/MetaView";

afterEach(cleanup);

const artifact = (artifactType: string, details: Record<string, unknown>): GridRow => ({
  rowKey: "artifacts:k:/artifacts/1",
  ref: { collection: "artifacts", kind: "k", locator: "/artifacts/1" },
  title: "t",
  sourcePath: "C:/e/source.bin",
  timestamp: typeof details.timestamp === "string" ? details.timestamp : null,
  artifactType,
  provider: null,
  sha256: null,
  reviewStatus: null,
  tags: [],
  fields: { details },
});
const core = (row: GridRow, label: string) => recordLayout(row).core.find((entry) => entry.label === label);

it("a SetupAPI install time keeps its wall clock in the record, the citation and the pivots", () => {
  const row = artifact("usb-setupapi-device", {
    first_install_at: "2026-10-05T14:00:00",
    timestamp: "2026-10-05T14:00:00",
    serial_number: "S1",
  });
  render(
    <MetaView
      target={{ ref: row.ref, runId: "r1", sourcePath: row.sourcePath }}
      preview={null}
      metadata={null}
      metadataError={null}
      hashBusy={false}
      row={row}
      sessionMarks={[]}
      onComputeHash={() => {}}
      onOpenHex={() => {}}
    />,
  );
  const shown = document.querySelector('[aria-label="출처"]')?.parentElement?.textContent ?? "";
  expect(shown).toContain("2026-10-05 14:00:00 (현지 시각·시간대 미확정)");
  expect(shown).not.toContain("23:00:00");
  expect(shown).not.toContain("UTC 14:00:00");
  expect(recordCitationParts(row, "Asia/Seoul").join("; ")).toContain(
    "2026-10-05 14:00:00 (현지 시각·시간대 미확정)",
  );
  const window = recordPivots(row, "r1", "Asia/Seoul").find((pivot) => pivot.id === "timeline-window");
  expect(window?.route).toBeFalsy();
});

it("a value that only begins like another is not hidden as the same value", () => {
  const cut = artifact("browser-download", { total_bytes: 1000, received_bytes: 100 });
  expect(core(cut, "크기")?.aliases).toEqual([]);
  expect(recordLayout(cut).other.some((entry) => entry.key === "received_bytes")).toBe(true);
  const whole = artifact("browser-download", { total_bytes: 1000, received_bytes: 1000 });
  expect(core(whole, "크기")?.aliases).toEqual(["received_bytes"]);
});

it("installed USB devices of SetupAPI have the USB sheet and a place in the tree", () => {
  expect(sheetForType("usb-setupapi-device")?.id).toBe("usb");
  const node = DEVICES_DOMAIN.nodes.find((entry) => entry.id === "dev-usb");
  expect(node?.typeLabels?.["usb-setupapi-device"]).toBe("설치된 USB 장치");
});
