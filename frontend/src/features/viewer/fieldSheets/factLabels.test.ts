/** A field label names one fact: another fact is never shown under it when the first is absent. */
import { expect, it } from "vitest";
import type { GridRow } from "../../../contracts/collection";
import { makeRow } from "../../grid/columns/common";
import { numberLabel, recycleBodyLabel } from "../fieldFormat";
import { recordLayout } from "./recordLayout";

function shownAs(kind: string, type: string, details: Record<string, unknown>, label: string) {
  const row: GridRow = {
    ...makeRow({ collection: "artifacts", kind, locator: "/artifacts/1" }, { title: "t" }, { details }),
    artifactType: type,
  };
  return recordLayout(row).core.find((entry) => entry.label === label)?.raw;
}

it("an outgoing message does not name the person who received it as the sender", () => {
  const sent = { direction: "outgoing", sender: "", recipient: "+8210", counterpart: "+8210" };
  const shown = (label: string) => shownAs("windows-phone-link", "phone-link-message", sent, label);
  expect(shown("보낸 사람")).toBeUndefined();
  expect(shown("받는 사람")).toBe("+8210");
  expect(shown("상대")).toBe("+8210");
});

it("a stored NT hash is not hidden behind an absent LM hash", () => {
  const account = { user_name: "alice", lm_hash_present: false, nt_hash_present: true };
  const shown = (label: string) => shownAs("windows-os-account", "windows-sam-account", account, label);
  expect(shown("LM 해시 저장됨")).toBe(false);
  expect(shown("NT 해시 저장됨")).toBe(true);
});

it.each([
  ["windows-registry", "windows-installed-program", "uninstall_string", "MsiExec.exe /X{1}", "설치 위치"],
  ["windows-registry", "windows-network-interface", "subnet_mask", "255.255.255.0", "IP 주소"],
  ["windows-os-account", "windows-sam-account", "home_directory", "H:/", "프로필 경로"],
  ["recent-files", "recent-shortcut", "common_path_suffix", "notes.txt", "네트워크 공유"],
])("%s %s: %s is not shown as another fact", (kind, type, key, value, label) => {
  expect(shownAs(kind, type, { [key]: value }, label)).toBeUndefined();
});

it("a recycled file that may have been overwritten is not shown as its content", () => {
  const status = { recycle_id: "AB12CD.jpg", recycle_body_status: "possibly-reused" };
  const shown = shownAs("windows-filesystem", "recycle-bin-entry", status, "본문 상태");
  expect(recycleBodyLabel(shown)).toContain("덮였을 가능성");
  expect(recycleBodyLabel("a-newer-status")).toBe("a-newer-status");
});

it("a number keeps every digit the record has (GPS coordinates)", () => {
  expect(numberLabel(37.566535)).toBe("37.566535");
  expect(numberLabel(1234567)).toBe("1,234,567");
});
