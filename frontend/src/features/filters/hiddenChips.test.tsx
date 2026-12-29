/**
 * R3 console fix #7: tree-node server filters without a grid column (이벤트 로그 채널 그룹, ntfs-meta
 * 출처 / 사용 중, 카빙 서명 종류 / 복구 방법) show as removable Korean chips; removing one writes the
 * route (the grid refetches from it).
 */
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { ColumnFilter } from "../../contracts/collection";
import { parseHash } from "../../router";
import { useAppStore } from "../../state/store";
import { FilterBar } from "./FilterBar";
import {
  activeChips,
  CHANNEL_GROUP_FILTER_COLUMN,
  EMPTY_FILTERS,
  type FilterState,
  hiddenFilterLabel,
} from "./filterModel";
import { useFilterStore } from "./filterStore";

const HASH = "#/case/r1/analysis/ntfs-meta";

const columns: ColumnFilter[] = [
  { col: CHANNEL_GROUP_FILTER_COLUMN, op: ":", value: "security|firewall" },
  { col: "f:source", op: ":", value: "timestamp-mismatch" },
  { col: "f:in_use", op: ":", value: "false" },
  { col: "f:signature_kind", op: ":", value: "wav,mp3" },
  { col: "f:recovery_method", op: ":", value: "carved" },
  { col: "f:deletion_state", op: ":", value: "unallocated-candidate" },
  // A visible column's own header filter is not a chip (the filter row shows it).
  { col: "d:reason", op: ":", value: "생성" },
];

beforeEach(() => {
  window.location.hash = HASH;
  useAppStore.setState({ route: parseHash(HASH) });
  useFilterStore.setState({ filters: EMPTY_FILTERS, report: null });
});
afterEach(() => {
  cleanup();
  window.location.hash = "";
});

describe("hidden server filter chips", () => {
  it("label every hidden filter in Korean", () => {
    const filters: FilterState = { ...EMPTY_FILTERS, columns };
    expect(activeChips(filters, (s) => s).map((chip) => chip.label)).toEqual([
      "채널 보안, 방화벽(이벤트 채널)",
      "출처 타임스탬프 불일치",
      "삭제된 레코드",
      "서명 종류 WAV 오디오, MP3 오디오",
      "복구 방법 카빙",
      "찾은 곳 미할당 영역",
    ]);
    // The run's /tree labels win over the bundled ones.
    expect(
      hiddenFilterLabel(columns[0] as ColumnFilter, { channelGroupLabels: { security: "보안 로그" } }),
    ).toBe("채널 보안 로그, 방화벽(이벤트 채널)");
    expect(hiddenFilterLabel({ col: "f:in_use", op: ":", value: "true" })).toBe("사용 중인 레코드");
    expect(hiddenFilterLabel({ col: "f:source", op: ":", value: "mft,usn" })).toBe("출처 MFT·USN 저널");
    expect(hiddenFilterLabel({ col: "f:source", op: ":", value: "timestamp-mismatch-system" })).toBe(
      "출처 타임스탬프 불일치(운영체제·프로그램 폴더)",
    );
  });

  it("FilterBar shows the chip and removing it rewrites the route", () => {
    act(() =>
      useFilterStore.getState().setFilters({
        ...EMPTY_FILTERS,
        columns: [
          { col: "f:source", op: ":", value: "timestamp-mismatch" },
          { col: "f:in_use", op: ":", value: "true" },
        ],
      }),
    );
    expect(useAppStore.getState().route.cf).toHaveLength(2);
    render(<FilterBar filterRef={{ current: null }} query="" onQuery={() => {}} onReturnToGrid={() => {}} />);
    fireEvent.click(screen.getByRole("button", { name: /사용 중인 레코드 조건 제거/ }));
    expect(useAppStore.getState().route.cf).toEqual([
      { col: "f:source", op: ":", value: "timestamp-mismatch" },
    ]);
    expect(window.location.hash).not.toContain("in_use");
  });
});
