import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import type { EvidenceSource } from "../../api/dashboard";
import { EvidenceCard } from "./cards";

afterEach(() => {
  cleanup();
});

function source(overrides: Partial<EvidenceSource> = {}): EvidenceSource {
  return {
    path: "D:/ev/case1.E01",
    name: "case1.E01",
    kind: "image",
    image_output: "e01",
    size_bytes: 1024 ** 3,
    partitions: [],
    selected_partition: null,
    partition_gap_lines: [],
    ...overrides,
  };
}

describe("EvidenceCard partition-gap lines", () => {
  // WHY: unpartitioned sectors can hold evidence bytes a partition-only view never reads.
  it("shows each range's line, with its size and whether it holds data", () => {
    render(
      <EvidenceCard
        source={source({
          partition_gap_lines: [
            "파티션 밖 영역 섹터 34–2047 (1007.0 KB): 빈 영역: 데이터 없음",
            "파티션 밖 영역 섹터 4062–4095 (17.0 KB): 데이터 있음: 0 아닌 섹터 3개",
          ],
        })}
        counts={undefined}
        onOpenFiles={() => {}}
        onProcess={() => {}}
      />,
    );
    const list = screen.getByRole("list", { name: "파티션 밖 영역" });
    expect(list).toBeTruthy();
    expect(screen.getByText("파티션 밖 영역 섹터 34–2047 (1007.0 KB): 빈 영역: 데이터 없음")).toBeTruthy();
    expect(
      screen.getByText("파티션 밖 영역 섹터 4062–4095 (17.0 KB): 데이터 있음: 0 아닌 섹터 3개"),
    ).toBeTruthy();
  });

  it("renders nothing for the check when there are no out-of-partition ranges", () => {
    render(
      <EvidenceCard
        source={source({ partition_gap_lines: [] })}
        counts={undefined}
        onOpenFiles={() => {}}
        onProcess={() => {}}
      />,
    );
    expect(screen.queryByRole("list", { name: "파티션 밖 영역" })).toBeNull();
  });
});
