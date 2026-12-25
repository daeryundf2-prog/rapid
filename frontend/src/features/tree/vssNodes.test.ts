/**
 * 볼륨 쉐도 복사본(VSS) 발견이 화면까지 이어지는지: 파일시스템 도메인의 트리 노드, 카탈로그 계열,
 * 뷰어 시트. 수집만 하고 화면에 나오지 않는 것을 막기 위한 고정이다.
 */
import { describe, expect, it } from "vitest";
import { TIMESTAMP_KIND_LABELS } from "../../utils/timeKinds";
import { FALLBACK_CATALOG } from "../flags/fallbackCatalog";
import { sheetForType } from "../viewer/fieldSheets";
import { DOMAINS, flattenDomainNodes } from "./domains";
import type { DomainNodeDef } from "./domains/targets";

const VSS_TYPES = ["vss-shadow-copy", "vss-store-catalog", "vss-file"] as const;

function nodesFor(type: string): Array<DomainNodeDef & { domain: string }> {
  return DOMAINS.flatMap((domain) =>
    flattenDomainNodes(domain.nodes)
      .map((node) => ({ ...node, domain: domain.id }))
      .filter(
        (node) =>
          node.target.collection === "artifacts" &&
          node.target.kind === "windows-filesystem" &&
          node.target.types?.includes(type),
      ),
  );
}

describe("VSS 발견 화면 연결", () => {
  for (const type of VSS_TYPES) {
    it(`${type} has one 파일시스템 tree node`, () => {
      const nodes = nodesFor(type);
      expect(nodes.map((node) => `${node.domain}/${node.id}`)).toHaveLength(1);
      expect(nodes[0]?.domain).toBe("filesystem");
      expect(nodes[0]?.nonEvidence).toBeFalsy();
      expect(nodes[0]?.note).toBeTruthy();
    });

    it(`${type} has a catalogue family with ≤10 Korean core columns`, () => {
      const family = FALLBACK_CATALOG.families.find((item) => item.types.includes(type));
      expect(family?.id, type).toBe(type);
      expect(family?.label).toMatch(/[가-힣]/);
      expect(family?.core_columns.length).toBeGreaterThan(0);
      expect(family?.core_columns.length).toBeLessThanOrEqual(10);
      for (const column of family?.core_columns ?? []) {
        expect(column.label, column.key).toMatch(/[가-힣]/);
      }
    });

    it(`${type} has a viewer field sheet`, () => {
      const sheet = sheetForType(type, "windows-filesystem");
      expect(sheet?.id).toBe(type);
      expect(sheet?.label).toMatch(/[가-힣]/);
    });
  }

  it("쉐도 복사본 생성 시각 열은 알려진 시간 종류를 쓴다", () => {
    const family = FALLBACK_CATALOG.families.find((item) => item.id === "vss-shadow-copy");
    const column = family?.core_columns.find((item) => item.key === "shadow_copy_created_at");
    expect(column?.format).toBe("time");
    expect(column?.ts_kind).toBe("created");
    expect(TIMESTAMP_KIND_LABELS[column?.ts_kind ?? ""]).toBe("생성");
  });

  it("빈 값의 사유를 읽을 수 있는 열이 계열에 들어 있다", () => {
    const copy = FALLBACK_CATALOG.families.find((item) => item.id === "vss-shadow-copy");
    // 계열이 없으면 여기서 멈춘다 — `!` 로 눌러 두면 계열이 사라져도 "열이 없다" 로만 깨져
    // 진짜 원인(계열 자체가 빠짐)이 안 보인다.
    if (!copy) throw new Error("vss-shadow-copy 계열이 카탈로그에 없다");
    const keys = [...copy.core_columns, ...(copy.aux_columns ?? [])].map((item) => item.key);
    expect(keys).toContain("creation_time_status");
    expect(keys).toContain("store_information_status");
    expect(keys).toContain("block_remap_status");
    const catalog = FALLBACK_CATALOG.families.find((item) => item.id === "vss-store-catalog");
    if (!catalog) throw new Error("vss-store-catalog 계열이 카탈로그에 없다");
    const catalogKeys = [...catalog.core_columns, ...(catalog.aux_columns ?? [])].map((item) => item.key);
    expect(catalogKeys).toContain("catalog_parse_status");
    expect(catalogKeys).toContain("scan_truncated");
    expect(catalogKeys).toContain("scan_truncated_reason");
  });
});
