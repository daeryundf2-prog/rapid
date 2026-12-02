import { describe, expect, it } from "vitest";
import { DOMAINS, flattenDomainNodes } from "../tree/domains";
import { artifactTypeLabel } from "./typeLabels";

describe("artifactTypeLabel", () => {
  it("names every artifact type a tree node targets (no raw ids in the 유형 column)", () => {
    const types = new Set<string>();
    for (const domain of DOMAINS)
      for (const node of flattenDomainNodes(domain.nodes))
        for (const type of node.target.types ?? []) types.add(type);
    const unnamed = [...types].filter((type) => artifactTypeLabel(type) === null).sort();
    expect(unnamed).toEqual([]);
  });

  // 위 테스트는 node.target.types 에 적힌 유형만 본다. 종류 전체를 받는 노드
  // (a("generic-documents") 처럼 types 가 없는 것)가 끌어오는 유형은 거기 안 들어 있어서,
  // 실제 사건 수집에서 유형 열에 기계 ID 가 그대로 찍히고 있었다.
  it("names the whole-kind types a real case run produced", () => {
    const unnamed = [
      "desktop-ai-app-artifact",
      "ai-service-export-conversation",
      "local-llm-artifact",
      "local-llm-prompt-candidate",
      "wer-report",
      "windows-execution-summary",
      "sticky-note-recovery-candidate",
      "android-apk",
    ].filter((type) => !/[가-힣]/.test(artifactTypeLabel(type) ?? ""));
    expect(unnamed).toEqual([]);
  });
});
