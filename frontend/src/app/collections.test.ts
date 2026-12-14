import { describe, expect, it } from "vitest";
import type { CollectionId } from "../contracts/collection";
import { whereText } from "../shell/ContextHint";
import { COLLECTION_LABEL, COLLECTION_NODES, RUN_MODE_LABEL } from "./collections";

const ALL_COLLECTION_IDS: readonly CollectionId[] = [
  "intake",
  "search",
  "files",
  "docs",
  "artifacts",
  "timeline",
  "indicators",
  "review",
  "outputs",
  "analysis",
  "process",
  "derived",
  "user-activity",
  "installed-programs",
  "registry",
];

describe("COLLECTION_LABEL and RUN_MODE_LABEL (review #39)", () => {
  it("maps every CollectionId including analysis, user-activity, and installed-programs to a non-empty Korean label", () => {
    for (const id of ALL_COLLECTION_IDS) {
      expect(COLLECTION_LABEL[id], `missing label for ${id}`).toBeTruthy();
      expect(typeof COLLECTION_LABEL[id]).toBe("string");
    }
    expect(COLLECTION_LABEL.analysis).toBe("추가 분석");
    expect(COLLECTION_LABEL["user-activity"]).toBe("사용자 행위");
    expect(COLLECTION_LABEL["installed-programs"]).toBe("설치 프로그램");
    expect(whereText("analysis")).toBe("탐색 › 추가 분석");
    expect(whereText("user-activity")).toBe("탐색 › 사용자 행위");
    expect(whereText("installed-programs")).toBe("탐색 › 설치 프로그램");
  });

  it("stays consistent with COLLECTION_NODES labels and supported run modes", () => {
    for (const node of COLLECTION_NODES) {
      expect(COLLECTION_LABEL[node.id]).toBe(node.label);
    }
    expect(Object.keys(RUN_MODE_LABEL).sort()).toEqual(["fraud", "hacking", "recovery", "seizure"]);
  });
});
