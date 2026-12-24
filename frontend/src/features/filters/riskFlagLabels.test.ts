import { describe, expect, it } from "vitest";
import { riskFlagLabel, riskFlagsText } from "./riskFlagLabels";

describe("riskFlagLabel", () => {
  // 실제 사건 수집(아티팩트 255,422건)에서 나온 위험 표시들. 전부 영어 기계 코드로
  // 화면에 찍히고 있었다.
  const REAL_RUN_FLAGS = [
    "etl-trace-file",
    "wifi-profile",
    "wifi-enterprise-profile",
    "wifi-credential-material-present-redacted",
    "explorer-cache-entry-candidate",
    "icon-cache-entry-candidate",
    "embedded-media-near-entry",
    "explorer-cache-embedded-media-candidate",
    "icon-cache-media-candidate",
    "etl-family:execution",
    "weak-or-open-wifi-profile",
    "etl-family:network",
    "dirty-hive-sequence",
    "etl-family:usb",
    "hidden-wifi-profile",
    "wifi-personal-or-shared-profile",
  ];

  it("names every risk flag a real case run produced", () => {
    const unnamed = REAL_RUN_FLAGS.filter((flag) => !/[가-힣]/.test(riskFlagLabel(flag) ?? ""));
    expect(unnamed).toEqual([]);
  });

  it("keeps the value after a prefixed flag", () => {
    expect(riskFlagLabel("etl-family:execution")).toBe("ETL 계열: execution");
    expect(riskFlagLabel("signature-mismatch-class:cross-category")).toBe("불일치 갈래: cross-category");
    expect(riskFlagLabel("deleted-storage-possibly-reused")).toBe("삭제 파일이 덮였을 가능성");
  });

  it("leaves an unknown flag to the caller", () => {
    // 모르는 값을 숨기면 증거가 사라진다: null 은 "원문 그대로 쓰라"는 뜻이다.
    expect(riskFlagLabel("some-flag-we-do-not-know-yet")).toBeNull();
    expect(riskFlagLabel("")).toBeNull();
    expect(riskFlagLabel("   ")).toBeNull();
  });

  it("writes a list and never drops an unknown flag", () => {
    expect(riskFlagsText(["weak-or-open-wifi-profile", "brand-new-flag"])).toBe(
      "약하거나 개방된 무선, brand-new-flag",
    );
  });

  it("drops empty entries from the list", () => {
    // 백엔드가 `"flag" if condition else ""` 로 목록을 만드는 자리가 있어 빈 칩이 생겼다.
    expect(riskFlagsText(["icon-cache-entry-candidate", "", "  "])).toBe("아이콘 캐시 항목 후보");
  });
});
