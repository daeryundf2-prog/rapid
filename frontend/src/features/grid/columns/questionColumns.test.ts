// WHY: 기본 열은 분석관 질문의 증거 값(GPS 좌표·실행 사용자·실행 횟수)을 보이고, 원시값·영문 ID 는 열 선택에 남긴다.
import { afterEach, describe, expect, it } from "vitest";
import { artifactTypeLabel } from "../../filters/typeLabels";
import { type FamilyCatalog, normalizeCatalog, setCatalog } from "../../flags/catalog";
import fallbackJson from "../../flags/families.fallback.json";
import type { ColumnSpec } from "../types";
import { artifactColumnsForKind, artifactColumnTypes, resolveArtifactFamily } from "./artifacts";

const BUNDLED = normalizeCatalog(fallbackJson) as FamilyCatalog;

afterEach(() => setCatalog(null));

const headers = (columns: ColumnSpec[], shown: boolean) =>
  columns.filter((c) => c.presets.includes("analysis") === shown).map((c) => c.header);

describe("기본 열 정리 (질문에 필요한 값은 기본, 원시값은 열 선택)", () => {
  it("사진: GPS 위도·경도가 기본 열", () => {
    setCatalog(BUNDLED, "server");
    const columns = artifactColumnsForKind("media-image");
    expect(headers(columns, true)).toEqual(
      expect.arrayContaining(["위도", "경도", "제조사", "모델", "편집 SW"]),
    );
    expect(headers(columns, false)).not.toContain("위도");
  });

  it("GPS 특이사항 목록(종류 없음, 규칙 하나)은 그 규칙 계열(사진)의 열을 쓴다", () => {
    setCatalog(BUNDLED, "server");
    const types = artifactColumnTypes(undefined, [], ["media.gps_present"]);
    expect(resolveArtifactFamily(undefined, types)?.id).toBe("media-image");
    expect(headers(artifactColumnsForKind(undefined, types), true)).toEqual(
      expect.arrayContaining(["위도", "경도"]),
    );
    // WHY: 종류·유형이 정해졌거나 규칙이 둘 이상이면 증거 행·필터를 바꾸지 않고 그대로 둔다.
    expect(artifactColumnTypes("browser", [], ["media.gps_present"])).toEqual([]);
    expect(artifactColumnTypes(undefined, ["browser-download"], ["media.gps_present"])).toEqual([
      "browser-download",
    ]);
    expect(artifactColumnTypes(undefined, [], ["media.gps_present", "usb.new_device"])).toEqual([]);
    expect(artifactColumnTypes(undefined, undefined, ["no.such_rule"])).toBeUndefined();
  });

  it("브라우저 방문 기록: 직접 입력 수·숨김·WebKit 원문은 열 선택", () => {
    setCatalog(BUNDLED, "server");
    const columns = artifactColumnsForKind("browser");
    expect(headers(columns, true)).toEqual(
      expect.arrayContaining(["주소 (URL)", "제목", "방문 수", "도메인"]),
    );
    for (const raw of ["직접 입력 수", "숨김", "마지막 방문(원문 WebKit)", "파서"]) {
      expect(headers(columns, true), raw).not.toContain(raw);
      expect(headers(columns, false), raw).toContain(raw);
    }
  });

  it("실행 흔적: 사용자·실행 횟수가 기본 열, 장치 경로는 열 선택, UserAssist 유형은 한국어", () => {
    setCatalog(BUNDLED, "server");
    const columns = artifactColumnsForKind("windows-execution");
    expect(headers(columns, true)).toEqual(expect.arrayContaining(["실행 파일 경로", "사용자", "실행 횟수"]));
    expect(headers(columns, true)).not.toContain("장치 경로");
    expect(headers(columns, false)).toContain("장치 경로");
    expect(artifactTypeLabel("userassist-entry")).toBe("UserAssist 실행 기록");
  });
});
