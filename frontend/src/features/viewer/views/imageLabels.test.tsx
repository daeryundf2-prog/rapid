// 메이린 adversarial review of the image viewer (2026-11-29): each reading below was misleading.
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { GridRow } from "../../../contracts/collection";
import { installFetch, preview } from "../testSupport";
import { ImageView } from "./ImageView";
import { classificationText, ocrEmptyNote, similarityLabel } from "./imageLabels";
import { MetaView } from "./MetaView";

beforeEach(() => {
  URL.createObjectURL = vi.fn(() => "blob:mock");
  URL.revokeObjectURL = vi.fn();
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

/** The parser's hints for a 64×64 PNG with no OCR run (run 92f3b6707ae2 shape). */
const HINTS = {
  decoded: true,
  width: 64,
  height: 64,
  perceptual_hash: "0f0f0f0f0f0f0f0f",
  similarity_bucket: "0f0f0f0f",
  visual_classification: {
    label: "photo-or-image-candidate",
    confidence: 0.45,
    method: "dimension-channel-rule",
  },
  ocr_plan: { status: "queued-not-run" },
};

function showImage(image: Record<string, unknown>) {
  installFetch({
    "source-file": () => new Response("png", { headers: { "content-type": "image/png" } }),
    "source-image-gallery": () => ({
      offset: 0,
      limit: 12,
      returned: 0,
      total: 0,
      has_next: false,
      items: [],
    }),
    "ocr-failures": () => ({ items: [] }),
    analyses: () => ({ analyses: [] }),
  });
  render(
    <ImageView
      runId="run-1"
      preview={preview({
        path: "C:/e/blue.png",
        name: "blue.png",
        extension: ".png",
        preview_type: "image",
        image,
      })}
      onOpenPath={() => undefined}
      onOpenOriginal={() => undefined}
    />,
  );
}

describe("② OCR queued but never run", () => {
  it("reads 미실행, not 'no OCR text'", () => {
    showImage(HINTS);
    const note = screen.getByTestId("ocr-none").textContent ?? "";
    expect(note).toContain("OCR 미실행");
    expect(note).toContain("텍스트가 없다는 뜻이 아닙니다");
  });

  it("keeps the sidecar note for any other plan state", () => {
    expect(ocrEmptyNote("sidecar-imported", undefined)).toBeNull();
    showImage({ ...HINTS, ocr_plan: {} });
    expect(screen.getByTestId("ocr-none").textContent).toBe("이 이미지 옆에 OCR 사이드카가 없습니다.");
  });

  it("says OCR ran and found nothing once a batch stored an empty result (#117 review P1-a)", () => {
    // The plan stays queued-not-run (parse time); the stored batch row is what happened since.
    showImage({ ...HINTS, ocr_sidecar: { text: "", source: "analysis", analysis_id: "abcdef1234567" } });
    const note = screen.getByTestId("ocr-none").textContent ?? "";
    expect(note).toBe("OCR 실행됨 — 텍스트를 찾지 못했습니다 (분석 abcdef12).");
    expect(note).not.toContain("미실행");
  });
});

describe("③ a 0.45 rule guess is not a definite 사진", () => {
  it("shows the confidence and 추정 below the threshold", () => {
    expect(classificationText(HINTS.visual_classification)).toBe(
      "사진·일반 이미지 추정 (신뢰도 0.45, 크기·채널 규칙)",
    );
    showImage(HINTS);
    expect(document.querySelector("figcaption")?.textContent).toContain(
      "분류 사진·일반 이미지 추정 (신뢰도 0.45, 크기·채널 규칙)",
    );
  });

  it("drops 추정 only at or above the threshold", () => {
    expect(classificationText({ label: "screenshot-candidate", confidence: 0.9 })).toBe(
      "스크린샷 (신뢰도 0.90)",
    );
    expect(classificationText({ label: "document-scan-candidate" })).toBe("문서 스캔 추정 (신뢰도 없음)");
    expect(classificationText(undefined)).toBeNull();
  });
});

describe("④ an equal pHash is not a duplicate", () => {
  it("labels the bucket and each pHash match as 검증 필요 unless colours or file hashes agree", () => {
    showImage(HINTS);
    expect(document.querySelector("figcaption")?.textContent).toContain(
      "유사 묶음 0f0f0f0f(pHash만 — 검증 필요)",
    );
    expect(similarityLabel("phash-color-differs", false)).toBe("유사(검증 필요) — 색 분포 다름");
    expect(similarityLabel("phash-only", false)).toBe("유사(검증 필요)");
    expect(similarityLabel(undefined, false)).toBe("유사(검증 필요)");
    // #117 review P3-b: the 2×2 check cannot tell two pages of one template apart.
    expect(similarityLabel("phash-and-color", false)).toBe("유사(pHash·색 분포 일치 — 검증 필요)");
    expect(similarityLabel("phash-only", true)).toBe("같은 해시(동일 내용)");
  });
});

describe("⑤ the file-system time names its kind and zone", () => {
  it("shows source_file_mtime as 수정 time with the zone, not the raw UTC text", () => {
    const row: GridRow = {
      rowKey: "artifacts:media-image:/artifacts/0",
      ref: { collection: "artifacts", kind: "media-image", locator: "/artifacts/0" },
      title: "blue.png",
      sourcePath: "C:/e/blue.png",
      timestamp: null,
      artifactType: "media-image",
      provider: null,
      sha256: null,
      reviewStatus: null,
      tags: [],
      fields: { details: { entry_name: "blue.png", source_file_mtime: "2026-11-29T03:17:41.781792+00:00" } },
    };
    render(
      <MetaView
        target={{ ref: row.ref, runId: "r1", sourcePath: "C:/e/blue.png" }}
        preview={null}
        metadata={null}
        metadataError={null}
        hashBusy={false}
        row={row}
        sessionMarks={[]}
        onComputeHash={() => {}}
        onOpenHex={() => undefined}
      />,
    );
    const text = document.body.textContent ?? "";
    // #117 review P3-a: a run usually reads the evidence in place, so not "사본".
    expect(text).toContain(
      "파일 수정 시각(파일 시스템 mtime, 분석한 파일 기준 — 사본이면 복사 시각일 수 있음)",
    );
    expect(text).not.toContain("취득 사본 수정 시각");
    expect(text).not.toContain("2026-11-29T03:17:41.781792+00:00");
    const time = document.querySelector('.meta-time[data-iso^="2026-11-29T03:17:41"]');
    expect(time?.textContent).toMatch(/UTC/);
  });
});
