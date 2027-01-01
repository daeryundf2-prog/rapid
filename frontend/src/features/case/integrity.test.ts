import { describe, expect, it } from "vitest";
import {
  associationSentence,
  canRehash,
  comparedAlgorithm,
  comparedReference,
  itemSeal,
  itemSealWord,
  referenceLabel,
  runSeal,
  SEAL_META,
  sealMeta,
  sealSentence,
  sealStampText,
  sealState,
  unhashableSentence,
} from "./integrity";
import { caseEvidence as evidence } from "./testUtils";

const SHA = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

describe("evidence hash reference label (E01 embedded vs entered value)", () => {
  it("names the EWF's own embedded hash when no expected value was entered", () => {
    const item = evidence({
      source_type: "e01",
      hash_status: "matched",
      hash_reference: "ewf_embedded",
      hash_compared_algorithm: "md5",
      hashes: { md5: "a".repeat(32) },
    });
    expect(comparedReference(item)).toBe("ewf_embedded");
    expect(referenceLabel(item)).toBe("E01 내장 MD5");
    expect(itemSealWord(item)).toBe("대조 일치 · E01 내장 MD5");
  });

  it("names the examiner's entered value when that is what was compared", () => {
    const item = evidence({
      source_type: "e01",
      hash_status: "matched",
      hash_reference: "user_expected",
      hash_compared_algorithm: "sha256",
      hashes: { sha256: SHA },
    });
    expect(comparedReference(item)).toBe("user_expected");
    expect(referenceLabel(item)).toBe("입력한 기대값");
    expect(itemSealWord(item)).toBe("대조 일치 · 입력한 기대값");
  });

  it("defaults to the entered value for older payloads with no hash_reference", () => {
    const item = evidence({
      hash_status: "matched",
      hash_compared_algorithm: "sha256",
      hashes: { sha256: SHA },
    });
    expect(comparedReference(item)).toBe("user_expected");
    expect(referenceLabel(item)).toBe("입력한 기대값");
  });

  it("stays plain on a mismatch: no reference suffix", () => {
    const item = evidence({ hash_status: "mismatched", hash_reference: "ewf_embedded" });
    expect(itemSealWord(item)).toBe("불일치");
  });

  it("says that a result came from the PC that sent the case, and only while there is one", () => {
    const item = evidence({ hash_status: "matched", hash_from_other_pc: true, hashes: { sha256: SHA } });
    expect(itemSealWord(item)).toBe("대조 일치 (보낸 PC에서) · 입력한 기대값");
    expect(sealMeta(sealState([item]))?.label).toBe("대조 일치 (보낸 PC에서)");
    const placed = { ...item, hash_status: "not-requested" };
    expect(itemSealWord(placed)).toBe("검증 안 함");
    expect(sealMeta(sealState([placed]))?.label).toBe("해시 미검증");
  });

  it("has no reference before a hash finishes", () => {
    expect(comparedReference(evidence({ hash_status: "computed" }))).toBeUndefined();
    expect(referenceLabel(evidence({ hash_status: "computed" }))).toBe("");
  });
});

describe("sealState (F8)", () => {
  it("is 깨짐 when any item mismatched or failed, whatever the others are", () => {
    for (const status of ["mismatched", "failed"]) {
      const seal = sealState([
        evidence({ citation_id: "a", hash_status: "matched", hashes: { sha256: SHA } }),
        evidence({ citation_id: "b", evidence_number: "E-02", hash_status: status }),
      ]);
      expect(seal.kind).toBe("broken");
      expect(seal.pending.map((item) => item.citation_id)).toEqual(["b"]);
      expect(seal.stamp).toBeUndefined();
    }
    // Every file state but a running hash can be checked again (review #101 P2-1, P3-2).
    expect(canRehash(evidence({ hash_status: "mismatched" }))).toBe(true);
    expect(canRehash(evidence({ hash_status: "failed" }))).toBe(true);
    expect(canRehash(evidence({ hash_status: "matched" }))).toBe(true);
    expect(canRehash(evidence({ hash_status: "computed" }))).toBe(true);
    expect(canRehash(evidence({ hash_status: "hashing" }))).toBe(false);
    expect(canRehash(evidence({ size_bytes: null }))).toBe(false);
  });

  it("is 미검증 for not-requested and interrupted items (both re-hashable)", () => {
    for (const status of ["not-requested", "interrupted"]) {
      const seal = sealState([evidence({ hash_status: status })]);
      expect(seal.kind).toBe("unverified");
      expect(seal.rehashable).toHaveLength(1);
      expect(seal.pending).toHaveLength(1);
    }
  });

  it("is 검증 중 while a hash runs and nothing is broken or unverified", () => {
    const seal = sealState([
      evidence({ citation_id: "a", hash_status: "hashing" }),
      evidence({ citation_id: "b", hash_status: "matched", hashes: { sha256: SHA } }),
    ]);
    expect(seal.kind).toBe("hashing");
    expect(seal.pending).toEqual([]);
    expect(seal.rehashable.map((item) => item.citation_id)).toEqual(["b"]);
  });

  it("is 대조 일치 only when every item matched, stamped with the SHA-256 prefix", () => {
    const seal = sealState([
      evidence({ hash_status: "matched", hash_expected: SHA, hashes: { sha256: SHA } }),
    ]);
    expect(seal.kind).toBe("matched");
    expect(seal.stamp).toBe("a1b2c3d4");
    expect(sealSentence(seal)).toBe("증거 무결성: 대조 일치, SHA-256 a1b2c3d4");
  });

  it("keeps 계산만 됨 apart from 대조 일치: one computed item downgrades the seal, no stamp", () => {
    const computed = sealState([evidence({ hash_status: "computed", hashes: { sha256: SHA } })]);
    expect(computed.kind).toBe("computed");
    expect(computed.stamp).toBeUndefined();
    const mixed = sealState([
      evidence({ citation_id: "a", hash_status: "matched", hashes: { sha256: SHA } }),
      evidence({ citation_id: "b", hash_status: "computed", hashes: { sha256: SHA } }),
    ]);
    expect(mixed.kind).toBe("computed");
    expect(SEAL_META.computed.label).not.toBe(SEAL_META.matched.label);
    expect(SEAL_META.computed.label).toContain("대조 없음");
  });

  it("is 해당 없음 only with no evidence at all", () => {
    expect(sealState([]).kind).toBe("na");
    expect(sealSentence(sealState([]))).toBe("증거 무결성: 증거 없음");
  });

  it("never claims 대조 일치 over evidence that was never hashed, folders included (review #101 P1-1)", () => {
    const folder = evidence({ citation_id: "d", source_type: "folder", size_bytes: null });
    expect(itemSeal(folder)).toBe("na");
    expect(itemSealWord(folder)).toBe("해당 없음 (폴더)");
    const only = sealState([folder]);
    expect(only.kind).toBe("unverified");
    expect(only.unhashable).toEqual([folder]);
    expect(only.rehashable).toEqual([]);
    expect(unhashableSentence(only)).toContain("폴더 증거 1건은 해시가 없습니다");
    // A folder next to a matched file keeps the seal at 미검증, with no stamp.
    const mixed = sealState([
      folder,
      evidence({ citation_id: "f", hash_status: "matched", hashes: { sha256: SHA } }),
    ]);
    expect(mixed.kind).toBe("unverified");
    expect(mixed.stamp).toBeUndefined();
    expect(sealSentence(mixed)).toContain("폴더 증거 1건 해시 없음");
    expect(sealState([evidence({ hash_status: "not-applicable" })]).kind).toBe("unverified");
  });

  it("speaks for the run's own evidence when the snapshot names it", () => {
    const folder = evidence({ citation_id: "d", size_bytes: null });
    const file = evidence({ citation_id: "f", hash_status: "matched", hashes: { sha256: SHA } });
    expect(runSeal([folder, file], { evidence_citation_id: "d" }).kind).toBe("unverified");
    const own = runSeal([folder, file], { evidence_citation_id: "f" });
    expect(own.kind).toBe("matched");
    expect(own.association).toBe("own");
  });

  it("never borrows the case's checks when the run's citation is unknown (audit 2026-11-29 #1)", () => {
    const file = evidence({
      citation_id: "f",
      hash_status: "matched",
      hash_expected: SHA,
      hashes: { sha256: SHA },
    });
    for (const link of [null, { evidence_citation_id: null }, { evidence_citation_id: "gone" }]) {
      const seal = runSeal([file], link);
      expect(seal.kind).toBe("unverified");
      expect(seal.association).toBe("unresolved");
      expect(seal.items).toEqual([]);
      expect(seal.stampText).toBeUndefined();
      expect(sealSentence(seal)).toBe("증거 무결성: 해시 미검증, 이 처리 작업의 증거를 특정할 수 없음");
      expect(associationSentence(seal)).toContain("특정할 수 없어");
    }
  });

  it("never shows another file's match on a forced link; the registered check stays in the details (#1)", () => {
    const registered = evidence({
      citation_id: "E-2",
      evidence_number: "2",
      hash_status: "matched",
      hash_expected: SHA,
      hashes: { sha256: SHA },
    });
    const seal = runSeal([registered], {
      evidence_citation_id: "E-2",
      snapshot: { forced_link: { run_root: "A.bin", evidence_path: "B.bin", reason: "alternate copy" } },
    });
    expect(seal.kind).toBe("unverified");
    expect(seal.association).toBe("forced");
    expect(seal.stamp).toBeUndefined();
    expect(seal.stampText).toBeUndefined();
    expect(seal.items).toEqual([registered]);
    expect(itemSeal(registered)).toBe("matched");
    expect(sealSentence(seal)).toBe(
      "증거 무결성: 해시 미검증, 강제 연결된 증거 (처리 작업 입력과 경로가 다름)",
    );
    expect(associationSentence(seal)).toContain("처리 작업 입력 A.bin · 등록 증거 B.bin");
    expect(sealSentence(seal)).not.toContain(SHA.slice(0, 8));
  });

  it("labels a match with the algorithm it compared, not SHA-256 (audit 2026-11-29 #9)", () => {
    const md5 = "9d5ed678fe57bcca610140957afab571";
    const sha1 = "ae4f281df5a5d0ff3cad6371f76d5c29b6d953ec";
    const hashes = { md5, sha1, sha256: "df7e70e5021544f4834bbee64a9e3789febc4be81470df629cad6ddb03320a5c" };
    for (const [algorithm, expected, label] of [
      ["md5", md5, "MD5 9d5ed678"],
      ["sha1", sha1, "SHA-1 ae4f281d"],
    ] as const) {
      // The server's record of the compared algorithm, and an older server without it (by length).
      for (const compared of [algorithm, undefined]) {
        const item = evidence({
          hash_status: "matched",
          hash_expected: expected,
          hashes,
          ...(compared ? { hash_compared_algorithm: compared } : {}),
        });
        const seal = sealState([item]);
        expect(comparedAlgorithm(item)).toBe(algorithm);
        expect(seal.stampText).toBe(label);
        expect(sealSentence(seal)).toBe(`증거 무결성: 대조 일치, ${label}`);
        expect(sealSentence(seal)).not.toContain("SHA-256");
      }
    }
    // A hash without an expected value compared nothing: no stamp, no algorithm.
    const computed = evidence({ hash_status: "computed", hashes });
    expect(comparedAlgorithm(computed)).toBeUndefined();
    expect(sealStampText(computed)).toBe("");
  });

  it("dates a match by its oldest check and words it as a past result (review #101 P2-1)", () => {
    const seal = sealState([
      evidence({ citation_id: "a", hash_status: "matched", hash_checked_at: "2026-11-02T01:00:00Z" }),
      evidence({ citation_id: "b", hash_status: "matched", hash_checked_at: "2026-11-01T01:00:00Z" }),
    ]);
    expect(seal.checkedAt).toBe("2026-11-01T01:00:00Z");
    expect(sealState([evidence({ hash_status: "matched" })]).checkedAt).toBeUndefined();
    expect(SEAL_META.matched.description).toContain("마지막 검증 때");
    expect(SEAL_META.matched.description).not.toContain("일치합니다");
  });

  it("never reads an unknown server status as verified", () => {
    expect(sealState([evidence({ hash_status: "something-new" })]).kind).toBe("unverified");
  });

  it("orders items by evidence number and counts each state", () => {
    const seal = sealState([
      evidence({ citation_id: "b", evidence_number: "E-10", hash_status: "matched" }),
      evidence({ citation_id: "a", evidence_number: "E-2", hash_status: "computed" }),
    ]);
    expect(seal.items.map((item) => item.evidence_number)).toEqual(["E-2", "E-10"]);
    expect(seal.counts).toEqual({ broken: 0, unverified: 0, hashing: 0, computed: 1, matched: 1 });
  });
});

describe("sealMeta", () => {
  it("calls the seal broken only for a computed hash that differs", () => {
    const failed = sealState([evidence({ hash_status: "failed" })]);
    expect(failed.kind).toBe("broken");
    expect(sealMeta(failed)?.label).toBe("해시 계산 실패");
    expect(sealSentence(failed)).not.toContain("깨짐");
    const both = sealState([
      evidence({ citation_id: "a", hash_status: "failed" }),
      evidence({ citation_id: "b", hash_status: "mismatched" }),
    ]);
    expect(sealMeta(both)?.label).toBe("무결성 깨짐");
  });
});

it("tells how far a running hash is and how long it still takes, once that is known", () => {
  const word = (percent: number, remaining_seconds: number | null) =>
    itemSealWord(evidence({ hash_status: "hashing", hash_progress: { percent, remaining_seconds } }));
  expect(word(3, null)).toBe("계산 중 3%");
  expect(word(40, 610)).toBe("계산 중 40%, 약 10분 남음");
  expect(word(98, 20)).toBe("계산 중 98%, 1분 안에 끝남");
  expect(itemSealWord(evidence({ hash_status: "hashing" }))).toBe("검증 중");
});
