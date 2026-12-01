import { expect, it } from "vitest";
import type { CaseEvidence } from "../../api/cases";
import * as integrity from "./integrity";

type EvidenceLink = {
  evidence_citation_id: string | null;
  snapshot?: { forced_link: { run_root: string; evidence_path: string; reason: string } };
};
type RunSeal = (items: CaseEvidence[], link: EvidenceLink) => integrity.Seal;
const runSeal = "runSeal" in integrity ? (integrity.runSeal as RunSeal) : undefined;

function* samples() {
  let seed = 126;
  const next = () => {
    seed = (Math.imul(1664525, seed) + 1013904223) >>> 0;
    return seed;
  };
  const digest = (length: number) =>
    Array.from({ length: length / 8 }, () => next().toString(16).padStart(8, "0")).join("");
  for (let i = 0; i < 48; i++) {
    yield { md5: digest(32), sha1: digest(40), sha256: digest(64) };
  }
}

function evidence(
  id: string,
  hashes: Record<"md5" | "sha1" | "sha256", string>,
  expected: string,
): CaseEvidence {
  return {
    citation_id: id,
    case_id: "case",
    evidence_number: id,
    display_name: id,
    source_type: "file",
    path: `/samples/${id}.bin`,
    size_bytes: 4,
    hash_verify: true,
    hash_expected: expected,
    hash_status: "matched",
    hash_status_label: "",
    hash_message: "",
    hashes,
    added_at: null,
    runs: [],
  };
}

it("a SHA-256 match always names the digest of the first evidence number regardless of input order", () => {
  for (const hashes of samples()) {
    const other = { ...hashes, sha256: hashes.sha256.slice(8) + hashes.sha256.slice(0, 8) };
    const a = evidence("E-01", hashes, hashes.sha256);
    const b = evidence("E-02", other, other.sha256);
    for (const items of [
      [a, b],
      [b, a],
    ]) {
      const seal = integrity.sealState(items);
      expect(seal.kind).toBe("matched");
      expect(integrity.sealSentence(seal)).toContain(`SHA-256 ${hashes.sha256.slice(0, 8)}`);
    }
  }
});

it.skipIf(!runSeal)("PR #126 ties a match to the run's own resolved evidence citation", () => {
  if (!runSeal) throw Error("missing runSeal");
  for (const hashes of samples()) {
    const selected = evidence(`own-${hashes.md5}`, hashes, hashes.sha256);
    const other = evidence(`other-${hashes.sha1}`, hashes, hashes.sha256);
    for (const items of [
      [selected, other],
      [other, selected],
    ]) {
      const own = runSeal(items, { evidence_citation_id: selected.citation_id });
      expect(own.kind).toBe("matched");
      expect(own.items).toEqual([selected]);
      for (const link of [
        { evidence_citation_id: null },
        { evidence_citation_id: "missing" },
        {
          evidence_citation_id: selected.citation_id,
          snapshot: {
            forced_link: { run_root: other.path, evidence_path: selected.path, reason: "alternate input" },
          },
        },
      ]) {
        const seal = runSeal(items, link);
        expect(seal.kind).toBe("unverified");
        expect(seal.stamp).toBeUndefined();
        expect(integrity.sealSentence(seal)).not.toContain(hashes.sha256.slice(0, 8));
      }
    }
  }
});

it.skipIf(!("comparedAlgorithm" in integrity))(
  "PR #126 labels the digest actually compared for both current and legacy payloads",
  () => {
    const labels = { md5: "MD5", sha1: "SHA-1", sha256: "SHA-256" };
    for (const hashes of samples()) {
      for (const algo of ["md5", "sha1", "sha256"] as const) {
        const item = evidence("E-01", hashes, hashes[algo]);
        for (const row of [item, { ...item, hash_compared_algorithm: algo }]) {
          const seal = integrity.sealState([row]);
          expect(seal.stamp).toBe(hashes[algo].slice(0, 8));
          expect(integrity.sealSentence(seal)).toBe(`증거 무결성: 대조 일치, ${labels[algo]} ${seal.stamp}`);
        }
      }
    }
  },
);
