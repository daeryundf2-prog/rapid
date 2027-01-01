/**
 * Evidence integrity seal (design overhaul F8): the run's evidence hash states folded into one
 * state, decided here and nowhere else — the top-bar seal, the dashboard's 먼저 할 일 line and the
 * evidence table all read `sealState` / `itemSeal`, so they can never disagree.
 *
 * "계산만 됨" (computed: hashed, no expected value to compare with) is kept apart from "대조 일치"
 * (matched against the expected value): a reader must never take a bare digest for a verified one.
 * Evidence that is never hashed (a folder) is in scope too and keeps the seal at "미검증": a run over
 * a folder never claims a match. A match is a past result shown with its time.
 *
 * A run's seal speaks only for the evidence the run processed (audit 2026-11-29 #1): a run linked
 * by force to evidence at another path, or whose evidence the case cannot name, never shows the
 * registered evidence's match as its own — the details list that check separately. A match is
 * labelled with the algorithm it compared (MD5 / SHA-1 / SHA-256) and that digest (#9).
 */

import { useQuery } from "@tanstack/react-query";
import {
  type CaseEvidence,
  type ForcedLink,
  getCase,
  koCompare,
  type ProcessingSnapshot,
} from "../../api/cases";

export type SealKind = "broken" | "unverified" | "hashing" | "computed" | "matched" | "na";

/** The one react-query key of `GET /api/cases/{id}` (dashboard, seal and case dialogs share it). */
export const caseQueryKey = (caseId: string) => ["case", caseId] as const;

const ITEM_KIND: Readonly<Record<string, Exclude<SealKind, "na">>> = {
  mismatched: "broken",
  failed: "broken",
  "not-requested": "unverified",
  interrupted: "unverified",
  hashing: "hashing",
  computed: "computed",
  matched: "matched",
};

/** Short word of one evidence item's hash state (the server label stays the tooltip). */
const ITEM_WORD: Readonly<Record<string, string>> = {
  mismatched: "불일치",
  failed: "계산 실패",
  "not-requested": "검증 안 함",
  interrupted: "계산 중단됨",
  hashing: "검증 중",
  computed: "계산만 됨",
  matched: "대조 일치",
};

/** Folder evidence (no size) and `not-applicable` rows are never hashed. */
export function isHashable(item: CaseEvidence): boolean {
  return item.size_bytes !== null && item.hash_status !== "not-applicable";
}

/** One item's seal state; an unknown server status counts as unverified (never as verified). */
export function itemSeal(item: CaseEvidence): SealKind {
  if (!isHashable(item)) return "na";
  return ITEM_KIND[item.hash_status] ?? "unverified";
}

export function timeLeft(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return "";
  return seconds < 60 ? ", 1분 안에 끝남" : `, 약 ${Math.round(seconds / 60)}분 남음`;
}

export function itemSealWord(item: CaseEvidence): string {
  if (!isHashable(item)) return item.size_bytes === null ? "해당 없음 (폴더)" : "해당 없음";
  const own = ITEM_WORD[item.hash_status] ?? item.hash_status_label ?? item.hash_status;
  // WHY: provenance: a result that came in a case file says nothing of a file on this PC.
  const word = item.hash_from_other_pc && itemSeal(item) !== "unverified" ? `${own} (보낸 PC에서)` : own;
  // WHY: a match names the digest reference it was checked against; a mismatch stays plain.
  if (item.hash_status === "matched") {
    const reference = referenceLabel(item);
    return reference ? `${word} · ${reference}` : word;
  }
  if (item.hash_status === "hashing" && item.hash_progress) {
    const { percent, remaining_seconds: left } = item.hash_progress;
    return `계산 중 ${percent}%${timeLeft(left)}`;
  }
  return word;
}

/**
 * Any file evidence can be hashed again unless a hash is running: a stored match or mismatch is
 * the result of its time, and the server re-hashes from every other state.
 */
export function canRehash(item: CaseEvidence): boolean {
  return isHashable(item) && item.hash_status !== "hashing";
}

const DIGEST_LABEL: Readonly<Record<"md5" | "sha1" | "sha256", string>> = {
  md5: "MD5",
  sha1: "SHA-1",
  sha256: "SHA-256",
};
const EXPECTED_LENGTH: Readonly<Record<number, "md5" | "sha1" | "sha256">> = {
  32: "md5",
  40: "sha1",
  64: "sha256",
};

/** Display name of a digest algorithm (MD5 / SHA-1 / SHA-256). */
export function digestLabel(algorithm: "md5" | "sha1" | "sha256"): string {
  return DIGEST_LABEL[algorithm];
}

/**
 * The algorithm the expected value was compared with: the server's record, else (an older server)
 * the expected value's length — the rule the hash worker compares by. Undefined when no comparison
 * was made (no expected value, or the hash has not finished).
 */
export function comparedAlgorithm(item: CaseEvidence): "md5" | "sha1" | "sha256" | undefined {
  if (item.hash_status !== "matched" && item.hash_status !== "mismatched") return undefined;
  if (item.hash_compared_algorithm) return item.hash_compared_algorithm;
  // Older or partial payloads may omit the expected value (or the digests).
  return EXPECTED_LENGTH[(item.hash_expected ?? "").length];
}

/** WHY: a match/mismatch names which digest reference it compared (the EWF's embedded hash or the examiner's entered value); undefined before a hash finishes, and older payloads default to "user_expected". */
export function comparedReference(item: CaseEvidence): "ewf_embedded" | "user_expected" | undefined {
  if (item.hash_status !== "matched" && item.hash_status !== "mismatched") return undefined;
  return item.hash_reference ?? "user_expected";
}

/** WHY: plain Korean for the digest reference a match compared ("E01 내장 MD5" / "입력한 기대값"; "" when none). */
export function referenceLabel(item: CaseEvidence): string {
  const reference = comparedReference(item);
  if (!reference) return "";
  if (reference === "ewf_embedded") {
    const algorithm = comparedAlgorithm(item);
    return algorithm ? `E01 내장 ${digestLabel(algorithm)}` : "E01 내장 해시";
  }
  return "입력한 기대값";
}

/** First 8 hex characters of the digest the match compared (its computed value, else the expected one). */
export function sealStamp(item: CaseEvidence): string {
  const algorithm = comparedAlgorithm(item);
  const digest = algorithm ? item.hashes?.[algorithm] || item.hash_expected || "" : "";
  return digest.slice(0, 8).toLowerCase();
}

/** "MD5 9d5ed678": the compared algorithm with its digest prefix ("" when no comparison). */
export function sealStampText(item: CaseEvidence): string {
  const algorithm = comparedAlgorithm(item);
  const stamp = sealStamp(item);
  return algorithm && stamp ? `${DIGEST_LABEL[algorithm]} ${stamp}` : "";
}

/** How a run's seal relates to the registered evidence it reads. */
export type RunAssociation = "own" | "forced" | "unresolved";

/** The run's link to its evidence, as `GET /api/runs/{id}/processing-snapshot` gives it. */
export type RunEvidenceLink = Pick<ProcessingSnapshot, "evidence_citation_id"> & {
  snapshot?: { forced_link?: ForcedLink } | null;
};

/**
 * The seal of a run: its own evidence item's state when the snapshot names it and the link was
 * not forced. A forced link (the run's input is at another path than the registered evidence) or
 * a citation the case cannot resolve never borrows a check: the seal is 미검증 with the reason,
 * and the registered evidence's own check stays in `items` for the details.
 */
export function runSeal(evidence: readonly CaseEvidence[], link: RunEvidenceLink | null | undefined): Seal {
  const citationId = link?.evidence_citation_id;
  const own = citationId ? evidence.filter((item) => item.citation_id === citationId) : [];
  if (!own.length) {
    const empty = sealState([]);
    return { ...empty, kind: "unverified", association: "unresolved" };
  }
  const seal = sealState(own);
  const forced = link?.snapshot?.forced_link;
  if (!forced) return seal;
  // The registered item's check time stays on that item in the details, not on the run's seal.
  const { stamp: _stamp, stampText: _text, checkedAt: _checked, ...rest } = seal;
  return { ...rest, kind: "unverified", association: "forced", forced };
}

export interface Seal {
  kind: SealKind;
  /** Hashable evidence, by evidence number. */
  items: CaseEvidence[];
  /** Evidence in scope that is never hashed (folders): keeps the seal at unverified. */
  unhashable: CaseEvidence[];
  /** Hashable items that need an examiner: broken or unverified. */
  pending: CaseEvidence[];
  /** Hashable items a hash can start for now (everything but a running hash). */
  rehashable: CaseEvidence[];
  /** Matched only: prefix of the compared digest of the first item. */
  stamp?: string;
  /** Matched only: that digest's algorithm and prefix ("MD5 9d5ed678"). */
  stampText?: string;
  /** A run's seal: its own evidence, a forced link, or evidence the case cannot name. */
  association: RunAssociation;
  /** `association === "forced"`: the paths that differ and the examiner's reason. */
  forced?: ForcedLink;
  /**
   * Oldest finished hash check among the items (ISO), when every item has one: the seal's result
   * is only as recent as its oldest check.
   */
  checkedAt?: string;
  /** `unverified` counts the folders too. */
  counts: Record<Exclude<SealKind, "na">, number>;
}

/** Weakest state wins: one broken item breaks the seal, one computed item keeps it from "matched". */
const PRECEDENCE: ReadonlyArray<Exclude<SealKind, "na">> = [
  "broken",
  "unverified",
  "hashing",
  "computed",
  "matched",
];

export function sealState(evidence: readonly CaseEvidence[]): Seal {
  const byNumber = (a: CaseEvidence, b: CaseEvidence) => koCompare(a.evidence_number, b.evidence_number);
  const items = evidence.filter(isHashable).sort(byNumber);
  const unhashable = evidence.filter((item) => !isHashable(item)).sort(byNumber);
  const counts = { broken: 0, unverified: unhashable.length, hashing: 0, computed: 0, matched: 0 };
  for (const item of items) counts[itemSeal(item) as keyof typeof counts] += 1;
  const kind: SealKind = PRECEDENCE.find((k) => counts[k] > 0) ?? "na";
  const pending = items.filter((item) => {
    const k = itemSeal(item);
    return k === "broken" || k === "unverified";
  });
  const first = items[0];
  const checks = items.map((item) => item.hash_checked_at ?? "");
  const checkedAt = items.length && checks.every(Boolean) ? checks.sort()[0] : undefined;
  return {
    kind,
    items,
    unhashable,
    pending,
    rehashable: items.filter(canRehash),
    ...(kind === "matched" && first ? { stamp: sealStamp(first), stampText: sealStampText(first) } : {}),
    ...(checkedAt ? { checkedAt } : {}),
    counts,
    association: "own",
  };
}

export interface SealMeta {
  /** Full word (top bar ≥ 600px, dashboard). */
  label: string;
  /** Compact word (phones). */
  short: string;
  /** What the state means, for the details popover. */
  description: string;
}

export const SEAL_META: Readonly<Record<Exclude<SealKind, "na">, SealMeta>> = {
  broken: {
    label: "무결성 깨짐",
    short: "깨짐",
    description:
      "기대 해시와 계산값이 다르거나 해시 계산에 실패한 증거가 있습니다. 보고 전에 원본을 다시 확인하세요.",
  },
  unverified: {
    label: "해시 미검증",
    short: "미검증",
    description:
      "해시를 계산하지 않은 증거가 있습니다. 검증 실행으로 계산합니다 (기대값이 없으면 계산만 됩니다).",
  },
  hashing: {
    label: "해시 검증 중",
    short: "검증 중",
    description: "해시를 계산하는 중입니다. 끝나면 이 표시가 바뀝니다.",
  },
  computed: {
    label: "계산만 됨 (대조 없음)",
    short: "계산만",
    description:
      "해시를 계산했지만 비교할 기대값이 없습니다. 원본과 같다는 대조 증명이 아니라 계산했을 때의 값입니다.",
  },
  matched: {
    label: "대조 일치",
    short: "일치",
    description:
      "마지막 검증 때 증거의 해시가 등록한 기대값과 일치했습니다. 그 뒤에 바뀐 것은 다시 검증해야 드러납니다.",
  },
};

/** WHY: a hash of the evidence that could not be computed compared nothing: it says nothing about the content. */
const HASH_FAILED_META: SealMeta = {
  label: "해시 계산 실패",
  short: "계산 실패",
  description:
    "해시를 계산하지 못한 증거가 있어 원본과 대조하지 못했습니다. 기대값과 다르다고 확인된 증거는 없습니다. 원본 경로와 읽기 오류를 확인한 뒤 다시 검증하세요.",
};

/** WHY: evidence reads "깨짐" only when a computed hash really differs from its expected value. */
export function sealMeta(seal: Seal): SealMeta | null {
  if (seal.kind === "na") return null;
  if (seal.kind === "broken" && !seal.items.some((item) => item.hash_status === "mismatched"))
    return HASH_FAILED_META;
  const meta = SEAL_META[seal.kind];
  if (seal.kind !== "matched" || !seal.items.some((item) => item.hash_from_other_pc)) return meta;
  return {
    ...meta,
    label: `${meta.label} (보낸 PC에서)`,
    description:
      "사건을 보낸 PC에서 증거의 해시가 등록한 기대값과 일치했습니다. 이 PC에서는 아직 해시하지 않았습니다.",
  };
}

/** Why folder evidence keeps the seal at 미검증 ("" when there is none). */
export function unhashableSentence(seal: Seal): string {
  const count = seal.unhashable.length;
  if (!count) return "";
  return `폴더 증거 ${count.toLocaleString("ko-KR")}건은 해시가 없습니다 (폴더는 해시를 계산하지 않음). 대조로 검증된 증거가 아닙니다.`;
}

/** Why a run's seal does not speak for the registered evidence ("" for the run's own evidence). */
export function associationSentence(seal: Seal): string {
  if (seal.association === "forced") {
    const paths = seal.forced
      ? ` (처리 작업 입력 ${seal.forced.run_root} · 등록 증거 ${seal.forced.evidence_path})`
      : "";
    return `이 처리 작업은 경로가 다른 증거에 강제 연결됐습니다${paths}. 등록 증거의 해시 검증은 이 처리 작업이 처리한 입력을 대조한 것이 아닙니다.`;
  }
  if (seal.association === "unresolved")
    return "이 처리 작업이 처리한 증거를 케이스에서 특정할 수 없어 어떤 해시 대조도 이 처리 작업에 적용하지 않습니다.";
  return "";
}

/** Accessible one-line reading of the seal ("증거 무결성: 대조 일치, MD5 9d5ed678"). */
export function sealSentence(seal: Seal): string {
  const meta = sealMeta(seal);
  if (!meta) return "증거 무결성: 증거 없음";
  const parts = [`증거 무결성: ${meta.label}`];
  if (seal.stampText) parts.push(seal.stampText);
  if (seal.association === "forced") parts.push("강제 연결된 증거 (처리 작업 입력과 경로가 다름)");
  if (seal.association === "unresolved") parts.push("이 처리 작업의 증거를 특정할 수 없음");
  if (seal.unhashable.length) parts.push(`폴더 증거 ${seal.unhashable.length}건 해시 없음`);
  if (seal.items.length > 1) parts.push(`증거 ${seal.items.length}건`);
  return parts.join(", ");
}

/** `GET /api/cases/{id}`, re-read every 3 s while a hash or a sibling run is in flight. */
export function useCaseDetail(caseId: string | null | undefined) {
  return useQuery({
    queryKey: caseQueryKey(caseId ?? ""),
    queryFn: () => getCase(caseId as string),
    enabled: Boolean(caseId),
    retry: false,
    refetchInterval: (q) =>
      q.state.data?.evidence.some(
        (e) =>
          e.hash_status === "hashing" || e.runs.some((r) => r.status === "queued" || r.status === "running"),
      )
        ? 3000
        : false,
  });
}
