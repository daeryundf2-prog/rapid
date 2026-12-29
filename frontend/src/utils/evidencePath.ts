/**
 * WHY: requests, row ids and downloads keep the stored path; only what a person reads names the evidence and the place
 * inside it, by the same rule as core/evidence_display.py.
 */

export const EVIDENCE_SEPARATOR = " › ";
export const UNKNOWN_FOLDER = "(삭제 전 위치 기록 없음)";
/** WHY: a damaged line of the recovery log may be the source record of this very copy. */
export const UNREADABLE_FOLDER = "(삭제 전 위치 확인 불가, 복구 기록 일부 손상)";
const DELETED_DIR = "_deleted_mft/";
const MEMBER = "::";

export interface EvidencePaths {
  evidence: string;
  roots: string[];
  extracted: boolean;
  windows?: boolean;
  recovered: Record<string, Array<string | [string, string]>>;
  /** WHY: line numbers of the recovery logs that could not be read, by log name: each may be the source record of a copy. */
  recovery_log_issues?: Record<string, number[]>;
}

export interface EvidenceView {
  evidence: string;
  extracted: boolean;
  windows: boolean;
  roots: string[];
  originals: ReadonlyMap<string, string>;
  logDamaged?: boolean;
}

export interface EvidencePlace {
  path: string;
  member: string;
  recovered: boolean;
}

const slashed = (path: string) => path.replace(/\\/g, "/");

export function evidenceView(paths: EvidencePaths): EvidenceView {
  const originals = new Map<string, string>();
  for (const [folder, copies] of Object.entries(paths.recovered)) {
    for (const entry of copies) {
      const [copy, name] = typeof entry === "string" ? [entry, entry.slice(entry.indexOf("-") + 1)] : entry;
      originals.set(copy.normalize("NFC").toLowerCase(), folder + name);
    }
  }
  return {
    evidence: paths.evidence,
    extracted: paths.extracted,
    windows: paths.windows ?? false,
    roots: paths.roots.map((root) => slashed(root).replace(/\/+$/, "").toLowerCase()),
    originals,
    logDamaged: Object.keys(paths.recovery_log_issues ?? {}).length > 0,
  };
}

function insideEvidence(container: string, view: EvidenceView, location: boolean): string | null {
  for (const root of view.roots) {
    const next = container.charAt(root.length);
    if (
      (next === "" || next === "/" || next === "\\") &&
      slashed(container.slice(0, root.length)).toLowerCase() === root
    )
      return slashed(container.slice(root.length)).replace(/^\/+|\/+$/g, "");
  }
  // WHY: the search index stores locations from the evidence root ("\Users\x", source_paths.expand_evidence_path).
  return location && /^\\(?!\\)/.test(container) ? slashed(container).replace(/^\/+/, "") : null;
}

function beforeDeletion(leaf: string, view: EvidenceView): string {
  const known = view.originals.get(leaf.normalize("NFC").toLowerCase());
  const folder = view.logDamaged ? UNREADABLE_FOLDER : UNKNOWN_FOLDER;
  return known ?? `${folder}/${/^\d+-./.test(leaf) ? leaf.slice(leaf.indexOf("-") + 1) : leaf}`;
}

export function locateInEvidence(
  stored: string,
  view: EvidenceView | undefined,
  location = true,
): EvidencePlace | null {
  if (!view) return null;
  const cut = stored.indexOf(MEMBER);
  const container = cut < 0 ? stored : stored.slice(0, cut);
  let inside = insideEvidence(container, view, location);
  if (inside === null) return null;
  const recovered = view.extracted && inside.startsWith(DELETED_DIR);
  if (recovered) {
    const leaf = inside.slice(DELETED_DIR.length);
    const colon = leaf.indexOf(":");
    inside =
      colon < 0 ? beforeDeletion(leaf, view) : beforeDeletion(leaf.slice(0, colon), view) + leaf.slice(colon);
  }
  // WHY: Windows evidence keeps Windows paths also when Linux or macOS serves the run (core/evidence_display.py).
  const windows = container.includes("\\") || (container.startsWith("/") && view.windows);
  const separator = windows ? "\\" : "/";
  return {
    path: inside ? separator + inside.replaceAll("/", separator) : "",
    member: cut < 0 ? "" : stored.slice(cut + MEMBER.length),
    recovered,
  };
}

export function evidencePath(stored: string, view: EvidenceView | undefined, location = true): string {
  const place = locateInEvidence(stored, view, location);
  return place ? [view?.evidence, place.path, place.member].filter(Boolean).join(EVIDENCE_SEPARATOR) : stored;
}

export function recoveredName(stored: string, view: EvidenceView | undefined): string | null {
  const place = locateInEvidence(stored, view);
  if (!place?.recovered || place.member) return null;
  return slashed(place.path).split("/").pop() || null;
}

export function storedPathText(shown: string, view: EvidenceView | undefined): string {
  if (!view || !shown.startsWith(view.evidence + EVIDENCE_SEPARATOR)) return shown;
  const [path = "", ...member] = shown
    .slice((view.evidence + EVIDENCE_SEPARATOR).length)
    .split(EVIDENCE_SEPARATOR);
  const inside = slashed(path).replace(/^\/+/, "");
  // WHY: a recovered evidence copy is stored under another folder, so only its name can be found in the stored path.
  const recovered = [...view.originals.values()].includes(inside);
  return [recovered ? (inside.split("/").pop() ?? inside) : path, ...member].join(MEMBER);
}
