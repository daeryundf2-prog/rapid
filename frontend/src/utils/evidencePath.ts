/**
 * How a stored path is shown: the evidence, then the path inside it ("kim.dd › \Users\kim\a.docx"),
 * a recovered file under the name and folder it had. The same rule as core/evidence_display.py, on
 * what `GET /api/runs/{id}/evidence-paths` answers. Requests, row ids and downloads keep the stored path.
 */

export const EVIDENCE_SEPARATOR = " › ";
export const UNKNOWN_FOLDER = "(삭제 전 위치 기록 없음)";
const DELETED_DIR = "_deleted_mft/";
const MEMBER = "::";

/** `recovered`: by original folder, each extracted copy (`<record>-<name>`), or `[copy, name]` when its name differs. */
export interface EvidencePaths {
  evidence: string;
  roots: string[];
  /** The files were copied out of an image; false = the evidence is a folder read in place. */
  extracted: boolean;
  recovered: Record<string, Array<string | [string, string]>>;
}

export interface EvidenceView {
  evidence: string;
  extracted: boolean;
  /** "/"-separated, lower-cased, without a final separator. */
  roots: string[];
  /** Copy name (lower-cased) → original path below the evidence root. */
  originals: ReadonlyMap<string, string>;
}

export interface EvidencePlace {
  /** From the root of the evidence; "" is the root itself. */
  path: string;
  /** The entry inside an archive or mailbox. */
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
    roots: paths.roots.map((root) => slashed(root).replace(/\/+$/, "").toLowerCase()),
    originals,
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
  return known ?? `${UNKNOWN_FOLDER}/${/^\d+-./.test(leaf) ? leaf.slice(leaf.indexOf("-") + 1) : leaf}`;
}

/**
 * Where a stored path is in the evidence; null outside it. `location` = `stored` is where a row was read
 * from, not a value found in the evidence: only that may leave its root out.
 */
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
  const recovered = inside.startsWith(DELETED_DIR);
  if (recovered) {
    const leaf = inside.slice(DELETED_DIR.length);
    const colon = leaf.indexOf(":");
    inside =
      colon < 0 ? beforeDeletion(leaf, view) : beforeDeletion(leaf.slice(0, colon), view) + leaf.slice(colon);
  }
  const separator = container.includes("\\") ? "\\" : "/";
  return {
    path: inside ? separator + inside.replaceAll("/", separator) : "",
    member: cut < 0 ? "" : stored.slice(cut + MEMBER.length),
    recovered,
  };
}

/** A stored path as a person reads it; a path outside the evidence stays as it is. */
export function evidencePath(stored: string, view: EvidenceView | undefined, location = true): string {
  const place = locateInEvidence(stored, view, location);
  return place ? [view?.evidence, place.path, place.member].filter(Boolean).join(EVIDENCE_SEPARATOR) : stored;
}

/** The name a recovered file had, without the record number of its copy; null for any other path. */
export function recoveredName(stored: string, view: EvidenceView | undefined): string | null {
  const place = locateInEvidence(stored, view);
  if (!place?.recovered || place.member) return null;
  return slashed(place.path).split("/").pop() || null;
}

/** Text typed or pasted as it is shown → what a stored path can contain. */
export function storedPathText(shown: string, view: EvidenceView | undefined): string {
  if (!view || !shown.startsWith(view.evidence + EVIDENCE_SEPARATOR)) return shown;
  const [path = "", ...member] = shown
    .slice((view.evidence + EVIDENCE_SEPARATOR).length)
    .split(EVIDENCE_SEPARATOR);
  const inside = slashed(path).replace(/^\/+/, "");
  // WHY: a recovered copy is stored under another folder, so only its name can be found in the stored path.
  const recovered = [...view.originals.values()].includes(inside);
  return [recovered ? (inside.split("/").pop() ?? inside) : path, ...member].join(MEMBER);
}
