/**
 * WHY: requests, row ids and downloads keep the stored path; only what a person reads names the evidence and the place
 * inside it, by the same rule as core/evidence_display.py.
 */

export const EVIDENCE_SEPARATOR = " › ";
export const UNKNOWN_FOLDER = "(삭제 전 위치 기록 없음)";
const SHADOW_COPY_FOLDER = /^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z-/;
const SHADOW_COPY = "쉐도 복사본 ";
const DELETED_DIR = "_deleted_mft/";
const MEMBER = "::";

export interface EvidencePaths {
  evidence: string;
  roots: string[];
  extracted: boolean;
  windows?: boolean;
  recovered: Record<string, Array<string | [string, string]>>;
  shadow_files?: string;
}

export interface EvidenceView {
  evidence: string;
  extracted: boolean;
  windows: boolean;
  roots: string[];
  originals: ReadonlyMap<string, string>;
  shadowFiles?: string;
}

export interface EvidencePlace {
  path: string;
  member: string;
  recovered: boolean;
  /** WHY: provenance: the shadow copy an old file was taken from; it is not the file of the volume now. */
  shadowCopy?: string;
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
    shadowFiles: slashed(paths.shadow_files ?? "").toLowerCase(),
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

function inShadowCopy(container: string, view: EvidenceView): { copy: string; path: string } | null {
  const folder = view.shadowFiles;
  if (!folder || slashed(container.slice(0, folder.length)).toLowerCase() !== folder) return null;
  const [copy = "", ...path] = slashed(container.slice(folder.length)).split("/");
  const [, year, month, day, hour, minute, second] = SHADOW_COPY_FOLDER.exec(copy) ?? [];
  const name = year ? `${year}-${month}-${day} ${hour}:${minute}:${second} UTC` : copy;
  return { copy: SHADOW_COPY + name, path: `\\${path.join("\\")}` };
}

function beforeDeletion(leaf: string, view: EvidenceView): string {
  const known = view.originals.get(leaf.normalize("NFC").toLowerCase());
  return known ?? `${UNKNOWN_FOLDER}/${/^\d+-./.test(leaf) ? leaf.slice(leaf.indexOf("-") + 1) : leaf}`;
}

export function locateInEvidence(
  stored: string,
  view: EvidenceView | undefined,
  location = true,
): EvidencePlace | null {
  if (!view) return null;
  const cut = stored.indexOf(MEMBER);
  const container = cut < 0 ? stored : stored.slice(0, cut);
  const old = inShadowCopy(container, view);
  if (old) {
    const member = cut < 0 ? "" : stored.slice(cut + MEMBER.length);
    return { path: old.path, member, recovered: false, shadowCopy: old.copy };
  }
  let inside = insideEvidence(container, view, location);
  if (inside === null) return null;
  const recovered = inside.startsWith(DELETED_DIR);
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
  return place
    ? [view?.evidence, place.shadowCopy, place.path, place.member].filter(Boolean).join(EVIDENCE_SEPARATOR)
    : stored;
}

export function recoveredName(stored: string, view: EvidenceView | undefined): string | null {
  const place = locateInEvidence(stored, view);
  if (!place?.recovered || place.member) return null;
  return slashed(place.path).split("/").pop() || null;
}

export function storedPathText(shown: string, view: EvidenceView | undefined): string {
  if (!view || !shown.startsWith(view.evidence + EVIDENCE_SEPARATOR)) return shown;
  const parts = shown.slice((view.evidence + EVIDENCE_SEPARATOR).length).split(EVIDENCE_SEPARATOR);
  if (parts[0]?.startsWith(SHADOW_COPY)) {
    // WHY: the stored path of this old evidence copy names its shadow copy in another way, so its file name finds it.
    return [parts[1]?.split("\\").pop() ?? "", ...parts.slice(2)].join(MEMBER);
  }
  const [path = "", ...member] = parts;
  const inside = slashed(path).replace(/^\/+/, "");
  // WHY: a recovered evidence copy is stored under another folder, so only its name can be found in the stored path.
  const recovered = [...view.originals.values()].includes(inside);
  return [recovered ? (inside.split("/").pop() ?? inside) : path, ...member].join(MEMBER);
}
