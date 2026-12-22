import type { SourcePreview } from "../../api/viewer";
import type { ViewerTarget } from "../../contracts/viewer";

export function baseName(path: string): string {
  const parts = path.split(/[\\/]|::/);
  return parts[parts.length - 1] || path;
}

/**
 * Viewer heading: the file name, else the row's own title (a cross-case indicator, an NTFS
 * record) — a bare locator ("/rows/0") only when the row has no title at all.
 */
export function targetTitle(
  target: ViewerTarget,
  preview: SourcePreview | null,
  row?: { title?: string; ref?: { locator: string } } | null,
): string {
  if (preview?.name) return preview.name;
  if (target.sourcePath) return baseName(target.sourcePath);
  const rowTitle = row && row.ref?.locator === target.ref.locator ? row.title?.trim() : "";
  return rowTitle || target.ref.locator;
}
