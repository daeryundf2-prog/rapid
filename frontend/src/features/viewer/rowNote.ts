import type { GridRow } from "../../contracts/collection";
import { rowReviewKey } from "../grid/reviewMap";
import { currentVersion } from "../review/markVersions";

/**
 * WHY: a grid row can lag behind this console's own save, but once its mark version is the newest known one its note is the
 * stored evidence note, including one another examiner wrote after that save.
 */
export function rowNote(runId: string, row: GridRow | null, session: string | undefined): string {
  const stored = typeof row?.fields.note === "string" ? row.fields.note : "";
  if (session === undefined || !row) return session ?? stored;
  const key = rowReviewKey(row);
  const newest = key ? currentVersion(runId, { locator: key }) : undefined;
  const version = row.fields.markVersion;
  return newest !== undefined && typeof version === "number" && version >= newest ? stored : session;
}
