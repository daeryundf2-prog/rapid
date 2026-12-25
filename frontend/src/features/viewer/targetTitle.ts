import type { SourcePreview } from "../../api/viewer";
import type { GridRow } from "../../contracts/collection";
import type { ViewerTarget } from "../../contracts/viewer";
import { shownName } from "../../state/evidenceView";
import { isMailMessage, UNTITLED_MAIL } from "../grid/columns/mail";
import { selectedEmailMessage } from "./modes";

export function baseName(path: string): string {
  const parts = path.split(/[\\/]|::/);
  return parts[parts.length - 1] || path;
}

type TitleRow = Partial<Pick<GridRow, "title" | "artifactType" | "fields">> & { ref?: { locator: string } };

export function rowMailTitle(row: TitleRow | null | undefined): string | null {
  if (!row || !(isMailMessage(row.artifactType) || row.fields?.namedMail === true)) return null;
  const parent = row.fields?.parentMail;
  return (typeof parent === "string" && parent) || row.title?.trim() || UNTITLED_MAIL;
}

export function mailTitle(
  target: ViewerTarget,
  preview: SourcePreview | null,
  row?: TitleRow | null,
): string | null {
  const own = row && row.ref?.locator === target.ref.locator ? row : null;
  const named = rowMailTitle(own);
  if (named) return named;
  if (preview?.preview_type !== "email") return null;
  const locator = target.highlight?.message;
  const messages = preview.email?.messages ?? [];
  const found = locator ? selectedEmailMessage(preview, locator) : null;
  const message =
    found && "message" in found ? found.message : messages.length === 1 ? messages[0] : undefined;
  if (!message) return null;
  return message.subject?.trim() || own?.title?.trim() || UNTITLED_MAIL;
}

export function targetTitle(
  target: ViewerTarget,
  preview: SourcePreview | null,
  row?: TitleRow | null,
): string {
  const mail = mailTitle(target, preview, row);
  if (mail) return mail;
  const name = preview?.name || (target.sourcePath ? baseName(target.sourcePath) : "");
  if (name) return shownName(name, target.sourcePath, target.runId);
  const rowTitle = row && row.ref?.locator === target.ref.locator ? row.title?.trim() : "";
  return rowTitle || target.ref.locator;
}
