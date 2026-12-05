/**
 * ViewerTarget — what the always-open viewer shows for the selected row.
 *
 * The viewer never reads the grid directly: the grid publishes a ViewerTarget
 * (store `viewer.target`) and the viewer resolves which modes are available
 * from the API (`source-metadata` / `source-preview`), then auto-selects the
 * best mode. Modes the row cannot support are rendered disabled WITH a reason.
 */

import type { RowRef } from "./rowRef";

export type ViewerMode =
  | "source"
  | "hex"
  | "sqlite"
  | "image"
  | "document"
  | "email"
  | "media"
  | "archive"
  | "meta";

export interface ViewerTarget {
  ref: RowRef;
  runId: string;
  /** Evidence path (null for rows without a source file, e.g. derived indicators). */
  sourcePath: string | null;
  readonly indexBuildId?: string;
  /** Hint from the row: lets the viewer pick a mode before metadata arrives. */
  preferredMode?: ViewerMode;
  /**
   * The row is a directory: the viewer requests no preview / metadata (they 404 or carry no
   * content) and shows a directory info state instead.
   */
  isDirectory?: boolean;
  /** Byte offset / record locator to highlight (hex view, sqlite row). */
  highlight?: {
    offset?: number;
    length?: number;
    table?: string;
    rowid?: number;
    /** The record's message in a mail file: 1-based position as the email preview numbers it. */
    message?: { index: number; subject?: string; messageId?: string };
  };
}

export interface ViewerModeState {
  mode: ViewerMode;
  available: boolean;
  /** Korean reason shown in the tooltip when `available === false`. */
  reason?: string;
}

/** The five actions that are always present in the viewer toolbar. */
export type ViewerAction = "open-original" | "hash" | "copy-path" | "cite" | "mark";

/** Review marks the viewer (and the grid batch bar) can apply. */
export type MarkAction = "relevant" | "needs-review" | "excluded" | "include-in-report" | "bookmark";
