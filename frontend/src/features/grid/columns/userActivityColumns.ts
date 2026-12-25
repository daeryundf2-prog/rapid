/** WHY: the ActivityRow artifact schema does not fit the generic GridRow/ColumnSpec contract. */

import { formatGridTime } from "../../../utils/time";

export interface UserActivityRow {
  time: string;
  time_zone?: string;
  user: string;
  user_sid: string | null;
  action: string;
  action_label: string;
  target: string;
  app: string;
  direct: boolean;
  basis: string;
  /** WHY: evidence semantics: a time that is not the action's own (the opened file's, a registry key's), with the label that says so. */
  other_time?: string;
  other_time_label?: string;
  other_time_zone?: string;
}

export interface UserActivityColumn {
  id: string;
  header: string;
  width: number;
  minWidth: number;
  mono?: boolean;
  zoneInHeader?: boolean;
  text: (row: UserActivityRow, timezone: string) => string;
}

export const USER_ACTIVITY_COLUMNS: readonly UserActivityColumn[] = [
  {
    id: "time",
    header: "시각",
    width: 180,
    minWidth: 150,
    zoneInHeader: true,
    text: (row, timezone) => (row.time ? formatGridTime(row.time, timezone, row.time_zone) : ""),
  },
  {
    id: "user",
    header: "사용자",
    width: 140,
    minWidth: 88,
    text: (row) => row.user || "",
  },
  {
    id: "action",
    header: "행위",
    width: 100,
    minWidth: 88,
    text: (row) => row.action_label,
  },
  {
    id: "target",
    header: "대상",
    width: 380,
    minWidth: 190,
    mono: true,
    text: (row) => row.target || "",
  },
  {
    id: "app",
    header: "앱",
    width: 140,
    minWidth: 96,
    text: (row) => row.app || "",
  },
  {
    id: "direct",
    header: "직접/추정",
    width: 90,
    minWidth: 80,
    // WHY: evidence attribution: a row without any user is unknown, not inferred.
    text: (row) => (row.direct ? "직접" : row.user ? "추정" : "미상"),
  },
  {
    id: "basis",
    header: "근거",
    width: 130,
    minWidth: 96,
    mono: true,
    text: (row) => row.basis || "",
  },
  {
    id: "other_time",
    header: "참고 시각",
    width: 300,
    minWidth: 270,
    text: (row, timezone) =>
      row.other_time
        ? `${row.other_time_label ?? ""} ${formatGridTime(row.other_time, timezone, row.other_time_zone)}`.trim()
        : "",
  },
];

/** WHY: shows the raw SID when the row's own artifact attribution did not resolve to a name. */
export function userCellTooltip(row: UserActivityRow): string {
  return row.user_sid ? `${row.user || row.user_sid} (${row.user_sid})` : row.user || "";
}

/** WHY: chip text matches the model's artifact attribution split (§3); 미상 = the row names no user. */
export function directInferredChipText(directCount: number, inferredCount: number, unknownCount = 0): string {
  const known = `직접 ${directCount.toLocaleString("ko-KR")} / 추정 ${inferredCount.toLocaleString("ko-KR")}`;
  return unknownCount > 0 ? `${known} / 미상 ${unknownCount.toLocaleString("ko-KR")}` : known;
}
