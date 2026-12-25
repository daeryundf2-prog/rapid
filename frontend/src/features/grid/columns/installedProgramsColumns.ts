/** WHY: the InstalledProgramRow schema (core/installed_programs.py as_dict) does not fit the generic GridRow/ColumnSpec contract. */
import { formatGridTime } from "../../../utils/time";

export interface InstalledProgramRow {
  name: string;
  publisher: string;
  category: string;
  status: string;
  install_time: string;
  uninstall_time: string;
  last_run: string;
  run_count: number | null;
  /** WHY: Prefetch and UserAssist count the same runs apart, so each artifact source keeps its own number. */
  run_counts?: Record<string, number>;
  risk_tags: string[];
  is_system_component: boolean;
  linked_trace_count: number;
  match_basis: string;
}

export interface InstalledProgramColumn {
  id: string;
  header: string;
  width: number;
  minWidth?: number;
  mono?: boolean;
  number?: boolean;
  zoneInHeader?: boolean;
  text: (row: InstalledProgramRow, timezone: string) => string;
}

/** WHY: a registry InstallDate can be a bare "08/27/2004"; under a "(KST)" heading that artifact must not read as a time. */
function recordedTime(value: string, timezone: string): string {
  if (!value) return "";
  const text = formatGridTime(value, timezone);
  return /^\d{1,4}[-./]\d{1,2}[-./]\d{1,4}$/.test(text) ? `${text} (날짜만 기록됨)` : text;
}

export const INSTALLED_PROGRAMS_COLUMNS: readonly InstalledProgramColumn[] = [
  { id: "name", header: "이름", width: 220, minWidth: 128, text: (row) => row.name },
  { id: "risk_tags", header: "위험 태그", width: 240, text: (row) => row.risk_tags.join(", ") },
  { id: "category", header: "범주", width: 120, minWidth: 72, text: (row) => row.category },
  { id: "status", header: "상태", width: 90, minWidth: 64, text: (row) => row.status },
  {
    id: "install_time",
    header: "설치 시각",
    width: 170,
    zoneInHeader: true,
    text: (row, timezone) => recordedTime(row.install_time, timezone),
  },
  {
    id: "uninstall_time",
    header: "제거 시각",
    width: 170,
    zoneInHeader: true,
    text: (row, timezone) => recordedTime(row.uninstall_time, timezone),
  },
  {
    id: "last_run",
    header: "마지막 실행",
    width: 170,
    zoneInHeader: true,
    text: (row, timezone) => recordedTime(row.last_run, timezone),
  },
  {
    id: "run_count",
    header: "실행 횟수",
    width: 160,
    number: true,
    text: (row) => {
      const counts = Object.entries(row.run_counts ?? {});
      return counts.length > 0
        ? counts.map(([source, count]) => `${source} ${count}`).join(" · ")
        : String(row.run_count ?? "");
    },
  },
  { id: "publisher", header: "게시자", width: 200, text: (row) => row.publisher },
  {
    id: "linked_trace_count",
    header: "연결된 흔적",
    width: 100,
    number: true,
    text: (row) => String(row.linked_trace_count),
  },
];
