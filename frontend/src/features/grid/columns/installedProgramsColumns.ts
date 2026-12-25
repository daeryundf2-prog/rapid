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
  minWidth: number;
  mono?: boolean;
  number?: boolean;
  zoneInHeader?: boolean;
  text: (row: InstalledProgramRow, timezone: string) => string;
}

export const INSTALLED_PROGRAMS_COLUMNS: readonly InstalledProgramColumn[] = [
  { id: "name", header: "이름", width: 260, minWidth: 150, text: (row) => row.name },
  {
    id: "risk_tags",
    header: "위험 태그",
    width: 130,
    minWidth: 72,
    text: (row) => row.risk_tags.join(", "),
  },
  { id: "category", header: "범주", width: 90, minWidth: 60, text: (row) => row.category },
  { id: "status", header: "상태", width: 90, minWidth: 64, text: (row) => row.status },
  {
    id: "install_time",
    header: "설치 시각",
    width: 170,
    minWidth: 150,
    zoneInHeader: true,
    text: (row, timezone) => (row.install_time ? formatGridTime(row.install_time, timezone) : ""),
  },
  {
    id: "uninstall_time",
    header: "제거 시각",
    width: 170,
    minWidth: 150,
    zoneInHeader: true,
    text: (row, timezone) => (row.uninstall_time ? formatGridTime(row.uninstall_time, timezone) : ""),
  },
  {
    id: "last_run",
    header: "마지막 실행",
    width: 170,
    minWidth: 150,
    zoneInHeader: true,
    text: (row, timezone) => (row.last_run ? formatGridTime(row.last_run, timezone) : ""),
  },
  {
    id: "run_count",
    header: "실행 횟수",
    width: 130,
    minWidth: 104,
    number: true,
    text: (row) => {
      const counts = Object.entries(row.run_counts ?? {});
      return counts.length > 0
        ? counts.map(([source, count]) => `${source} ${count}`).join(" · ")
        : String(row.run_count ?? "");
    },
  },
  { id: "publisher", header: "게시자", width: 170, minWidth: 88, text: (row) => row.publisher },
  {
    id: "linked_trace_count",
    header: "연결된 흔적",
    width: 100,
    minWidth: 84,
    number: true,
    text: (row) => String(row.linked_trace_count),
  },
];
