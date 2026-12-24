/** WHY: client for the 설치 프로그램 registry/execution artifact-trace join endpoints (routes_installed_programs.py). */
import { api } from "../../api/client";
import type { InstalledProgramRow } from "../grid/columns/installedProgramsColumns";
import type { UnreadableOutput } from "../user-activity/pagedRows";

const enc = encodeURIComponent;

export interface InstalledProgramStatusCount {
  status: string;
  count: number;
}

export interface InstalledProgramRiskTagCount {
  tag: string;
  count: number;
}

export interface InstalledProgramsSummary {
  run_id: string;
  total: number;
  hidden_system_component_count: number;
  status_counts: InstalledProgramStatusCount[];
  risk_tag_counts: InstalledProgramRiskTagCount[];
}

export interface InstalledProgramsPage {
  run_id: string;
  total: number;
  rows: InstalledProgramRow[];
  unreadable_outputs?: UnreadableOutput[];
}

export function installedProgramsSummaryKey(runId: string | null, includeSystem: boolean) {
  return ["installed-programs-summary", runId, includeSystem] as const;
}

export function fetchInstalledProgramsSummary(
  runId: string,
  includeSystem: boolean,
  signal?: AbortSignal,
): Promise<InstalledProgramsSummary> {
  const params = new URLSearchParams();
  if (includeSystem) params.set("include_system", "true");
  const query = params.toString();
  return api<InstalledProgramsSummary>(
    `/api/runs/${enc(runId)}/installed-programs${query ? `?${query}` : ""}`,
    { signal },
  );
}

export interface InstalledProgramsRowsQuery {
  includeSystem?: boolean;
  offset?: number;
  limit?: number;
}

export function fetchInstalledProgramsRows(
  runId: string,
  query: InstalledProgramsRowsQuery,
  signal?: AbortSignal,
): Promise<InstalledProgramsPage> {
  const params = new URLSearchParams();
  if (query.includeSystem) params.set("include_system", "true");
  params.set("offset", String(query.offset ?? 0));
  params.set("limit", String(query.limit ?? 250));
  return api<InstalledProgramsPage>(`/api/runs/${enc(runId)}/installed-programs/rows?${params.toString()}`, {
    signal,
  });
}
