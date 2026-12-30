import { api } from "./client";

/** WHY: provenance: the artifact row that gave a value. */
export interface PcSource {
  kind: string;
  type: string;
  index: number;
  path: string;
  key_path: string;
  /** WHY: provenance: from RegBack, a copy of the registry that Windows made earlier. */
  backup: boolean;
}

export interface PcValue {
  text: string;
  count: number;
  backup_only: boolean;
  sources: PcSource[];
}

export interface PcFact {
  id: string;
  label: string;
  time: boolean;
  note: string;
  values: PcValue[];
}

export interface PcUser {
  names: PcValue[];
  folders: PcValue[];
  sid: string;
  last_logon_at: string;
  logon_count: number | null;
  disabled: boolean;
  builtin: boolean;
  admin: boolean;
  /** WHY: evidence: false when only a profile or a user folder names the user, as for a domain account. */
  account: boolean;
}

export interface PcWindows {
  root: string;
  facts: PcFact[];
  users: PcUser[];
}

export interface PcInfo {
  windows: PcWindows[];
  not_collected: string[];
  unreadable_outputs: { kind: string; reason: string }[];
}

export function fetchPcInfo(runId: string, signal?: AbortSignal): Promise<PcInfo> {
  return api<PcInfo>(`/api/runs/${encodeURIComponent(runId)}/pc-info`, { signal });
}
