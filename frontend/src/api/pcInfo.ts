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
  /** WHY: provenance: a folder taken for the user's because it is called like the account. */
  by_name: boolean;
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
  /** WHY: evidence: what is known of a user without an account record, as for a domain account. */
  note: string;
  names: PcValue[];
  folders: PcValue[];
  sid: string;
  last_logon_at: string;
  logon_count: number | null;
  disabled: boolean;
  builtin: boolean;
  admin: boolean;
  account: boolean;
}

export interface PcWindows {
  root: string;
  facts: PcFact[];
  users: PcUser[];
}

export interface PcInfo {
  windows: PcWindows[];
  /** WHY: provenance: names in files that lie in no Windows folder. */
  elsewhere: { id: string; label: string; time: boolean; values: PcValue[] }[];
  /** WHY: evidence: collected kinds that hold none of the wanted records, as in a run of an older version. */
  silent: string[];
  not_collected: string[];
  unreadable_outputs: { kind: string; reason: string }[];
}

export function fetchPcInfo(runId: string, signal?: AbortSignal): Promise<PcInfo> {
  return api<PcInfo>(`/api/runs/${encodeURIComponent(runId)}/pc-info`, { signal });
}
