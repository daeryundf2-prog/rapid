import { flatValue } from "../../../utils/flatValue";

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function present(value: unknown): boolean {
  if (value === null || value === undefined || value === "") return false;
  if (Array.isArray(value)) return value.length > 0;
  if (isRecord(value)) return Object.keys(value).length > 0;
  return true;
}

/** EventData (+ UserData) as one map: `event_data` object, else `event_data_values` list. */
export function eventDataOf(fields: Record<string, unknown>): Record<string, unknown> | null {
  for (const key of EVENT_DATA_KEYS) {
    const value = fields[key];
    if (isRecord(value) && Object.keys(value).length) return value;
  }
  return null;
}

/** First EventData value among `names` (case-insensitive). */
export function fromEventData(...names: string[]) {
  return (fields: Record<string, unknown>) => {
    const data = eventDataOf(fields);
    if (!data) return null;
    const lower = new Map(Object.entries(data).map(([k, v]) => [k.toLowerCase(), [k, v] as const]));
    for (const name of names) {
      const hit = lower.get(name.toLowerCase());
      if (hit && present(hit[1]) && hit[1] !== "-") return { value: hit[1], from: `event_data.${hit[0]}` };
    }
    return null;
  };
}

/** A nested key (`usb_device.serial`) when the flat key is absent. */
export function fromNested(path: string) {
  return (fields: Record<string, unknown>) => {
    const [head, ...rest] = path.split(".");
    let value: unknown = head ? fields[head] : undefined;
    for (const part of rest) value = isRecord(value) ? value[part] : undefined;
    return present(value) && !isRecord(value) ? { value, from: path } : null;
  };
}

export function firstOf(
  ...derivers: Array<(fields: Record<string, unknown>) => { value: unknown; from: string } | null>
) {
  return (fields: Record<string, unknown>) => {
    for (const derive of derivers) {
      const hit = derive(fields);
      if (hit) return hit;
    }
    return null;
  };
}

/** EVTX: native rows keep EventData under `data`, triage rows under `event_data`. */
export const EVENT_DATA_KEYS = ["event_data", "data", "user_data", "binxml_event_data_values_by_name"];

/** Logon events whose records carry LogonType / LogonId / IpAddress (4624 · 4625 · 4634 · 4647 · 4648 · 4672 · 4778 · 4779). */
const LOGON_EVENT_IDS = new Set(["4624", "4625", "4634", "4647", "4648", "4672", "4778", "4779"]);

export function isLogonEvent(fields: Record<string, unknown>): boolean {
  return LOGON_EVENT_IDS.has(flatValue(fields.event_id).trim());
}
