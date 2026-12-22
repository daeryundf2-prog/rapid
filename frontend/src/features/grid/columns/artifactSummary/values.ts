import { strOrNull } from "../common";

export interface ArtifactSummary {
  /** The record's own one-line summary (never just the artifact type). */
  title: string;
  /** Second line: message preview / secondary detail. */
  detail: string;
  eventId?: string;
  channel?: string;
}

export type Details = Record<string, unknown>;

export function clip(text: string, max = 120): string {
  const flat = text.replace(/\s+/g, " ").trim();
  return flat.length > max ? `${flat.slice(0, max - 1)}…` : flat;
}

export function firstStr(details: Details, keys: string[]): string | null {
  for (const key of keys) {
    const value = strOrNull(details[key]);
    if (value) return value;
  }
  return null;
}

/** The first usable entry of the first non-empty list among `keys` (carved candidates come in lists). */
export function firstInList(details: Details, keys: string[]): string | null {
  for (const key of keys) {
    const value = details[key];
    if (!Array.isArray(value)) continue;
    for (const item of value) {
      const text = strOrNull(item);
      if (text) return text;
    }
  }
  return null;
}

export function num(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

/** `a · b · c` of the non-empty parts — the detail line of most branches below. */
export function dot(...parts: (string | null | undefined)[]): string {
  return parts.filter(Boolean).join(" · ");
}

/** `N건`-style count of a numeric details key; "" when the key is absent. */
export function count(value: unknown, unit: string): string {
  return typeof value === "number" && Number.isFinite(value) ? `${unit} ${value}건` : "";
}
