import { hasRecordFields, type RecordFieldFilters } from "../../contracts/collection";

/**
 * 특이사항 filter of a listing (`flag=` repeated, `flag_grade=`) plus the artifacts' exact
 * record-field filters (`browser=` / `service=`, r2 console fix M2) — both server-side row
 * filters that page across kinds the same way.
 */
export interface FlagFilter {
  ids?: readonly string[];
  grade?: string;
  fields?: RecordFieldFilters;
  /** Row conditions (r4 §2.3) the listing API applies: query params, lists repeat. */
  conditions?: Record<string, string | string[]>;
}

export function hasConditions(filter: FlagFilter | undefined): boolean {
  return Boolean(filter?.conditions && Object.keys(filter.conditions).length);
}

export function flagQuery(filter: FlagFilter | undefined): {
  flag?: string[];
  flag_grade?: string;
  browser?: string[];
  service?: string[];
  conditions?: Record<string, string | string[]>;
} {
  return {
    ...(filter?.ids?.length ? { flag: [...filter.ids] } : {}),
    ...(filter?.grade ? { flag_grade: filter.grade } : {}),
    ...(filter?.fields?.browser?.length ? { browser: [...filter.fields.browser] } : {}),
    ...(filter?.fields?.service?.length ? { service: [...filter.fields.service] } : {}),
    ...(hasConditions(filter) ? { conditions: filter?.conditions } : {}),
  };
}

/** Event-log channel filter of a listing: exact names (`channel=`) and/or group ids (`channel_group=`). */
export interface ChannelQuery {
  names?: readonly string[];
  groups?: readonly string[];
}

export function channelParams(query: ChannelQuery | undefined): {
  channel?: string[];
  channel_group?: string[];
} {
  return {
    ...(query?.names?.length ? { channel: [...query.names] } : {}),
    ...(query?.groups?.length ? { channel_group: [...query.groups] } : {}),
  };
}

export function hasChannelQuery(query: ChannelQuery | undefined): boolean {
  return Boolean(query?.names?.length || query?.groups?.length);
}

export function hasFlagFilter(filter: FlagFilter | undefined): boolean {
  return Boolean(
    filter?.ids?.length || filter?.grade || hasRecordFields(filter?.fields) || hasConditions(filter),
  );
}

/** `&flag=…&flag_grade=…` (+ row conditions) for the JSON listings (files, analysis, timeline). */
export function flagQueryString(filter: FlagFilter | undefined): string {
  const params = new URLSearchParams();
  for (const id of filter?.ids ?? []) params.append("flag", id);
  if (filter?.grade) params.set("flag_grade", filter.grade);
  for (const [key, value] of Object.entries(filter?.conditions ?? {})) {
    for (const item of Array.isArray(value) ? value : [value]) params.append(key, item);
  }
  const text = params.toString();
  return text ? `&${text}` : "";
}

/** `&q=…&<key>=…` of a listing: the text filter and repeated exact values ("" when neither is set). */
export function textAndValuesQuery(
  textQuery: string | undefined,
  key: string,
  values: readonly string[] | undefined,
  clean: (value: string) => string = (value) => value.trim(),
): string {
  const params = new URLSearchParams();
  const q = textQuery?.trim();
  if (q) params.set("q", q);
  for (const value of values ?? []) {
    const cleaned = clean(value);
    if (cleaned) params.append(key, cleaned);
  }
  const text = params.toString();
  return text ? `&${text}` : "";
}
