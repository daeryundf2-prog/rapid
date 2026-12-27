import { fetchArtifactsPage, locateArtifactRow } from "../../../../api/collections";
import { sortsAcrossKinds } from "../../../../contracts/collection";
import { parseFlags } from "../../../flags/flags";
import { kindsForCategory } from "../../../tree/categories";
import type { CollectionDef } from "../../types";
import { recordHighlight, summarizeArtifact } from "../artifactSummary";
import { isRecord, makeRef, makeRow, recoveryFields, sha256Of, str, strOrNull } from "../common";
import { isMailMessage, mailTimeZone } from "../mail";
import { artifactColumnsForKind, artifactWidthPriority, defaultColumns } from "./layouts";
import { artifactRowTime, artifactTimeKey, rowTimeOrigin } from "./rowTime";

export const artifactsCollection: CollectionDef = {
  id: "artifacts",
  label: "아티팩트",
  source: "paged",
  fetch: (runId, query, signal) =>
    fetchArtifactsPage(
      runId,
      query.ref.kind,
      query.offset,
      query.limit,
      signal,
      query.pathContains?.trim() || undefined,
      !query.ref.kind && query.ref.category
        ? (available) => kindsForCategory(query.ref.category as string, available)
        : undefined,
      query.ref.kind || sortsAcrossKinds(query.ref) ? query.sort : undefined,
      query.artifactTypes,
      { ids: query.flags, grade: query.flagGrade, fields: query.fields, conditions: query.rowConditions },
      { names: query.channels, groups: query.channelGroups },
      query.text,
    ),
  mapRow: (raw, index, ctx) => {
    const details = isRecord(raw.details) ? raw.details : {};
    const record = isRecord(raw.artifact_record) ? raw.artifact_record : {};
    const recordSource = isRecord(record.source) ? record.source : {};
    const hashes = isRecord(recordSource.hashes) ? recordSource.hashes : {};
    const kind = strOrNull(raw._kind) ?? ctx.ref.kind ?? "";
    const rowIndex = typeof raw._index === "number" ? raw._index : index;
    const path =
      strOrNull(raw.path) ??
      strOrNull(recordSource.source_path) ??
      (kind === "media-image" || kind === "synthetic-media" ? strOrNull(details.source_path) : null);
    const provider = isRecord(raw.provider) ? strOrNull(raw.provider.name) : strOrNull(raw.provider);
    const artifactType = strOrNull(raw.artifact_type) ?? strOrNull(record.artifact_type);
    const summary = summarizeArtifact(artifactType, details, path);
    const timestamp = artifactRowTime(details);
    // WHY: a mail record labels the source zone of `sent_at`, older outputs label none; the timestamp itself shows the wall clock.
    const zone =
      strOrNull(details[`${artifactTimeKey(details)}_timezone`]) ??
      (isMailMessage(artifactType) ? mailTimeZone(timestamp) : null);
    const origin = rowTimeOrigin(artifactType, details);
    return makeRow(
      makeRef("artifacts", `/artifacts/${rowIndex}`, kind || undefined),
      {
        title: summary.title || `아티팩트 ${rowIndex + 1}`,
        sourcePath: path,
        timestamp,
        artifactType,
        provider,
        sha256: sha256Of(
          hashes.sha256,
          details.sha256,
          isRecord(details.source_hashes) ? details.source_hashes.sha256 : null,
        ),
      },
      {
        kind,
        // WHY: The clickable path and output row ID can differ from the provenance reported by the parser.
        reportSource: recordSource,
        detail: summary.detail,
        eventId: summary.eventId ?? "",
        channel: summary.channel ?? "",
        supported: raw.supported !== false,
        confidence: typeof record.confidence === "number" ? record.confidence : null,
        matchedRules: Array.isArray(raw.matched_rules) ? raw.matched_rules.map(str).join(", ") : "",
        highlight: recordHighlight(details),
        ...recoveryFields(details.recovery),
        ...(zone ? { tsZone: zone } : {}),
        ...(origin ? { modifiedOrigin: origin } : {}),
        // 특이사항 (U-F4): raw API value + the parsed list the cells read.
        ...(Array.isArray(raw.flags) ? { flags: raw.flags, flagList: parseFlags(raw.flags) } : {}),
        details,
        // `view=list` row: the nested `details` keys left out (the viewer loads the full record).
        ...(Array.isArray(raw.details_omitted) && raw.details_omitted.length
          ? { detailsOmitted: raw.details_omitted.map(str) }
          : {}),
      },
    );
  },
  columns: defaultColumns(),
  columnsFor: (ref, types) => artifactColumnsForKind(ref.kind, types),
  widthPriority: (ref, types) => artifactWidthPriority(ref.kind, types),
  locate: (runId, ref, sort, recordIndex, signal) =>
    ref.kind
      ? locateArtifactRow(runId, ref.kind, sort, recordIndex, signal)
      : Promise.resolve({ status: "ready", position: null }),
};
