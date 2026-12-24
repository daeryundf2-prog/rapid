import { Icon } from "../../../../icons";
import { useRoute, useTimezone } from "../../../../state/hooks";
import { flatValue } from "../../../../utils/flatValue";
import {
  dateOnlyOf,
  evidenceTime,
  evidenceTimeTooltip,
  exactEvidenceTime,
  parseInstant,
  wallClockOf,
} from "../../../../utils/time";
import { timestampKindLabel } from "../../../../utils/timeKinds";
import { bytesOfHex, filterUtf16Strings, hexDump, utf16Strings } from "../../binaryValue";
import { eventHeaderTime } from "../../eventMeaning";
import {
  bytesLabel,
  eventLevelLabel,
  hexLabel,
  logonTypeLabel,
  numberLabel,
  recycleBodyLabel,
  severityLabel,
} from "../../fieldFormat";
import { fieldTimeZone, isRecord, type SheetEntry } from "../../fieldSheets";
import { TIMELINE_WINDOW_MS, timelineWindowRoute } from "../../pivots";
import { makeRecordField } from "../../record";
import { isSid, useSidName } from "../../sidNames";
import { FieldValue, LongValue, ScalarReading } from "./recordValues";

/** Sub-second-precise sibling of a time key (EVTX `timestamp_100ns`) and its raw FILETIME. */
function preciseTime(
  fields: Record<string, unknown>,
  key: string,
  raw: unknown,
): { value: unknown; filetime?: unknown } {
  const base = key === "event_created_at" || key === "time_created" ? "timestamp" : key;
  const precise = fields[`${key}_100ns`] ?? fields[`${base}_100ns`];
  const filetime = fields[`${key}_filetime`] ?? fields[`${base}_filetime`];
  const headerTime = base === "timestamp" ? eventHeaderTime(fields) : undefined;
  if (headerTime) return { value: headerTime, filetime };
  const a = parseInstant(typeof precise === "string" ? precise : null);
  const b = parseInstant(typeof raw === "string" || typeof raw === "number" ? raw : null);
  const same = a && b && Math.floor(a.getTime() / 1000) === Math.floor(b.getTime() / 1000);
  return { value: same ? precise : raw, ...(filetime !== undefined ? { filetime } : {}) };
}

/** Kind chip of a time entry: the row's own `timestamp_kind` for `timestamp`, else the sheet's. */
function timeKindOf(entry: SheetEntry, fields: Record<string, unknown>): string {
  if (entry.key === "timestamp") {
    const own = fields.timestamp_kind ?? fields.timestamp_label;
    if (typeof own === "string" && own) return own;
  }
  return entry.timeKind ?? "";
}

/**
 * One evidence time: "2025-05-29 23:25:26.427 (KST+09:00) · UTC 14:25:26.427", the time-kind
 * chip, FILETIME in the tooltip and the "타임라인 ±5분" button.
 */
export function TimeValue({
  value,
  label,
  kind,
  filetime,
  sourceZone,
  runId,
}: {
  value: unknown;
  label: string;
  kind?: string;
  filetime?: unknown;
  /** WHY: evidence time zone label: a wall clock of undetermined zone is shown as written. */
  sourceZone?: string | null;
  runId: string;
}) {
  const { timezone } = useTimezone();
  const { route, navigate } = useRoute();
  const input = typeof value === "string" || typeof value === "number" ? value : null;
  const kindLabel = kind ? timestampKindLabel(kind) : "";
  const kindChip = kindLabel ? (
    <span className="meta-time-kind" title={`시각 종류: ${kind}`}>
      {kindLabel}
    </span>
  ) : null;
  if (wallClockOf(input, sourceZone) || dateOnlyOf(input)) {
    return (
      <span className="meta-time" title={evidenceTimeTooltip(input, timezone, null, sourceZone)}>
        {exactEvidenceTime(input, timezone, { sourceZone })?.display}
        {kindChip}
      </span>
    );
  }
  const reading = evidenceTime(input, timezone);
  if (!reading) return <ScalarReading raw={value} text={flatValue(value)} />;
  const windowRoute = timelineWindowRoute(runId, reading.iso, TIMELINE_WINDOW_MS, route.tz);
  const raw = typeof filetime === "string" || typeof filetime === "number" ? filetime : null;
  return (
    <span className="meta-time" data-iso={reading.iso}>
      <span className="meta-time-text" title={evidenceTimeTooltip(input, timezone, raw)}>
        <span className="meta-time-local">{reading.local}</span>{" "}
        <span className="meta-time-zone">({reading.zone})</span>
        {reading.utc ? <span className="meta-time-utc"> · {reading.utc}</span> : null}
      </span>
      {kindChip}
      {windowRoute ? (
        <button
          type="button"
          className="meta-clock meta-tl-button"
          aria-label={`${label} 타임라인 ±5분`}
          title="이 시각 전후 5분을 타임라인에서 보기"
          onClick={() => navigate(windowRoute)}
        >
          <Icon name="clock" /> ±5분
        </button>
      ) : null}
    </span>
  );
}

/** A SID with its account name from this run's SAM rows (or the well-known name). */
function SidValue({ sid, runId }: { sid: string; runId: string }) {
  const name = useSidName(runId, sid);
  return (
    <span className="meta-sid">
      <span className="mono">{sid}</span>
      {name ? (
        <span
          className="meta-sid-name"
          title={
            name.source === "sam"
              ? "이 처리 작업의 SAM 계정 행에서 확인"
              : name.source === "sam-rid"
                ? "SAM 계정 행의 RID만 같습니다. 컴퓨터 SID가 기록되지 않아 같은 계정인지 확인되지 않았습니다"
                : "잘 알려진 SID"
          }
        >
          {" "}
          ({name.name}
          {name.source === "sam-rid" ? " · RID만 일치" : ""})
        </span>
      ) : null}
    </span>
  );
}

/** Registry binary data: hex dump + UTF-16LE strings (garbage strings hidden with a note). */
export function BinaryPanel({ value, label }: { value: unknown; label: string }) {
  const bytes = bytesOfHex(value);
  if (!bytes) return <span className="mono viewer-break">{flatValue(value)}</span>;
  const lines = hexDump(bytes);
  const strings = utf16Strings(bytes);
  return (
    <details className="viewer-details meta-binary" data-testid="binary-panel">
      <summary>
        이진 값 {bytes.length.toLocaleString("ko-KR")}바이트
        {strings.length ? ` · UTF-16 문자열 ${strings.length}개` : ""}
      </summary>
      {strings.length ? (
        <ul className="meta-binary-strings" aria-label={`${label} UTF-16 문자열`}>
          {strings.map((text, index) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: strings in byte order
            <li key={index} className="mono">
              {text}
            </li>
          ))}
        </ul>
      ) : (
        <p className="meta-hint">읽을 수 있는 UTF-16 문자열이 없습니다.</p>
      )}
      <pre className="meta-hexdump" title={`${label} 헥스 덤프`}>
        {lines.map((line) => `${line.offset}  ${line.hex.padEnd(47, " ")}  ${line.ascii}`).join("\n")}
      </pre>
      {bytes.length > 4096 ? <p className="meta-hint">앞 4,096바이트만 표시합니다.</p> : null}
    </details>
  );
}

/** Parser `utf16le_strings` inside a value: garbage (binary read as UTF-16) dropped and counted. */
function cleanUtf16(value: unknown, depth = 0): { value: unknown; hidden: number } {
  if (depth > 4) return { value, hidden: 0 };
  if (Array.isArray(value)) {
    let hidden = 0;
    const out = value.map((item) => {
      const cleaned = cleanUtf16(item, depth + 1);
      hidden += cleaned.hidden;
      return cleaned.value;
    });
    return { value: out, hidden };
  }
  if (!isRecord(value)) return { value, hidden: 0 };
  let hidden = 0;
  const out: Record<string, unknown> = {};
  for (const [key, inner] of Object.entries(value)) {
    if (key === "utf16le_strings" && Array.isArray(inner)) {
      const filtered = filterUtf16Strings(inner);
      out[key] = filtered.shown;
      if (filtered.hidden) out.utf16le_strings_hidden = filtered.hidden;
      hidden += filtered.hidden;
      continue;
    }
    const cleaned = cleanUtf16(inner, depth + 1);
    out[key] = cleaned.value;
    hidden += cleaned.hidden;
  }
  return { value: out, hidden };
}

/** The value of one sheet entry, by format. */
export function EntryValue({
  entry,
  fields,
  artifactType,
  runId,
}: {
  entry: SheetEntry;
  fields: Record<string, unknown>;
  artifactType: string | null | undefined;
  runId: string;
}) {
  const raw = entry.raw;
  if (entry.missing) {
    return (
      <span className="meta-missing" data-missing="">
        레코드에 없음
      </span>
    );
  }
  const scalar = typeof raw === "string" || typeof raw === "number" || typeof raw === "boolean";
  const coded = (text: string) => (
    <span className="meta-coded" title={flatValue(raw)} data-raw={flatValue(raw)}>
      {text}
    </span>
  );
  if (entry.format === "time" && scalar) {
    if (
      entry.timeKind === "event" &&
      typeof fields.timestamp_status === "string" &&
      fields.timestamp_status &&
      fields.timestamp_status !== "ok"
    ) {
      return <ScalarReading raw={raw} text={flatValue(raw)} />;
    }
    const { value, filetime } = preciseTime(fields, entry.key, raw);
    return (
      <TimeValue
        value={value}
        label={entry.label}
        kind={timeKindOf(entry, fields)}
        filetime={filetime}
        sourceZone={fieldTimeZone(fields, artifactType, entry.key, raw)}
        runId={runId}
      />
    );
  }
  // Catalogue reading (발신 for outgoing, a Korean type name …); the raw value is the tooltip.
  if (scalar && entry.valueLabel) return coded(entry.valueLabel);
  if (scalar) {
    switch (entry.format) {
      case "eventLevel":
        return coded(eventLevelLabel(raw));
      case "logonType":
        return coded(logonTypeLabel(raw));
      case "recycleBody":
        return coded(recycleBodyLabel(raw));
      case "detectionSeverity":
        return coded(severityLabel(raw));
      case "bytes":
        return coded(bytesLabel(raw));
      case "hex":
        return coded(hexLabel(raw));
      case "number":
        return coded(numberLabel(raw));
      case "sid":
        return isSid(String(raw)) ? <SidValue sid={String(raw)} runId={runId} /> : String(raw);
      case "mono":
      case "url":
      case "path": {
        const field = makeRecordField(entry.key, raw);
        if (field.truncated) return <LongValue field={field} />;
        if (entry.key === "data_hex") return <BinaryPanel value={raw} label={entry.label} />;
        return <span className="mono viewer-break">{field.value}</span>;
      }
      default:
        break;
    }
  }
  const cleaned = cleanUtf16(raw);
  const field = makeRecordField(entry.key, cleaned.value, entry.fromDetails);
  return (
    <>
      <FieldValue field={field} />
      {cleaned.hidden ? (
        <span className="meta-hint" data-testid="utf16-hidden">
          {" "}
          · 비인쇄 문자가 많은 UTF-16 문자열 {cleaned.hidden}개는 숨겼습니다(이진 데이터를 문자로 읽은 값).
        </span>
      ) : null}
    </>
  );
}
