import { Fragment, useState } from "react";
import { humanizeKey } from "../../fieldSheets";
import { makeRecordField, type RecordField } from "../../record";
import { isRawToken, metaLabel, metaValueLabel, sectionLabels } from "../metaLabels";
import { CopyButton, HashValue } from "./CopyButton";
import { keepFocus, useRestorePendingFocus } from "./pendingFocus";

const HASH_KEYS = new Set(["md5", "sha1", "sha256", "sha512", "sha384", "ssdeep", "imphash"]);

/** Nested objects with more keys than this start collapsed. */
const NESTED_OPEN_MAX = 8;

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isHashBundle(value: Record<string, unknown>): boolean {
  const entries = Object.entries(value);
  return (
    entries.length > 0 && entries.every(([k, v]) => HASH_KEYS.has(k.toLowerCase()) && typeof v === "string")
  );
}

/** A record key: its Korean label (raw key as tooltip), or the raw key in mono when it has none. */
function KeyTerm({ name, label: given }: { name: string; label?: string | null }) {
  // Unknown keys read humanised (snake_case → words); a key that has no readable form stays raw mono.
  const known = given === undefined ? metaLabel(name) : given;
  const human = humanizeKey(name);
  const label = known ?? (human !== name ? human : null);
  return label ? (
    <dt title={name} data-key={name}>
      {label}
    </dt>
  ) : (
    <dt className="mono" data-key={name}>
      {name}
    </dt>
  );
}

/** Nested groups deeper than this render their values as compact text. */
const NESTED_MAX_DEPTH = 3;

/**
 * A nested object as key/value rows: keys get their Korean label at every level (raw key as
 * tooltip, unknown keys in mono), values their Korean reading (예/아니요, 검증 필요 …).
 */
export function NestedValue({
  value,
  name,
  depth = 1,
}: {
  value: Record<string, unknown>;
  name: string;
  depth?: number;
}) {
  if (isHashBundle(value)) {
    return (
      <dl className="viewer-dl viewer-dl-nested">
        {Object.entries(value).map(([k, v]) => (
          <Fragment key={k}>
            <KeyTerm name={k} />
            <dd className="meta-hash-dd">
              <HashValue value={String(v)} label={`${name}.${k}`} />
            </dd>
          </Fragment>
        ))}
      </dl>
    );
  }
  const entries = Object.entries(value);
  const labels = sectionLabels(entries.map(([k]) => k));
  const list = (
    <dl className="viewer-dl viewer-dl-nested">
      {entries.map(([k, v]) => (
        <Fragment key={k}>
          <KeyTerm name={k} label={labels.get(k)} />
          <dd className="viewer-break">
            <NestedEntry name={`${name}.${k}`} value={v} depth={depth} />
          </dd>
        </Fragment>
      ))}
    </dl>
  );
  if (entries.length <= NESTED_OPEN_MAX) return list;
  return (
    <details className="viewer-details">
      <summary>{entries.length}개 항목</summary>
      {list}
    </details>
  );
}

/** One value inside a nested group: a deeper group (to NESTED_MAX_DEPTH), a list, or a scalar. */
function NestedEntry({ name, value, depth }: { name: string; value: unknown; depth: number }) {
  if (depth < NESTED_MAX_DEPTH && isPlainObject(value)) {
    return <NestedValue value={value} name={name} depth={depth + 1} />;
  }
  if (depth < NESTED_MAX_DEPTH && Array.isArray(value) && value.some(isPlainObject)) {
    return <NestedList name={name} items={value} depth={depth + 1} />;
  }
  return <ScalarText name={name} value={value} />;
}

/** A list holding objects: folded "N개 항목", one nested group per item. */
function NestedList({ name, items, depth }: { name: string; items: unknown[]; depth: number }) {
  return (
    <details className="viewer-details">
      <summary>{items.length}개 항목</summary>
      <ol className="viewer-nested-list">
        {items.map((item, index) => (
          // biome-ignore lint/suspicious/noArrayIndexKey: read-only snapshot of a record array
          <li key={index}>
            {isPlainObject(item) ? (
              <NestedValue value={item} name={`${name}[${index}]`} depth={depth} />
            ) : (
              <ScalarText name={`${name}[${index}]`} value={item} />
            )}
          </li>
        ))}
      </ol>
    </details>
  );
}

/**
 * A scalar's reading: its Korean label (raw value as tooltip), a raw parser token in mono, or
 * the plain text. Exported for tests.
 */
export function ScalarReading({ raw, text, name }: { raw: unknown; text: string; name?: string }) {
  const label = metaValueLabel(raw, name);
  if (label) {
    return (
      <span className="meta-value-label" title={String(raw)} data-raw={String(raw)}>
        {label}
      </span>
    );
  }
  if (typeof raw === "string" && isRawToken(raw)) return <span className="mono">{text}</span>;
  return <>{text || "—"}</>;
}

/** A nested / list scalar: short text, or the same fold + full copy as top-level long values. */
export function ScalarText({ name, value }: { name: string; value: unknown }) {
  const field = makeRecordField(name, value);
  if (field.truncated) return <LongValue field={field} />;
  return <ScalarReading raw={value} text={field.value} name={name} />;
}

export function FieldValue({ field }: { field: RecordField }) {
  const { raw } = field;
  if (isPlainObject(raw)) return <NestedValue value={raw} name={field.key} />;
  if (Array.isArray(raw) && raw.some((item) => typeof item === "object" && item !== null)) {
    return <NestedList name={field.key} items={raw} depth={1} />;
  }
  // Scalars and arrays of scalars (comma list) use the flat text; long ones fold (U-C3).
  if (field.truncated) return <LongValue field={field} />;
  return <ScalarReading raw={raw} text={field.value} name={field.key} />;
}

/** A value longer than the clip: folded text + "전체 보기 (N자)" / "접기" + copy of the FULL value. */
export function LongValue({ field }: { field: RecordField }) {
  const [open, setOpen] = useState(false);
  useRestorePendingFocus();
  const focusKey = `longvalue:${field.key}`;
  const count = field.full.length.toLocaleString("ko-KR");
  return (
    <span className="meta-longvalue">
      {open ? (
        <pre className="viewer-break meta-longvalue-full">{field.full}</pre>
      ) : (
        <span>{field.value}</span>
      )}
      <span className="meta-longvalue-actions">
        <button
          type="button"
          className="viewer-button"
          aria-expanded={open}
          aria-label={open ? `${field.key} 접기` : `${field.key} 전체 보기 (${count}자)`}
          data-focus-key={focusKey}
          onClick={() => {
            keepFocus(focusKey);
            setOpen((v) => !v);
          }}
        >
          {open ? "접기" : `전체 보기 (${count}자)`}
        </button>
        <CopyButton text={field.full} label={field.key} />
      </span>
    </span>
  );
}
