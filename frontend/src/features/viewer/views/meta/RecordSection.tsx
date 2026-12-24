import type { GridRow } from "../../../../contracts/collection";
import { recordBanners } from "../../banners";
import { eventMeaning, eventTimestampMeaning } from "../../eventMeaning";
import { isRecord, layoutFields, type RecordLayout } from "../../fieldSheets";
import { PARTIAL_COPY_REASON, useFullRecordStatus } from "../../fullRecord";
import { eventRecordXml, hasEventRecord, RECONSTRUCTED_LABEL } from "../../recordXml";
import { MobileMessagePanel } from "../MobileMessagePanel";
import { CopyButton } from "./CopyButton";
import { type ColumnToggle, EntryList } from "./EntryList";
import { BinaryPanel } from "./EntryValue";
import { NestedValue, ScalarText } from "./recordValues";

// ---------------------------------------------------------------------------
// Record view (viewer redesign §1–§9): banners · 핵심 (field sheet) · EventData / values table ·
// 원본 레코드 (reconstructed XML) · 출처 · 기타 필드 — and, at the very bottom of the meta view,
// "내부 검증 정보(증거 아님)" folded.
// ---------------------------------------------------------------------------

/** The record's banners, above everything else (warnings an examiner must read first). */
export function RecordBanners({ row }: { row: GridRow | null }) {
  const banners = recordBanners(row);
  if (!banners.length) return null;
  return (
    <div className="meta-banners" data-testid="record-banners">
      {banners.map((banner) => (
        <p
          key={banner.id}
          className="meta-banner"
          data-tone={banner.tone}
          data-banner={banner.id}
          role={banner.tone === "danger" ? "alert" : "note"}
          title={banner.keys.join(", ")}
        >
          <strong>{banner.title}</strong>
          {banner.detail ? <span> — {banner.detail}</span> : null}
        </p>
      ))}
    </div>
  );
}

const BINARY_TEXT = /^hex(\([0-9a-f]+\))?:/i;

/** EventData / registry values: a name/value table, always visible under 핵심. */
function ValueTable({
  table,
  hints,
}: {
  table: NonNullable<RecordLayout["table"]>;
  hints?: Readonly<Record<string, string>>;
}) {
  return (
    <table className="meta-kv" aria-label={table.label}>
      <thead>
        <tr>
          <th scope="col" className="meta-kv-cell meta-kv-head">
            이름
          </th>
          <th scope="col" className="meta-kv-cell meta-kv-head">
            값
          </th>
        </tr>
      </thead>
      <tbody>
        {table.rows.map((item, index) => {
          const key = item.name.toLowerCase();
          const hint = hints && Object.hasOwn(hints, key) ? hints[key] : undefined;
          return (
            // biome-ignore lint/suspicious/noArrayIndexKey: rows in record order (names may repeat)
            <tr key={index}>
              <th scope="row" className="mono meta-kv-cell meta-kv-name">
                {item.name}
              </th>
              <td className="viewer-break meta-kv-cell">
                {typeof item.value === "string" && BINARY_TEXT.test(item.value) ? (
                  <BinaryPanel value={item.value} label={item.name} />
                ) : isRecord(item.value) ? (
                  <NestedValue value={item.value} name={`${table.key}.${item.name}`} />
                ) : (
                  <ScalarText name={`${table.key}.${item.name}`} value={item.value} />
                )}
                {hint ? <div className="meta-hint">{hint}</div> : null}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

/** "원본 레코드": the EVTX record rebuilt as Event XML (labelled as a reconstruction). */
function RecordXml({ fields }: { fields: Record<string, unknown> }) {
  const xml = eventRecordXml(fields);
  return (
    <details className="viewer-details meta-record-group" data-testid="record-xml">
      <summary>원본 레코드 — {RECONSTRUCTED_LABEL}</summary>
      {/* "헥스에서 레코드 보기" stood here too: 레코드 요약의 원본 위치 열기가 같은 오프셋을 연다. */}
      <p className="meta-hint">
        서버는 원본 XML을 보내지 않습니다. 파서가 해석한 System·EventData 값으로 Event XML을 재구성했습니다.
      </p>
      <span className="meta-xml-actions">
        <CopyButton text={xml} label="재구성 XML" />
      </span>
      <pre className="meta-xml">{xml}</pre>
    </details>
  );
}

const RECORD_INTERPRETATION: Readonly<Record<string, string>> = {
  shortcut:
    "대상 경로·인수·시각은 바로 가기에 저장된 값입니다. 현재 대상의 상태나 실행 여부를 입증하지 않습니다.",
  "prefetch-file":
    "실행 횟수와 시각은 이 프리페치 파일의 기록입니다. 참조 경로가 있다고 해서 모두 열거나 실행했다는 뜻은 아닙니다.",
  "prefetch-reference":
    "파일이 실행 프로그램의 프리페치 참조 목록에 있습니다. 대상 파일을 직접 열거나 실행한 기록은 아닙니다.",
  registry:
    "키 마지막 기록은 키 단위 시각입니다. 어떤 값이 그때 바뀌었는지, 누가 바꿨는지는 이 시각만으로 알 수 없습니다.",
};

/** Decoded record, evidence first: 핵심 · table · 원본 레코드 · 출처 · 기타 필드. */
export function RecordSection({
  row,
  layout,
  runId,
  columns,
}: {
  row: GridRow | null;
  layout: RecordLayout;
  runId: string;
  columns?: ColumnToggle;
}) {
  const fields = layoutFields(row);
  const json = JSON.stringify(isRecord(row?.fields.details) ? row?.fields.details : fields, null, 2);
  // A `view=list` grid row until its full record is loaded: say what is missing, never copy it as the record.
  const partial = useFullRecordStatus(row, runId);
  // WHY: File, chunk and summary artifacts share the event-log sheet but do not carry one event's timestamp provenance.
  const singleEvent =
    row?.ref.collection !== "artifacts" ||
    row.artifactType === "eventlog-event" ||
    row.artifactType === "eventlog-detection";
  const eventRecord =
    singleEvent && (layout.sheet.id === "eventlog-event" || layout.sheet.id === "eventlog-detection");
  const explanation = eventRecord ? eventMeaning(fields) : undefined;
  const interpretation = RECORD_INTERPRETATION[layout.sheet.id];
  return (
    <section aria-labelledby="viewer-record-title" className="meta-record" data-sheet={layout.sheet.id}>
      <h3 className="viewer-subtitle" id="viewer-record-title">
        레코드
        <span className="meta-sheet-label"> · {layout.sheet.label}</span>
        <span className="meta-record-actions">
          <CopyButton
            text={json}
            label="레코드 JSON"
            disabledReason={partial ? PARTIAL_COPY_REASON : undefined}
          />
        </span>
      </h3>
      {partial ? (
        <p className="meta-notice" data-testid="record-partial">
          {partial.status === "failed"
            ? `나머지 항목 ${partial.omitted.length.toLocaleString("ko-KR")}개를 불러오지 못했습니다.`
            : "나머지 항목을 불러오는 중입니다."}
          {partial.status === "failed" ? (
            <details className="viewer-details">
              <summary>자세히</summary>
              {partial.error ? <span className="viewer-break">{partial.error} · </span> : null}
              <span className="mono viewer-break">{partial.omitted.join(", ")}</span>
            </details>
          ) : null}
          {partial.status === "failed" ? (
            <>
              {" "}
              <button type="button" className="viewer-button" onClick={partial.retry}>
                다시 시도
              </button>
            </>
          ) : null}
        </p>
      ) : null}
      {row?.artifactType === "mobile-message" ? (
        <MobileMessagePanel fields={fields} partial={Boolean(partial)} />
      ) : null}
      {eventRecord ? (
        <section aria-label="이벤트 해설" className="meta-record-group">
          <h4>이벤트 해설</h4>
          {explanation ? (
            <>
              <p className="meta-hint">{explanation.meaning}</p>
              <p className="meta-hint">
                <strong>기록 조건:</strong> {explanation.trigger}
              </p>
            </>
          ) : (
            <p className="meta-hint">
              이 ID·제공자·채널 조합은 해설이 없습니다. 아래 원본 값과 메시지를 확인하세요.
            </p>
          )}
          <p className="meta-hint">
            <strong>시각:</strong> {eventTimestampMeaning(fields)}
          </p>
        </section>
      ) : null}
      {layout.core.length ? (
        <section aria-label="레코드 핵심" className="meta-record-group">
          <h4>핵심</h4>
          {interpretation ? <p className="meta-hint">{interpretation}</p> : null}
          <EntryList
            entries={layout.core}
            fields={fields}
            artifactType={row?.artifactType}
            runId={runId}
            columns={columns}
          />
        </section>
      ) : null}
      {layout.table ? (
        <section
          aria-label={`레코드 ${layout.table.label}`}
          className="meta-record-group"
          data-testid="record-table"
        >
          <h4>
            {layout.table.label} {layout.table.rows.length}개
          </h4>
          <ValueTable table={layout.table} hints={explanation?.fields} />
        </section>
      ) : null}
      {hasEventRecord(row?.artifactType, fields) ? <RecordXml fields={fields} /> : null}
      {layout.provenance.length ? (
        <details className="viewer-details meta-record-group" data-testid="record-provenance">
          <summary data-testid="record-section.button.provenance">
            레코드 출처 {layout.provenance.length}개
          </summary>
          <EntryList
            entries={layout.provenance}
            fields={fields}
            artifactType={row?.artifactType}
            runId={runId}
            columns={columns}
          />
        </details>
      ) : null}
      {layout.other.length ? (
        <details className="viewer-details meta-record-group" data-testid="record-other">
          <summary data-testid="record-section.button.other-fields">
            기타 필드 {layout.other.length}개
          </summary>
          <EntryList
            entries={layout.other}
            fields={fields}
            artifactType={row?.artifactType}
            runId={runId}
            columns={columns}
          />
        </details>
      ) : null}
    </section>
  );
}

/** Governance / validation keys: folded at the very bottom, never above evidence. */
export function GovernanceSection({
  layout,
  row,
  runId,
}: {
  layout: RecordLayout;
  row: GridRow | null;
  runId: string;
}) {
  if (!layout.governance.length) return null;
  return (
    <details className="viewer-details meta-record-group meta-governance" data-testid="record-governance">
      <summary>내부 검증 정보(증거 아님) {layout.governance.length}개</summary>
      <p className="meta-hint">
        파서·도구의 자체 점검 항목입니다. 레코드의 내용(증거)이 아니며 보고서의 근거로 쓰지 않습니다.
      </p>
      <EntryList
        entries={layout.governance}
        fields={layoutFields(row)}
        artifactType={row?.artifactType}
        runId={runId}
      />
    </details>
  );
}
