import { Fragment } from "react";
import { shownValue } from "../../../state/evidenceView";
import { isRecord } from "../fieldSheets";
import { Fact } from "./meta/Fact";

type Fields = Readonly<Record<string, unknown>>;

function text(value: unknown): string | null {
  if (typeof value === "string" && value.trim()) return value;
  if (typeof value === "number" && Number.isSafeInteger(value)) return String(value);
  return null;
}

/** WHY: evidence view: Earlier texts of an edited or unsent message (`previous_versions`), oldest first. */
function earlierTexts(value: unknown): { key: string; label: string; body: string }[] {
  if (!Array.isArray(value)) return [];
  return value.filter(isRecord).map((item, index) => {
    const part = text(item.part);
    return {
      key: `${part ?? ""}:${index}`,
      label: [
        part ? `부분 ${part}` : null,
        `${text(item.version) ?? index + 1}번째 판`,
        text(item.written_at) ?? "시각 없음",
      ]
        .filter(Boolean)
        .join(" · "),
      body: item.status === "unreadable" ? "읽지 못함" : (text(item.text) ?? "본문 없음"),
    };
  });
}

export function MobileMessagePanel({ fields, partial }: { fields: Fields; partial: boolean }) {
  const body = text(fields.message_text);
  const preview = body ? null : text(fields.message_text_preview);
  const rawTime = text(fields.timestamp_raw);
  const time = text(fields.timestamp);
  const timeStatus = text(fields.timestamp_status);
  const zoneUnknown =
    fields.timestamp_timezone === "local-unknown" ||
    Boolean(time && /^\d{4}-\d\d-\d\dT\d\d:\d\d(?::\d\d(?:\.\d+)?)?$/.test(time));
  const fallback = partial ? "전체 내보내기 레코드 확인 필요" : "미기록";
  const explicitRole = fields.message_role_basis === "explicit-export-fields";
  const fromDatabase = fields.message_role_basis === "source-database-columns";
  const stated = explicitRole ? "필드" : fromDatabase ? "" : null;
  const unsent = fields.deleted_state === "retracted";
  const earlier = earlierTexts(fields.previous_versions);
  const notes = [
    fields.limitation_ko,
    fields.duplicate_note_ko,
    fields.content_differs_note_ko,
    fields.provider_row_note_ko,
    fields.schema_basis_ko,
  ]
    .map(text)
    .filter(Boolean);
  const facts: [string, string | null][] = [
    ["앱", text(fields.service)],
    ["대화방", text(fields.conversation_title) ?? text(fields.conversation_id)],
    [stated === null ? "수집 결과의 발신 값" : `발신 ${stated}`.trim(), text(fields.sender) ?? fallback],
    [stated === null ? "수집 결과의 수신 값" : `수신 ${stated}`.trim(), text(fields.recipient) ?? fallback],
    ["상대(발신·수신 구분 없이 기록됨)", text(fields.counterpart)],
    ["메시지에 기록된 시각", time],
    ["원본 시각 값", rawTime && rawTime !== time ? rawTime : null],
    ["메시지 ID", text(fields.message_id)],
    ["첨부 참조(파일 내용 아님)", text(fields.attachment_name) ?? text(fields.media_reference)],
    ["편집한 시각", text(fields.edited_at)],
    ["전송 취소한 시각", text(fields.retracted_at)],
    [fromDatabase ? "원본 DB" : "원본 내보내기 파일", text(shownValue(fields.source_path))],
    ["원본 표 · 행", fromDatabase ? `${text(fields.source_table)} · ${text(fields.source_row_id)}` : null],
    ["내보내기 레코드 인덱스 (0부터)", text(fields.source_index)],
  ];
  return (
    <section className="meta-record-group" aria-label="모바일 메시지 내용">
      <h4>모바일 메시지 내용</h4>
      {body || preview ? (
        <>
          <div className="viewer-break" dir="auto" style={{ whiteSpace: "pre-wrap" }}>
            {body ?? preview}
          </div>
          <p className="meta-hint">
            {body
              ? fromDatabase
                ? "원본 DB에 기록된 본문입니다."
                : "내보내기에 기록된 본문입니다."
              : "본문 일부만 확인됩니다. 인용 전에 원본을 확인하세요."}
          </p>
        </>
      ) : (
        <p>
          {partial
            ? "전체 레코드 확인 전에는 본문 유무를 판단할 수 없습니다."
            : unsent
              ? "보낸 사람이 전송을 취소해 본문이 없습니다."
              : "수집 결과에 본문이 기록되지 않았습니다."}
        </p>
      )}
      {earlier.length ? (
        <>
          <h5>편집 전 본문</h5>
          <dl className="viewer-dl">
            {earlier.map((item) => (
              <Fragment key={item.key}>
                <dt>{item.label}</dt>
                <dd className="viewer-break" dir="auto" style={{ whiteSpace: "pre-wrap" }}>
                  {item.body}
                </dd>
              </Fragment>
            ))}
          </dl>
        </>
      ) : null}
      <dl className="viewer-dl">
        {facts.map(([label, value]) =>
          value ? (
            <Fact key={label} term={label} className="viewer-break">
              {value}
            </Fact>
          ) : null,
        )}
      </dl>
      {zoneUnknown ? (
        <p className="meta-hint">시간대 미확정. UTC나 표시 시간대로 환산하지 않았습니다.</p>
      ) : null}
      {timeStatus === "invalid-compact-calendar" || timeStatus === "unparsed" ? (
        <p className="meta-hint">원본 시각을 해석하지 못했습니다. 원본 값만 확인하세요.</p>
      ) : null}
      {notes.map((note) => (
        <p key={note} className="meta-hint">
          {note}
        </p>
      ))}
      {stated === null ? (
        <p className="meta-hint">
          이전 수집 결과에는 발신·수신 값의 근거가 표시되지 않습니다. 원본 내보내기와 대조하세요.
        </p>
      ) : null}
    </section>
  );
}
