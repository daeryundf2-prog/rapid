import { shownValue } from "../../../state/evidenceView";
import { Fact } from "./meta/Fact";

type Fields = Readonly<Record<string, unknown>>;

function text(value: unknown): string | null {
  if (typeof value === "string" && value.trim()) return value;
  if (typeof value === "bigint" || Number.isSafeInteger(value)) return String(value);
  return null;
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
  const explicitRole = [
    "explicit-export-fields",
    "export-party-roles",
    "counterpart-and-direction",
    "counterpart-only",
  ].includes(text(fields.message_role_basis) ?? "");
  const counterpart = text(fields.counterpart);
  const written = text(fields.direction_written);
  const facts: [string, string | null][] = [
    ["앱", text(fields.service)],
    ["대화방", text(fields.conversation_title) ?? text(fields.conversation_id)],
    [explicitRole ? "발신 필드" : "수집 결과의 발신 값", text(fields.sender) ?? fallback],
    [explicitRole ? "수신 필드" : "수집 결과의 수신 값", text(fields.recipient) ?? fallback],
    ["상대", counterpart],
    [
      "방향",
      fields.direction !== "unknown"
        ? text(fields.direction)
        : written
          ? `알 수 없음 (방향으로 읽지 못한 값: ${written})`
          : "알 수 없음 (내보내기에 방향이 적혀 있지 않습니다)",
    ],
    ["메시지에 기록된 시각", time],
    ["원본 시각 값", rawTime && rawTime !== time ? rawTime : null],
    ["메시지 ID", text(fields.message_id)],
    ["첨부 참조(파일 내용 아님)", text(fields.attachment_name) ?? text(fields.media_reference)],
    ["원본 내보내기 파일", text(shownValue(fields.source_path))],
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
            {body ? "내보내기에 기록된 본문입니다." : "본문 일부만 확인됩니다. 인용 전에 원본을 확인하세요."}
          </p>
        </>
      ) : (
        <p>
          {partial
            ? "전체 레코드 확인 전에는 본문 유무를 판단할 수 없습니다."
            : "수집 결과에 본문이 기록되지 않았습니다."}
        </p>
      )}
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
      {!explicitRole ? (
        <p className="meta-hint">
          이전 수집 결과에는 발신·수신 값의 근거가 표시되지 않습니다. 원본 내보내기와 대조하세요.
        </p>
      ) : null}
    </section>
  );
}
