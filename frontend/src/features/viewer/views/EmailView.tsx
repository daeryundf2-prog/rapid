import { useState } from "react";
import { announce } from "../../../a11y";
import {
  type EmailAttachment,
  type EmailAttachmentPackage,
  type EmailMessage,
  type EnclosedAttachment,
  fetchEmailAttachment,
  type SourcePreview,
  saveEmailAttachment,
} from "../../../api/viewer";
import { useTimezone } from "../../../state/hooks";
import { formatGridTime } from "../../../utils/time";
import { mailTimeZone, UNTITLED_MAIL } from "../../grid/columns/mail";
import { errorText } from "../useAsync";
import { highlight, keywordPattern } from "./Highlight";
import { Fact } from "./meta/Fact";
import { RedactionNote } from "./RedactionNote";

function formatBytes(size: number | null | undefined): string {
  if (size == null) return "크기 모름";
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  return `${(size / 1024 / 1024).toFixed(1)} MB`;
}

function attachmentKey(messageIndex: number, attachment: EmailAttachment | EnclosedAttachment): string {
  const within = "within" in attachment ? attachment.within : [];
  return [messageIndex, ...within, attachment.index].join(":");
}

interface EmailViewProps {
  runId: string;
  preview: SourcePreview;
  terms: string[];
  onCopy: (text: string, sentence: string) => void;
  /**
   * A record row's own message (`selectedEmailMessage`), or why it cannot be shown. Set: only that
   * message is shown — never another message of the mailbox in its place (D30-22); the whole
   * mailbox is an explicit click. Unset (a mail file opened as a file): every parsed message.
   */
  selection?: { message: EmailMessage } | { reason: string };
}

export function EmailView({ runId, preview, terms, onCopy, selection }: EmailViewProps) {
  const email = preview.email || {};
  const messages = email.messages || [];
  const diagnostics = email.parse_diagnostics || {};
  const pattern = keywordPattern(terms);
  const partial = Boolean(
    diagnostics.source_truncated ||
      diagnostics.message_limit_reached ||
      Number(diagnostics.message_size_truncated_count || 0) > 0,
  );
  const [packages, setPackages] = useState<Record<string, EmailAttachmentPackage | string>>({});
  const [saving, setSaving] = useState<string | null>(null);
  const [showAll, setShowAll] = useState(false);
  const { timezone } = useTimezone();
  const single = messages.length === 1;
  const wholeMailbox = !selection || showAll;
  const threads = wholeMailbox && !single ? (email.conversation_view?.threads ?? []) : [];
  const shown = wholeMailbox
    ? messages
    : "message" in selection
      ? [selection.message]
      : ([] as EmailMessage[]);

  const isoOf = new Map(messages.map((message) => [message.date, message.date_iso]));
  const shownDate = (iso: string | undefined) => formatGridTime(iso, timezone, mailTimeZone(iso));

  const loadPackage = async (messageIndex: number, attachmentIndex: number) => {
    const key = `${messageIndex}:${attachmentIndex}`;
    try {
      const pkg = await fetchEmailAttachment(runId, preview.path, messageIndex, attachmentIndex);
      setPackages((current) => ({ ...current, [key]: pkg }));
      const citation = pkg.copy_safe_citation?.text;
      if (citation) onCopy(citation, "첨부 인용을 복사했습니다.");
    } catch (error) {
      setPackages((current) => ({ ...current, [key]: errorText(error) }));
    }
  };

  const saveAttachment = async (messageIndex: number, attachment: EmailAttachment | EnclosedAttachment) => {
    const key = attachmentKey(messageIndex, attachment);
    setSaving(key);
    try {
      const saved = await saveEmailAttachment(
        runId,
        preview.path,
        messageIndex,
        attachment.index,
        attachment.filename || `첨부 ${attachment.index}`,
        "within" in attachment ? attachment.within : [],
      );
      if (saved.sha256) {
        setPackages((current) => ({ ...current, [key]: { hashes: { sha256: saved.sha256 as string } } }));
      }
      announce(
        `첨부를 저장했습니다: ${saved.filename}${saved.recorded ? "" : ". 내보내기 기록은 남기지 못했습니다"}`,
      );
    } catch (error) {
      setPackages((current) => ({ ...current, [key]: errorText(error) }));
    } finally {
      setSaving(null);
    }
  };

  if (!messages.length) {
    return <p className="viewer-empty">{email.error || "메일 메시지를 찾지 못했습니다."}</p>;
  }

  return (
    <div className="email-view">
      {partial ? (
        <p className="viewer-warning" role="note">
          메일함 일부만 해석했습니다(크기·개수 한도). 전체 메일함으로 단정하지 마세요.
        </p>
      ) : null}
      {single && !(selection && "reason" in selection) ? null : wholeMailbox ? (
        <p className="viewer-note">
          메시지 {email.message_count ?? messages.length}개
          {threads.length ? ` · 대화 ${threads.length}개` : ""}
        </p>
      ) : (
        <p
          className={"reason" in selection ? "viewer-warning" : "viewer-note"}
          role="note"
          data-testid="email-selection"
        >
          {"reason" in selection
            ? `${selection.reason} 메일함의 다른 메시지는 대신 표시하지 않습니다. 레코드는 기록 탭에서 확인하세요.`
            : `선택한 레코드의 메시지(${selection.message.index}번째)만 표시합니다.`}{" "}
          <button type="button" className="button" onClick={() => setShowAll(true)}>
            메일함 전체 보기
          </button>
        </p>
      )}
      {preview.redacted ? <RedactionNote /> : null}
      {/*
        "메일이 어떻게 왔다갔다했는지": the server already groups the mailbox into threads
        (email.build_email_conversation_viewer) and the viewer ignored the whole payload. Each row
        is one conversation with who was in it, when it started and ended, and how many files moved.
      */}
      {threads.length ? (
        <details className="email-threads" open={threads.length <= 12} data-testid="email-threads">
          <summary>대화 {threads.length}개: 누가, 언제부터 언제까지</summary>
          <ol>
            {threads.map((thread, order) => (
              <li key={thread.thread_id ?? `${thread.subject}-${order}`}>
                <b>{thread.subject || UNTITLED_MAIL}</b>
                <span className="email-thread-meta">
                  메시지 {thread.message_count ?? thread.message_order?.length ?? 0}개
                  {thread.attachment_count ? ` · 첨부 ${thread.attachment_count}개` : ""}
                  {thread.first_date
                    ? ` · ${shownDate(isoOf.get(thread.first_date)) || thread.first_date}`
                    : ""}
                  {thread.last_date && thread.last_date !== thread.first_date
                    ? ` → ${shownDate(isoOf.get(thread.last_date)) || thread.last_date}`
                    : ""}
                </span>
                {thread.participants?.length ? (
                  <span className="email-thread-people">{thread.participants.join(", ")}</span>
                ) : null}
              </li>
            ))}
          </ol>
        </details>
      ) : null}
      {shown.map((message) => (
        <article key={message.index} className="email-message" aria-label={message.subject || UNTITLED_MAIL}>
          {wholeMailbox && !single ? (
            <h3 className="viewer-subtitle">{highlight(message.subject || UNTITLED_MAIL, pattern)}</h3>
          ) : null}
          <dl className="viewer-dl">
            <Fact term="보낸 사람">{message.from || "—"}</Fact>
            <Fact term="받는 사람">{message.to || "—"}</Fact>
            {message.cc ? <Fact term="참조">{message.cc}</Fact> : null}
            {/* 숨은 참조: who else got it, the first question of a leak case. */}
            {message.bcc ? <Fact term="숨은 참조">{message.bcc}</Fact> : null}
            <Fact term="날짜">
              {shownDate(message.date_iso) || message.date || "—"}{" "}
              {message.date_iso && message.date ? (
                <small className="email-raw-date" title="Date 헤더 원문">
                  {message.date}
                </small>
              ) : null}
            </Fact>
            {message.message_id ? (
              <Fact term="Message-ID" className="mono">
                {message.message_id}
              </Fact>
            ) : null}
            {/* 어떻게 오갔는지: this message answers the one it names. */}
            {message.in_reply_to ? (
              <Fact term="답장 대상" className="mono">
                {message.in_reply_to}
              </Fact>
            ) : null}
          </dl>
          <pre className="viewer-pre email-body">
            {highlight(message.body_preview || "(본문 없음)", pattern)}
          </pre>
          {message.body_truncated ? <p className="viewer-note">본문 앞부분만 표시했습니다.</p> : null}
          {message.message_incomplete_note_ko ? (
            <p className="viewer-note">{message.message_incomplete_note_ko}</p>
          ) : null}
          {/* 드라이브 링크가 언제 나갔는지: the links the body carries, next to that message's date. */}
          {(message.share_links || []).length ? (
            <section aria-label="공유 링크" className="email-share-links">
              <h4>공유 링크 {message.share_links?.length}개</h4>
              <ul>
                {(message.share_links || []).map((link) => (
                  <li key={link.url}>
                    <span className="email-share-host">{link.host}</span>
                    <span className="mono email-share-url">{link.url}</span>
                    <button
                      type="button"
                      className="button"
                      onClick={() =>
                        onCopy(
                          // Every recipient, labelled: a To-only line reads as if no one else got it.
                          `${message.date || ""} ${message.from || ""} → ${[
                            ["To", message.to],
                            ["Cc", message.cc],
                            ["Bcc", message.bcc],
                          ]
                            .filter(([, value]) => value)
                            .map(([label, value]) => `${label}: ${value}`)
                            .join(" ")} : ${link.url}`.trim(),
                          "공유 링크를 발신 정보와 함께 복사했습니다.",
                        )
                      }
                    >
                      링크·발신 복사
                    </button>
                  </li>
                ))}
              </ul>
            </section>
          ) : null}
          {(message.attachments || []).length ? (
            <section aria-label="첨부 파일">
              <h4>첨부 {message.attachment_count ?? message.attachments?.length}개</h4>
              <ul className="email-attachments">
                {(message.attachments || []).map((attachment) => {
                  const key = attachmentKey(message.index, attachment);
                  const pkg = packages[key];
                  const shownHash = pkg && typeof pkg !== "string" ? pkg.hashes?.sha256 : undefined;
                  return (
                    <li key={key}>
                      <span>
                        {attachment.filename || attachment.content_type || `첨부 ${attachment.index}`}
                      </span>
                      <small>
                        {attachment.content_type} · {formatBytes(attachment.size)}
                        {attachment.truncated ? " · 첨부 미리보기 잘림" : ""}
                        {attachment.sha256 && !shownHash
                          ? ` · sha256 ${attachment.sha256.slice(0, 16)}…`
                          : ""}
                      </small>
                      {attachment.incomplete_note_ko ? <small>{attachment.incomplete_note_ko}</small> : null}
                      <button
                        type="button"
                        className="button"
                        disabled={saving !== null}
                        aria-label={`${attachment.filename || `첨부 ${attachment.index}`} 저장`}
                        onClick={() => saveAttachment(message.index, attachment)}
                      >
                        {saving === key ? "저장 중" : "저장"}
                      </button>
                      <button
                        type="button"
                        className="button"
                        onClick={() => loadPackage(message.index, attachment.index)}
                      >
                        첨부 인용 복사
                      </button>
                      {typeof pkg === "string" ? <small className="error-text">실패: {pkg}</small> : null}
                      {shownHash ? <small className="mono viewer-break">sha256 {shownHash}</small> : null}
                      {(attachment.enclosed_attachments || []).length ? (
                        <ul
                          className="email-attachments"
                          aria-label={`${attachment.filename || `첨부 ${attachment.index}`} 안의 첨부`}
                        >
                          {(attachment.enclosed_attachments || []).map((inner) => {
                            const innerKey = attachmentKey(message.index, inner);
                            const innerPkg = packages[innerKey];
                            const name = inner.filename || inner.content_type || `첨부 ${inner.index}`;
                            return (
                              <li key={innerKey}>
                                <span>{inner.enclosed_in ? `${inner.enclosed_in} > ${name}` : name}</span>
                                <small>
                                  {inner.content_type}
                                  {` · ${formatBytes(inner.size)}`}
                                </small>
                                <button
                                  type="button"
                                  className="button"
                                  data-testid="email-view.button.save-enclosed-attachment"
                                  disabled={saving !== null}
                                  aria-label={`${name} 저장`}
                                  onClick={() => saveAttachment(message.index, inner)}
                                >
                                  {saving === innerKey ? "저장 중" : "저장"}
                                </button>
                                {typeof innerPkg === "string" ? (
                                  <small className="error-text">실패: {innerPkg}</small>
                                ) : innerPkg?.hashes?.sha256 ? (
                                  <small className="mono viewer-break">sha256 {innerPkg.hashes.sha256}</small>
                                ) : null}
                              </li>
                            );
                          })}
                        </ul>
                      ) : null}
                    </li>
                  );
                })}
              </ul>
            </section>
          ) : null}
        </article>
      ))}
    </div>
  );
}
