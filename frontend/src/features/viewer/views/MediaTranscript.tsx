import { useMemo, useRef, useState } from "react";
import {
  downloadTranscriptModel,
  downloadTranscriptReport,
  fetchTranscript,
  generateTranscript,
  type Transcript,
  type TranscriptLanguage,
} from "../../../api/viewer";
import { ErrorText } from "../../case/ErrorText";
import { errorText, useAsync } from "../useAsync";

const TRANSCRIPT_NOTE = "기계가 받아 적은 글, 사람이 들어 확인해야 함";
const PAGE_SIZE = 30;

const ACTIONS = {
  generate: { progress: "이 컴퓨터에서 받아쓰는 중…", failure: "받아쓰기 실패" },
  model: { progress: "한국어 모델을 내려받는 중…", failure: "한국어 모델 받기 실패" },
  report: { progress: "보고서를 내려받는 중…", failure: "받아쓰기 보고서 받기 실패" },
};
type Action = keyof typeof ACTIONS;

type CueNavigation = { canSeek: boolean; onSeek: (seconds: number) => void };

interface MediaTranscriptProps extends CueNavigation {
  runId: string;
  path: string;
  name: string;
}

export function MediaTranscript({ runId, path, name, canSeek, onSeek }: MediaTranscriptProps) {
  const [opened, setOpened] = useState(false);
  const [reload, setReload] = useState(0);
  const status = useAsync(
    opened ? String(reload) : null,
    (signal) => fetchTranscript(runId, path, signal),
    0,
  );
  const [language, setLanguage] = useState<TranscriptLanguage>("ko");
  const [modelReady, setModelReady] = useState(false);
  const [generated, setGenerated] = useState<Transcript | null>(null);
  const [busy, setBusy] = useState<Action | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const tinyasr = modelReady ? "ready" : status.data?.tinyasr;
  const transcript = generated ?? status.data?.transcript;

  const perform = async (action: Action) => {
    setBusy(action);
    setActionError(null);
    try {
      switch (action) {
        case "generate":
          setGenerated(await generateTranscript(runId, path, language));
          break;
        case "model":
          await downloadTranscriptModel(runId);
          setModelReady(true);
          break;
        case "report":
          await downloadTranscriptReport(runId, path, `${name}.transcript.txt`);
          break;
      }
    } catch (error) {
      setActionError(`${ACTIONS[action].failure}: ${errorText(error)}`);
    } finally {
      setBusy(null);
    }
  };

  return (
    <details
      className="viewer-details media-transcript"
      data-testid="media-transcript"
      onToggle={(event) => {
        if (event.currentTarget.open) setOpened(true);
      }}
    >
      <summary>받아쓰기</summary>
      <p className="viewer-warning">{transcript?.note ?? TRANSCRIPT_NOTE}</p>
      {status.status === "loading" ? <p role="status">받아쓰기 상태를 확인하는 중…</p> : null}
      {status.status === "error" ? (
        <>
          <ErrorText key={status.error}>받아쓰기 상태 확인 실패: {status.error}</ErrorText>
          <button type="button" className="button" onClick={() => setReload(reload + 1)}>
            상태 다시 확인
          </button>
        </>
      ) : null}
      {tinyasr ? (
        <>
          <p className="viewer-note">녹음은 이 컴퓨터에서만 처리합니다.</p>
          {tinyasr === "model-missing" ? (
            <p className="viewer-note">
              한국어 모델이 없습니다. ‘한국어 모델 받기’를 누를 때만 인터넷에서 모델을 내려받습니다.
            </p>
          ) : null}
          {tinyasr === "runtime-missing" ? (
            <p className="viewer-note">TinyASR을 실행할 수 없습니다.</p>
          ) : null}
          {language === "auto" || tinyasr !== "ready" ? (
            <p className="viewer-note">
              {language === "auto" ? "언어 자동 감지는" : "대신"} 이 컴퓨터에 설치된 Whisper를 사용합니다.
              Whisper가 없다면 로컬에 설치해야 합니다.
            </p>
          ) : (
            <p className="viewer-note">TinyASR 한국어 모델로 받아씁니다.</p>
          )}
          <div className="media-transcript-actions">
            <label>
              언어
              <select
                value={language}
                onChange={(event) => setLanguage(event.target.value === "auto" ? "auto" : "ko")}
                disabled={busy !== null}
              >
                <option value="ko">한국어</option>
                <option value="auto">자동(Whisper)</option>
              </select>
            </label>
            <button
              type="button"
              className="button"
              data-testid="media-transcript-generate"
              disabled={busy !== null}
              onClick={() => perform("generate")}
            >
              {transcript ? "다시 받아쓰기" : "받아쓰기 시작"}
            </button>
            {tinyasr === "model-missing" ? (
              <button
                type="button"
                className="button"
                data-testid="media-transcript-download-model"
                disabled={busy !== null}
                onClick={() => perform("model")}
              >
                한국어 모델 받기
              </button>
            ) : null}
            {transcript ? (
              <button
                type="button"
                className="button"
                data-testid="media-transcript-download-report"
                disabled={busy !== null}
                onClick={() => perform("report")}
              >
                받아쓰기 보고서 받기
              </button>
            ) : null}
          </div>
          {busy ? <p role="status">{ACTIONS[busy].progress}</p> : null}
          {actionError ? <ErrorText key={actionError}>{actionError}</ErrorText> : null}
          {transcript ? (
            <TranscriptResults
              key={transcript.generated_at}
              transcript={transcript}
              canSeek={canSeek}
              onSeek={onSeek}
            />
          ) : null}
        </>
      ) : null}
    </details>
  );
}

function formatCueTime(seconds: number): string {
  const millis = Math.round(seconds * 1000);
  const hours = Math.floor(millis / 3_600_000);
  const minutes = Math.floor(millis / 60_000) % 60;
  const wholeSeconds = Math.floor(millis / 1000) % 60;
  const clock = [hours, minutes, wholeSeconds].map((part) => String(part).padStart(2, "0")).join(":");
  return `${clock}.${String(millis % 1000).padStart(3, "0")}`;
}

function TranscriptResults({ transcript, canSeek, onSeek }: CueNavigation & { transcript: Transcript }) {
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(0);
  const firstCue = useRef<HTMLButtonElement>(null);
  const needle = query.trim().normalize("NFC").toLowerCase();
  const matches = useMemo(
    () =>
      needle
        ? transcript.segments.filter((segment) =>
            segment.text.normalize("NFC").toLowerCase().includes(needle),
          )
        : transcript.segments,
    [needle, transcript.segments],
  );
  const from = page * PAGE_SIZE;
  const to = Math.min(from + PAGE_SIZE, matches.length);
  const engine = transcript.engine === "tinyasr" ? "TinyASR" : "Whisper";

  return (
    <>
      <p className="viewer-note">
        생성 시각 <time dateTime={transcript.generated_at}>{transcript.generated_at}</time> · {engine}{" "}
        {transcript.engine_version} · {transcript.language}
      </p>
      <details className="viewer-details">
        <summary>모델 및 해시</summary>
        <dl className="viewer-dl">
          <dt>모델</dt>
          <dd>{transcript.model}</dd>
          <dt>원본 SHA-256</dt>
          <dd className="mono viewer-break">{transcript.source_sha256}</dd>
          <dt>모델 SHA-256</dt>
          <dd className="mono viewer-break">{transcript.model_sha256}</dd>
          {transcript.vad_sha256 ? (
            <>
              <dt>음성 감지 모델 SHA-256</dt>
              <dd className="mono viewer-break">{transcript.vad_sha256}</dd>
            </>
          ) : null}
        </dl>
      </details>
      {transcript.segments.length === 0 ? (
        <p className="viewer-note">감지된 말소리가 없습니다. 원본을 들어 확인하세요.</p>
      ) : (
        <>
          <div className="media-transcript-actions">
            <label>
              받아쓰기 검색
              <input
                type="search"
                value={query}
                onKeyDown={(event) => {
                  // Enter also confirms Korean IME composition; leave it alone in that case.
                  if (
                    event.key === "Enter" &&
                    !event.nativeEvent.isComposing &&
                    event.nativeEvent.keyCode !== 229 &&
                    firstCue.current
                  ) {
                    event.preventDefault();
                    firstCue.current.focus();
                  }
                }}
                onChange={(event) => {
                  setQuery(event.target.value);
                  setPage(0);
                }}
              />
            </label>
          </div>
          <p className="viewer-note" role="status">
            {matches.length ? `${matches.length}개 구간 (${from + 1}~${to})` : "검색 결과가 없습니다."}
          </p>
          {matches.length > 0 && !canSeek ? (
            <p className="viewer-note">뷰어에서 재생할 수 있을 때 구간으로 이동할 수 있습니다.</p>
          ) : null}
          {matches.length ? (
            <ol className="media-cues" aria-label="받아쓰기 구간" start={from + 1}>
              {matches.slice(from, to).map((segment, position) => {
                const cue = (
                  <>
                    <span className="mono">
                      {formatCueTime(segment.start)}–{formatCueTime(segment.end)}
                    </span>{" "}
                    {segment.text}
                    {segment.low_confidence ? <> · 신뢰도 낮음</> : null}
                  </>
                );
                return (
                  // biome-ignore lint/suspicious/noArrayIndexKey: result order disambiguates repeated time ranges
                  <li key={from + position}>
                    {canSeek ? (
                      <button
                        ref={position === 0 ? firstCue : undefined}
                        type="button"
                        className="media-cue"
                        onClick={() => onSeek(segment.start)}
                      >
                        {cue}
                      </button>
                    ) : (
                      <span className="media-transcript-segment">{cue}</span>
                    )}
                  </li>
                );
              })}
            </ol>
          ) : null}
          {matches.length > PAGE_SIZE ? (
            <div className="media-transcript-actions">
              <button
                type="button"
                className="button"
                disabled={from === 0}
                onClick={() => setPage(page - 1)}
              >
                이전 구간
              </button>
              <button
                type="button"
                className="button"
                disabled={to === matches.length}
                onClick={() => setPage(page + 1)}
              >
                다음 구간
              </button>
            </div>
          ) : null}
        </>
      )}
    </>
  );
}
