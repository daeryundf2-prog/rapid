import { useQuery } from "@tanstack/react-query";
import { fetchPcInfo, type PcInfo, type PcSource, type PcUser, type PcValue } from "../../api/pcInfo";
import { shownPath } from "../../state/evidenceView";
import { useArtifactRunRevision, useRoute, useTimezone } from "../../state/hooks";
import { formatGridTime } from "../../utils/time";
import { baseName } from "../grid/columns/common";
import { formatCount } from "../grid/gridUtils";
import { artifactRowRoute } from "../viewer/pivots";
import { CardEmpty, CardError, CardLoading } from "./Card";

const NONE = "기록 없음";
const KIND_LABEL: Readonly<Record<string, string>> = {
  "windows-registry": "레지스트리",
  "windows-os-account": "계정",
  eventlog: "이벤트 로그",
};

type Open = (source: PcSource) => void;

export function PcInfoCard({ runId, enabled }: { runId: string; enabled: boolean }) {
  const { navigate } = useRoute();
  const revision = useArtifactRunRevision(runId);
  const info = useQuery({
    queryKey: ["pc-info", runId, revision],
    queryFn: ({ signal }) => fetchPcInfo(runId, signal),
    enabled,
    staleTime: Number.POSITIVE_INFINITY,
    retry: false,
  });
  if (info.isError) return <CardError error={info.error} />;
  if (!info.data) return <CardLoading />;
  const open: Open = (source) => {
    const route = artifactRowRoute(runId, `artifacts_${source.kind}`, source.index);
    if (route) navigate({ ...route, types: [source.type] });
  };
  return <PcInfoView info={info.data} runId={runId} onOpen={open} />;
}

export function PcInfoView({ info, runId, onOpen }: { info: PcInfo; runId: string; onOpen: Open }) {
  const names = (kinds: string[]) => kinds.map((kind) => KIND_LABEL[kind] ?? kind).join(", ");
  const unread = info.unreadable_outputs.map((item) => item.kind);
  const notes = [
    info.not_collected.length ? `이 처리에서 모으지 않은 기록: ${names(info.not_collected)}.` : "",
    unread.length ? `결과 파일을 끝까지 읽지 못한 기록: ${names(unread)}. 빠진 값이 있을 수 있습니다.` : "",
    info.silent.length
      ? `결과에 PC 정보가 없는 기록: ${names(info.silent)}. 예전 버전으로 처리했거나 원본을 읽지 못한 경우일 수 있습니다. '기록 없음'은 이 결과에 없다는 뜻입니다.`
      : "",
  ].filter(Boolean);
  const lacking = info.not_collected.length + unread.length + info.silent.length > 0;
  return (
    <div className="dash-pc" data-testid="pc-info">
      {notes.map((note) => (
        <p key={note} className="dash-note">
          {note}
        </p>
      ))}
      {info.windows.length === 0 && info.elsewhere.length === 0 ? (
        <CardEmpty>
          {lacking
            ? "위의 기록이 없어 PC 정보를 알 수 없습니다."
            : "Windows PC의 이름, 버전, 사용자를 알려 주는 기록이 없습니다."}
        </CardEmpty>
      ) : null}
      {info.windows.map((windows) => (
        <section key={windows.root} aria-label={`PC 정보 ${shownPath(windows.root, runId)}`}>
          {info.windows.length > 1 ? (
            <h3 className="mono break-all">{shownPath(windows.root, runId)}</h3>
          ) : null}
          <dl className="detail-grid">
            {windows.facts.map((fact) => (
              <div key={fact.id} className="dash-pc-row">
                <dt>{fact.label}</dt>
                <dd>
                  {fact.values.length ? (
                    fact.values.map((value) => (
                      <ValueLine key={value.text} value={value} time={fact.time} onOpen={onOpen} />
                    ))
                  ) : (
                    <span className="dash-note">{NONE}</span>
                  )}
                  {fact.note ? <span className="dash-note">{fact.note}</span> : null}
                </dd>
              </div>
            ))}
          </dl>
          <UserTable users={windows.users} onOpen={onOpen} />
        </section>
      ))}
      {info.elsewhere.length ? (
        <dl className="detail-grid">
          {info.elsewhere.map((fact) => (
            <div key={fact.id} className="dash-pc-row">
              <dt>{fact.label}</dt>
              <dd>
                {fact.values.map((value) => (
                  <ValueLine key={value.text} value={value} time={fact.time} onOpen={onOpen} />
                ))}
              </dd>
            </div>
          ))}
        </dl>
      ) : null}
    </div>
  );
}

function ValueLine({ value, time, onOpen }: { value: PcValue; time: boolean; onOpen: Open }) {
  const { timezone } = useTimezone();
  const text = time ? formatGridTime(value.text, timezone) : value.text;
  return (
    <div className="dash-pc-value">
      <span title={time ? value.text : undefined}>{text}</span>
      {value.count ? <span className="dash-note"> {formatCount(value.count)}건</span> : null}
      {value.backup_only ? <span className="dash-note"> 백업본에만 있는 이전 값</span> : null}
      {value.by_name ? <span className="dash-note"> 계정과 이름만 같음</span> : null}{" "}
      <Sources sources={value.sources} of={text} onOpen={onOpen} />
    </div>
  );
}

function Sources({ sources, of, onOpen }: { sources: PcSource[]; of: string; onOpen: Open }) {
  return (
    <details className="dash-pc-sources">
      <summary aria-label={`${of}의 근거 ${sources.length}곳`}>근거 {formatCount(sources.length)}</summary>
      <ul>
        {sources.map((source) => (
          <li key={`${source.kind}-${source.index}`}>
            <button
              type="button"
              className="dash-link"
              title={source.key_path || source.path}
              onClick={() => onOpen(source)}
            >
              {KIND_LABEL[source.kind] ?? source.kind} {baseName(source.path)}
              {source.backup ? " (백업본)" : ""} 열기
            </button>
          </li>
        ))}
      </ul>
    </details>
  );
}

function userState(user: PcUser): string {
  return [
    user.admin ? "관리자" : "",
    user.builtin && user.account ? "Windows 기본 계정" : "",
    user.disabled ? "사용 안 함" : "",
    user.note,
  ]
    .filter(Boolean)
    .join(", ");
}

function UserTable({ users, onOpen }: { users: PcUser[]; onOpen: Open }) {
  const { timezone } = useTimezone();
  if (users.length === 0) return <p className="dash-note">사용자: {NONE}</p>;
  return (
    <div className="dash-pc-users">
      <table className="data-table" aria-label="이 PC의 사용자">
        <thead>
          <tr>
            <th scope="col">사용자</th>
            <th scope="col">구분</th>
            <th scope="col">마지막 로그온</th>
            <th scope="col" className="num">
              로그온
            </th>
            <th scope="col">사용자 폴더</th>
          </tr>
        </thead>
        <tbody>
          {users.map((user) => (
            <tr key={user.sid || user.folders[0]?.text || user.names[0]?.text}>
              <td title={user.sid || undefined}>
                {user.names.length ? (
                  user.names.map((value) => (
                    <ValueLine key={value.text} value={value} time={false} onOpen={onOpen} />
                  ))
                ) : (
                  <span className="dash-note">이름 기록 없음{user.sid ? ` (${user.sid})` : ""}</span>
                )}
              </td>
              <td>{userState(user) || "—"}</td>
              <td>{user.last_logon_at ? formatGridTime(user.last_logon_at, timezone) : NONE}</td>
              <td className="num">
                {user.logon_count === null ? "—" : `${formatCount(user.logon_count)}회`}
              </td>
              <td>
                {user.folders.length
                  ? user.folders.map((value) => (
                      <ValueLine key={value.text} value={value} time={false} onOpen={onOpen} />
                    ))
                  : NONE}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
