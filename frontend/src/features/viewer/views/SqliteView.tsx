import { useState } from "react";
import {
  fetchSqliteDeletedRows,
  fetchSqliteTable,
  fetchSqliteWalPreview,
  type SourcePreview,
  type SqliteDeletedRows,
  type SqliteSidecarStateProfile,
  type SqliteWalPreview,
} from "../../../api/viewer";
import { errorText, useAsync } from "../useAsync";
import { ViewerSkeleton } from "../ViewerSkeleton";

export const SQLITE_PAGE_SIZE = 200;

function formatCell(value: unknown) {
  if (value === undefined) return "—";
  if (value === null)
    return (
      <em className="viewer-note" title="SQL NULL: 값 없음">
        NULL
      </em>
    );
  if (value === "")
    return (
      <em className="viewer-note" title="길이가 0인 텍스트">
        빈 문자열
      </em>
    );
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

function WalBanner({
  runId,
  path,
  profile,
  journalNote,
}: {
  runId: string;
  path: string;
  profile: SqliteSidecarStateProfile;
  journalNote?: string;
}) {
  const [wal, setWal] = useState<{ busy: boolean; data: SqliteWalPreview | null; error: string | null }>({
    busy: false,
    data: null,
    error: null,
  });
  const sidecars = profile.sidecars || {};
  const detected = profile.detected_sidecars || [];
  const requiresReview = Boolean(profile.requires_wal_review);
  const load = async () => {
    setWal({ busy: true, data: null, error: null });
    try {
      setWal({ busy: false, data: await fetchSqliteWalPreview(runId, path), error: null });
    } catch (error) {
      setWal({ busy: false, data: null, error: errorText(error) });
    }
  };
  const header = sidecars.wal?.header;
  return (
    <section
      className={`sqlite-wal${requiresReview ? " is-warning" : ""}`}
      aria-label="SQLite 사이드카(WAL) 상태"
      data-testid="sqlite-wal-banner"
    >
      <p className="sqlite-wal-title">
        {requiresReview
          ? journalNote
            ? "이 DB 옆에 저널 파일이 있습니다."
            : "WAL/저널 사이드카가 있습니다. 아래 행은 체크포인트 전 변경을 포함하지 않을 수 있습니다."
          : "WAL/SHM/저널 사이드카가 발견되지 않았습니다."}
      </p>
      {journalNote ? <p>{journalNote}</p> : null}
      <p className="viewer-note">
        WAL {sidecars.wal?.exists ? "있음" : "없음"} · SHM {sidecars.shm?.exists ? "있음" : "없음"} · 롤백
        저널 {sidecars.rollback_journal?.exists ? "있음" : "없음"}
        {detected.length ? ` · 발견: ${detected.join(", ")}` : ""}
        {sidecars.wal?.exists && header
          ? ` · WAL 헤더 ${header.status || "미해석"}, 페이지 ${header.page_size ?? "?"}, 추정 프레임 ${header.estimated_frame_count ?? "?"}`
          : ""}
      </p>
      {sidecars.wal?.exists ? (
        <button type="button" className="button" onClick={load} disabled={wal.busy}>
          {wal.busy ? "WAL 읽는 중…" : "WAL 프레임 미리보기"}
        </button>
      ) : null}
      {wal.error ? <p className="error-text">WAL 미리보기 실패: {wal.error}</p> : null}
      {wal.data ? (
        <div className="sqlite-wal-frames">
          <p className="viewer-note">
            상태 {wal.data.wal.status || "알 수 없음"} · 추정 프레임 {wal.data.wal.estimated_frame_count ?? 0}{" "}
            · 미리보기 {wal.data.wal.preview_frame_count ?? wal.data.wal.frames?.length ?? 0} · 삭제 후보{" "}
            {wal.data.recovery_scope?.deleted_record_candidate_count ?? 0}건 (신뢰 도구 검증 전에는 단서로만
            사용)
          </p>
          {wal.data.wal.header?.checksum_valid === false ? (
            <p className="viewer-note">
              WAL 헤더의 체크섬이 맞지 않아 SQLite는 이 WAL의 프레임을 하나도 적용하지 않습니다.
            </p>
          ) : (wal.data.wal.frames || []).some((frame) => frame.checksum_valid === false) ? (
            <p className="viewer-note">
              체크섬이 맞지 않는 프레임부터는 SQLite가 적용하지 않습니다(손상되었거나 이전 WAL의 남은 내용).
            </p>
          ) : null}
          <table className="data-table viewer-table">
            <thead>
              <tr>
                <th scope="col">프레임</th>
                <th scope="col">페이지</th>
                <th scope="col">커밋</th>
                <th scope="col">솔트 일치</th>
                <th scope="col">체크섬 일치</th>
              </tr>
            </thead>
            <tbody>
              {(wal.data.wal.frames || []).map((frame) => (
                <tr key={frame.frame_index}>
                  <td>{frame.frame_index}</td>
                  <td>{frame.page_number}</td>
                  <td>{frame.is_commit_frame ? "예" : "아니오"}</td>
                  <td>{frame.salt_matches_header ? "예" : "아니오"}</td>
                  <td>
                    {frame.checksum_valid === undefined ? "미확인" : frame.checksum_valid ? "예" : "아니오"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </section>
  );
}

const DELETED_ROW_STATES = {
  deleted: "지금 없는 행",
  "older-version": "같은 번호의 행이 지금 다른 값으로 있음",
  "deleted-or-changed": "지워졌거나 값이 바뀐 행(번호가 덮어써짐)",
  "unknown-origin": "어느 표의 행인지 확인할 수 없음. 앱이 표를 없애거나 다시 만들 때 남은 사본일 수 있음",
};

function deletedRowNotes(row: SqliteDeletedRows["rows"][number]) {
  const notes = [DELETED_ROW_STATES[row.deleted_row_state]];
  if (row.same_content_rowid !== null) notes.push(`같은 내용이 지금 rowid ${row.same_content_rowid}에 있음`);
  return notes.join(" · ");
}

function DeletedRows({ runId, path }: { runId: string; path: string }) {
  const [found, setFound] = useState<{
    busy: boolean;
    data: SqliteDeletedRows | null;
    error: string | null;
  }>({ busy: false, data: null, error: null });
  const load = async () => {
    setFound({ busy: true, data: null, error: null });
    try {
      setFound({ busy: false, data: await fetchSqliteDeletedRows(runId, path), error: null });
    } catch (error) {
      setFound({ busy: false, data: null, error: errorText(error) });
    }
  };
  const data = found.data;
  return (
    <section className="sqlite-wal" aria-label="지워진 행">
      <button
        type="button"
        className="viewer-button"
        data-testid="sqlite-view.button.deleted-rows"
        onClick={load}
        disabled={found.busy}
      >
        {found.busy ? "지워진 행을 찾는 중…" : "지워진 행 찾기"}
      </button>
      {found.error ? <p className="viewer-error">지워진 행을 찾지 못했습니다: {found.error}</p> : null}
      {data ? (
        <div className="sqlite-wal-frames">
          <p className="viewer-note">
            DB 파일의 빈 자리에 남은 행 {data.rows.length.toLocaleString("ko-KR")}개를 찾았습니다. 표의 행이
            아닙니다. 다른 행의 조각이 섞였을 수 있으니 중요한 행은 파일 위치에서 헥스로 확인하세요.
            카드 번호·긴 토큰·로그인으로 보이는 값은 가립니다.
            {data.unclear_count
              ? ` 행인지 분명하지 않은 흔적 ${data.unclear_count.toLocaleString("ko-KR")}개는 넣지 않았습니다.`
              : ""}
          </p>
          {data.limits_ko.map((limit) => (
            <p className="viewer-warning" key={limit}>
              {limit}
            </p>
          ))}
          {data.rows.length ? (
            <div className="viewer-table-wrap">
              <table className="viewer-table">
                <thead>
                  <tr>
                    <th scope="col">표</th>
                    <th scope="col">rowid</th>
                    <th scope="col">상태</th>
                    <th scope="col">값</th>
                    <th scope="col">파일 위치</th>
                  </tr>
                </thead>
                <tbody>
                  {data.rows.map((row) => (
                    <tr key={row.source_offset}>
                      <td>
                        {row.table_name || (
                          <>
                            <strong>모름</strong>
                            <br />
                            모양이 맞는 표: {row.fitting_tables.join(", ")}
                            {row.columns_if_table.length
                              ? ` (이 표라면 열 순서: ${row.columns_if_table.join(", ")})`
                              : ""}
                          </>
                        )}
                      </td>
                      <td>{row.rowid === null ? "확인 불가" : String(row.rowid)}</td>
                      <td>
                        {row.lost_columns.length ? <strong>일부만 </strong> : ""}
                        {deletedRowNotes(row)}
                      </td>
                      <td>
                        <dl className="sqlite-deleted-values">
                          {Object.entries(row.values).map(([name, value]) => (
                            <div key={name}>
                              <dt>{name}</dt>
                              <dd>
                                {row.lost_columns.includes(name) ? (
                                  <em className="viewer-note">확인 불가(덮어써짐)</em>
                                ) : (
                                  formatCell(value)
                                )}
                              </dd>
                            </div>
                          ))}
                        </dl>
                      </td>
                      <td>
                        {row.source_offset.toLocaleString("ko-KR")} (페이지 {row.page_number})
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}

interface SqliteViewProps {
  runId: string;
  preview: SourcePreview;
  highlight?: { table?: string; rowid?: number };
  /** A record row: say when its own row cannot be located instead of implying the shown rows are it. */
  record?: boolean;
}

export function SqliteView({ runId, preview, highlight, record }: SqliteViewProps) {
  const sqlite = preview.sqlite || {};
  const tables = sqlite.tables || [];
  const hiddenTables = Math.max(0, (sqlite.table_count ?? tables.length) - tables.length);
  // The record's table: listed, or possibly one of the tables past the preview list's limit
  // (the table page answers 404 when it is not there). Never another table in its place (D30-2).
  const locatedTable =
    highlight?.table && (hiddenTables > 0 || tables.some((t) => t.name === highlight.table))
      ? highlight.table
      : null;
  const [table, setTable] = useState<string | null>(locatedTable ?? tables[0]?.name ?? null);
  const [offset, setOffset] = useState(0);
  const sidecar = sqlite.sidecar_state_profile || sqlite.database_metadata?.sidecar_state_profile;
  const page = useAsync(table ? `${preview.path}|${table}|${offset}` : null, (signal) =>
    fetchSqliteTable(runId, preview.path, table as string, offset, SQLITE_PAGE_SIZE, signal),
  );

  return (
    <div className="sqlite-view">
      {sidecar && Object.keys(sidecar).length ? (
        <WalBanner
          runId={runId}
          path={preview.path}
          profile={sidecar}
          journalNote={sqlite.database_metadata?.sqlite_snapshot?.journal_note_ko}
        />
      ) : null}
      <DeletedRows key={preview.path} runId={runId} path={preview.path} />
      {!tables.length ? (
        <p className="viewer-empty">{sqlite.error || "사용자 테이블이 없는 SQLite 데이터베이스입니다."}</p>
      ) : (
        <div className="sqlite-body">
          <nav className="sqlite-tables" aria-label="SQLite 테이블 목록">
            <ul>
              {tables.map((item) => (
                <li key={item.name}>
                  <button
                    type="button"
                    className="sqlite-table-button"
                    aria-current={item.name === table ? "true" : undefined}
                    onClick={() => {
                      setTable(item.name);
                      setOffset(0);
                    }}
                  >
                    <span>{item.name}</span>
                    <small>
                      {(item.rows_status ?? "read") === "read" ? `${item.row_count ?? "?"}행` : "읽지 못함"}
                    </small>
                  </button>
                </li>
              ))}
            </ul>
            {hiddenTables ? (
              <p className="viewer-note">
                테이블 {hiddenTables}개는 미리보기 목록 한도(8개)를 넘어 표시하지 않습니다.
              </p>
            ) : null}
          </nav>
          <section
            className="sqlite-rows"
            aria-label={table ? `${table} 테이블 행` : "테이블 행"}
            aria-busy={page.status === "loading"}
          >
            {record && !locatedTable ? (
              <p className="viewer-warning" role="note" data-testid="sqlite-record-unlocated">
                {highlight?.table
                  ? `선택한 레코드의 표 '${highlight.table}'를 이 데이터베이스에서 찾지 못했습니다.`
                  : "선택한 레코드에 표·행 위치가 기록되지 않았습니다."}{" "}
                아래 행은 데이터베이스의 다른 레코드이며 선택한 레코드가 아닐 수 있습니다.
              </p>
            ) : null}
            {record &&
            locatedTable &&
            table === locatedTable &&
            highlight?.rowid !== undefined &&
            page.status === "ok" &&
            !page.data.rows.some((row) => String(row.rowid) === String(highlight.rowid)) ? (
              <p className="viewer-warning" role="note" data-testid="sqlite-record-unlocated">
                선택한 행(rowid {highlight.rowid})은 이 페이지에 없습니다. 행 위치를 확인하지 못했으니 아래
                행을 선택한 레코드로 보지 마세요.
              </p>
            ) : null}
            {page.status === "loading" ? <ViewerSkeleton label="행을 불러오는 중…" shape="table" /> : null}
            {page.status === "error" ? (
              <p className="error-text">테이블을 읽지 못했습니다: {page.error}</p>
            ) : null}
            {page.status === "ok" ? (
              <>
                <div className="sqlite-pager">
                  <span>
                    {page.data.pagination.returned
                      ? `${(offset + 1).toLocaleString("ko-KR")}–${(offset + page.data.pagination.returned).toLocaleString("ko-KR")}`
                      : "0"}{" "}
                    /{" "}
                    {page.data.pagination.total === null
                      ? "?"
                      : page.data.pagination.total.toLocaleString("ko-KR")}
                    행
                  </span>
                  <button
                    data-testid="sqlite-view.button.set-offset"
                    type="button"
                    className="button"
                    disabled={offset === 0}
                    onClick={() => setOffset(Math.max(0, offset - SQLITE_PAGE_SIZE))}
                  >
                    이전 {SQLITE_PAGE_SIZE}행
                  </button>
                  <button
                    data-testid="sqlite-view.button.set-offset-2"
                    type="button"
                    className="button"
                    disabled={!page.data.pagination.has_next}
                    onClick={() => setOffset(page.data.pagination.next_offset ?? offset + SQLITE_PAGE_SIZE)}
                  >
                    다음 {SQLITE_PAGE_SIZE}행
                  </button>
                </div>
                <p className="viewer-note">
                  PK는 기본 키, rowid는 SQLite 행 식별자입니다. 값 없음(NULL)과 길이가 0인 텍스트를
                  구분합니다. 숫자의 단위나 시각 형식은 앱 스키마를 확인하세요.
                </p>
                <div className="viewer-table-wrap">
                  <table className="data-table viewer-table">
                    <thead>
                      <tr>
                        <th scope="col">rowid</th>
                        {page.data.columns.map((column) => (
                          <th scope="col" key={column}>
                            {column}
                            {page.data.primary_key_columns?.includes(column) ? " (PK)" : ""}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {page.data.rows.map((row) => {
                        const isTarget =
                          highlight?.rowid !== undefined &&
                          table === highlight.table &&
                          String(row.rowid) === String(highlight.rowid);
                        return (
                          <tr
                            key={`${row.row_number}-${row.rowid}`}
                            className={isTarget ? "is-hl-row" : undefined}
                          >
                            <td>{row.rowid === "" ? "—" : String(row.rowid)}</td>
                            {page.data.columns.map((column) => (
                              <td key={column}>{formatCell(row.values[column])}</td>
                            ))}
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </>
            ) : null}
          </section>
        </div>
      )}
    </div>
  );
}
