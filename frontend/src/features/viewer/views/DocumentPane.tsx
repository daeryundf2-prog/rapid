import { type ReactNode, useId, useRef, useState } from "react";
import { announce } from "../../../a11y";
import {
  type DocumentPaneLook,
  fetchDocumentPane,
  type PageBlock,
  type PaneSlide,
} from "../../../api/documentLook";
import type { SourcePreview } from "../../../api/viewer";
import { SheetGrid } from "../../views/SheetGrid";
import { useAsync } from "../useAsync";

/** WHY: format: the kinds whose shape is read; a PDF has its own pages, and a web page is never drawn from evidence. */
const DRAWN: ReadonlySet<string> = new Set(
  ".doc .docm .docx .dot .dotx .hwp .hwpx .hwt .odt .rtf .pps .ppsx .ppt .pptm .pptx .show .odp .xls .xlsm .xlsx .xlt .cell .csv .tsv".split(
    " ",
  ),
);
const ROWS = [60, 300, 1000];
const COLUMNS = [16, 40, 60];

/** WHY: provenance: a document inside another file has no path of its own, and one with a masked secret is not drawn. */
export function hasPane(preview: SourcePreview): boolean {
  return (
    DRAWN.has(preview.extension.toLowerCase()) &&
    !preview.redacted &&
    !preview.container_path &&
    preview.size > 0
  );
}

/** WHY: evidence: the shape of a document beside its text, which stays what is searched and cited. */
export function DocumentPane({
  runId,
  path,
  below = false,
}: {
  runId: string;
  path: string;
  below?: boolean;
}) {
  const [sheet, setSheet] = useState<number | null>(null);
  const [rows, setRows] = useState(0);
  const [columns, setColumns] = useState(0);
  const id = useId();
  const asked = { sheet, rows: ROWS[rows] ?? 60, columns: COLUMNS[columns] ?? 16 };
  const state = useAsync(`pane|${runId}|${sheet}|${asked.rows}|${asked.columns}|${path}`, (signal) =>
    fetchDocumentPane(runId, path, asked, signal),
  );
  const answer = state.status === "ok" ? state.data : null;
  // WHY: evidence: the last shape stays while the next sheet is read, so that the chooser keeps the keyboard, and one sheet that cannot be drawn does not take the others away.
  const kept = useRef<DocumentPaneLook | null>(null);
  if (answer && answer.shape !== "none") kept.current = answer;
  const look = kept.current;
  const reason = state.status === "error" ? state.error : answer?.shape === "none" ? answer.reason : "";
  const failed = reason ? (
    <p
      className="viewer-note"
      data-testid="document-pane-none"
      id={below && !look ? "document-pane-below" : undefined}
    >
      {look ? ((sheet ?? look.at) === look.at ? "더 넓은 범위를" : "이 시트의 모양을") : "문서 모양을"} 그리지
      못했습니다: {reason}. 글자로 확인하세요.
    </p>
  ) : null;
  if (failed && !look) return failed;
  return (
    <section
      className="document-pane"
      aria-labelledby={id}
      aria-busy={state.status === "loading"}
      data-shape={look?.shape}
      data-testid="document-pane"
      id={below ? "document-pane-below" : undefined}
    >
      <p className="document-pane-head" id={id}>
        <strong>문서 모양</strong> 앞부분 어림
        {look?.mismatch ? ` · 실제 형식은 ${look.kind_name}(이름은 .${look.named})` : ""}
      </p>
      {look?.shape === "sheet" ? (
        <Sheet
          look={look}
          at={sheet ?? look.at ?? 0}
          failed={failed}
          onSheet={(next) => {
            setSheet(next);
            setRows(0);
            setColumns(0);
          }}
          onRows={rows + 1 < ROWS.length ? () => setRows(rows + 1) : undefined}
          onColumns={columns + 1 < COLUMNS.length ? () => setColumns(columns + 1) : undefined}
        />
      ) : look ? (
        <Shape look={look} />
      ) : (
        <div className="document-pane-box document-pane-wait">그리는 중…</div>
      )}
    </section>
  );
}

/** WHY: evidence: a document opened from a search shows the text with the words first, so this says where its shape is. */
export function PaneBelow() {
  return (
    <button
      type="button"
      className="button document-pane-link"
      onClick={() => document.getElementById("document-pane-below")?.scrollIntoView({ block: "start" })}
    >
      문서 모양은 글자 아래에 있습니다
    </button>
  );
}

function Sheet({
  look,
  at,
  failed,
  onSheet,
  onRows,
  onColumns,
}: {
  look: DocumentPaneLook;
  at: number;
  failed: ReactNode;
  onSheet: (sheet: number) => void;
  onRows?: () => void;
  onColumns?: () => void;
}) {
  const shown = look.rows?.length ?? 0;
  const columns = look.columns ?? [];
  const used = (look.rows ?? []).reduce(
    (most, row) => row.cells.reduce((last, cell, place) => (cell && place >= last ? place + 1 : last), most),
    1,
  );
  return (
    <>
      {(look.sheets?.length ?? 0) > 1 ? (
        <label className="document-pane-tools">
          시트
          <select value={at} onChange={(event) => onSheet(Number(event.target.value))}>
            {look.sheets?.map((sheet, index) => (
              // biome-ignore lint/suspicious/noArrayIndexKey: the sheets of one file never move
              <option key={index} value={index}>
                {sheet.name}
                {sheet.hidden ? " (숨긴 시트)" : ""}
              </option>
            ))}
          </select>
          {look.sheets?.[at]?.hidden ? <span className="document-pane-hidden">숨긴 시트</span> : null}
        </label>
      ) : null}
      {at !== (look.at ?? 0) ? (
        // WHY: evidence: the cells of one sheet must not stand under the name of another.
        (failed ?? <div className="document-pane-box document-pane-wait">읽는 중…</div>)
      ) : (
        <>
          {failed}
          <div className="document-pane-box">
            <SheetGrid
              look={{
                columns: columns.slice(0, used),
                rows: look.rows?.map((row) => ({ ...row, cells: row.cells.slice(0, used) })),
              }}
              label={`${look.sheet || "표"} 앞부분`}
            />
          </div>
          <p className="viewer-note">
            {look.more ? `처음 ${shown.toLocaleString("ko-KR")}줄까지입니다. ` : "마지막 줄까지 그렸습니다. "}
            칸은 {columns.at(-1)}까지 읽었습니다
            {used < columns.length ? `(그린 줄에서는 ${columns[used - 1]} 뒤가 비어 있음)` : ""}. 수식은
            계산하지 않고 저장된 값을 보여 줍니다.{look.note ? ` ${look.note}.` : ""}
            <button type="button" className="button" disabled={!look.more || !onRows} onClick={onRows}>
              줄 더 보기
            </button>
            <button type="button" className="button" disabled={!onColumns} onClick={onColumns}>
              칸 더 보기
            </button>
            {look.more && !onRows ? " 그 뒤는 글자나 원본 받기로 확인하세요." : ""}
          </p>
        </>
      )}
    </>
  );
}

function Shape({ look }: { look: DocumentPaneLook }) {
  if (look.shape === "slides") return <Slides slides={look.slides ?? []} count={look.count ?? 0} />;
  return (
    <>
      <div className="document-pane-box document-pane-desk">
        <div className="document-paper">
          <Blocks blocks={look.blocks ?? []} />
        </div>
      </div>
      <p className="viewer-note">
        {look.more ? "앞부분만 그렸습니다. 그 뒤는 글자에서 보세요." : "본문 끝까지 그렸습니다."} 글꼴과 색,
        쪽 나눔은 옮기지 않습니다.{look.note ? ` ${look.note}.` : ""}
      </p>
    </>
  );
}

function Slides({ slides, count }: { slides: PaneSlide[]; count: number }) {
  const [at, setAt] = useState(0);
  const slide = slides[at];
  if (!slide) return null;
  const go = (next: number) => {
    setAt(next);
    const to = slides[next];
    announce(`${next + 1} / ${count}장 ${to?.title ?? ""}${to?.hidden ? ", 숨긴 슬라이드" : ""}`);
  };
  return (
    <>
      <div className="document-pane-tools">
        <button type="button" className="button" disabled={at === 0} onClick={() => go(at - 1)}>
          이전 장
        </button>
        <select aria-label="슬라이드" value={at} onChange={(event) => go(Number(event.target.value))}>
          {slides.map((each, index) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: the slides of one file never move
            <option key={index} value={index}>
              {index + 1}. {each.title || each.lines[0] || "(제목 없음)"}
              {each.hidden ? " (숨긴 슬라이드)" : ""}
            </option>
          ))}
        </select>
        <button
          type="button"
          className="button"
          disabled={at + 1 >= slides.length}
          onClick={() => go(at + 1)}
        >
          다음 장
        </button>
        <span>
          {at + 1} / {count}장
        </span>
        {slide.hidden ? <span className="document-pane-hidden">숨긴 슬라이드</span> : null}
      </div>
      <div className="document-pane-box document-pane-desk">
        <div className="document-slide">
          {slide.title ? <strong>{slide.title}</strong> : null}
          {slide.lines.map((line, index) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: the lines of one slide never move
            <p key={index}>{line}</p>
          ))}
          {slide.picture ? <span className="document-picture">그림 있음</span> : null}
          {!slide.title && !slide.lines.length && !slide.picture ? <p>(글자가 없는 장)</p> : null}
        </div>
      </div>
      <p className="viewer-note">
        발표 순서대로 글자만 옮겼습니다. 자리와 색은 실제와 다릅니다.
        {slide.cut ? " 이 장의 글자가 많아 앞부분만 보입니다." : ""}
        {count > slides.length
          ? ` 처음 ${slides.length.toLocaleString("ko-KR")}장까지만 넘겨 볼 수 있습니다.`
          : ""}
      </p>
    </>
  );
}

function Blocks({ blocks }: { blocks: PageBlock[] }) {
  return blocks.map((block, at) =>
    "rows" in block ? (
      // biome-ignore lint/suspicious/noArrayIndexKey: the blocks of one page never move
      <table key={at}>
        <tbody>
          {block.rows.map((row, line) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: the rows of one table never move
            <tr key={line}>
              {row.map((cell, column) => (
                // biome-ignore lint/suspicious/noArrayIndexKey: the cells of one row never move
                <td key={column} colSpan={cell.colspan} rowSpan={cell.rowspan}>
                  <Blocks blocks={cell.blocks} />
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    ) : (
      // biome-ignore lint/suspicious/noArrayIndexKey: the blocks of one page never move
      <p key={at} data-align={block.align || undefined} data-heading={block.heading || undefined}>
        {block.runs.map(([text, marks], index) => (
          // biome-ignore lint/suspicious/noArrayIndexKey: the runs of one line never move
          <Run key={index} text={text} marks={marks} />
        ))}
      </p>
    ),
  );
}

function Run({ text, marks }: { text: string; marks: string }) {
  if (marks === "g") return <span className="document-picture">{text}</span>;
  let drawn = <>{text}</>;
  if (marks.includes("b")) drawn = <strong>{drawn}</strong>;
  if (marks.includes("i")) drawn = <em>{drawn}</em>;
  if (marks.includes("u")) drawn = <u>{drawn}</u>;
  return drawn;
}
