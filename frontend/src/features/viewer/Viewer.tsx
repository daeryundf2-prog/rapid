import { type KeyboardEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { announce, DisabledReason } from "../../a11y";
import {
  fetchSourceMetadata,
  fetchSourcePreview,
  type SourceMetadata,
  type SourcePreview,
} from "../../api/viewer";
import { collapseViewerPane } from "../../commands/builtin";
import { runCommand as runShellCommand } from "../../commands/registry";
import { MiddlePath } from "../../components/MiddlePath";
import type { Command } from "../../contracts/command";
import { Icon } from "../../icons";
import { eventToShortcut, textFieldOwnsKey } from "../../shortcuts";
import { shownPath, useEvidenceView } from "../../state/evidenceView";
import { useAppStore } from "../../state/store";
import { FlagBanner } from "../flags/FlagCell";
import { currentTimezone } from "../grid/columns/common";
import { isMailMessage } from "../grid/columns/mail";
import {
  acknowledgeViewerFocus,
  dispatchCommand,
  getCommand,
  requestViewerFocus,
  setViewerTarget,
  useCommandContext,
  useCommandsVersion,
  useHighlightTerms,
  useRouteFilterKey,
  useViewerFocusRequest,
  useViewerRowContext,
  useViewerTarget,
} from "./adapter";
import { NO_TARGET_REASON, ROWS_FOR_SOURCE_COMMAND, VIEWER_COMMAND_IDS, writeClipboard } from "./commands";
import { DeletedNotice } from "./DeletedNotice";
import { DetailContext } from "./DetailContext";
import { useFullRecordStatus } from "./fullRecord";
import { targetKey } from "./history";
import { ModeTabs, panelId, tabId, tabModes, VIEWER_PANEL_ID } from "./ModeTabs";
import { PivotStrip } from "./PivotStrip";
import { POPOUT_COMMAND_ID } from "./popout/host";
import { RecordHead } from "./RecordHead";
import { recordByteRange } from "./record";
import { type RecordOpen, recordHeadModel } from "./recordHeadModel";
import { useSourceRecord } from "./sourceRecord";
import { rowMailTitle, targetTitle } from "./targetTitle";
import { errorText, useAsync } from "./useAsync";
import { useSourceHash } from "./useSourceHash";
import { useViewerCommands } from "./useViewerCommands";
import { useViewerHistory } from "./useViewerHistory";
import { useViewerMode } from "./useViewerMode";
import { ViewerBody } from "./ViewerBody";
import { ViewerToolbar } from "./ViewerToolbar";
import { viewerActions } from "./viewerActions";
import "./viewer.css";

/** Files up to this size get their SHA-256 computed automatically after load. */
export const AUTO_HASH_MAX_BYTES = 32 * 1024 * 1024;

export function Viewer({ drawer = false }: { drawer?: boolean } = {}) {
  const target = useViewerTarget();
  const row = useViewerRowContext();
  const focusSeq = useViewerFocusRequest();
  // What the row still lacks (the 레코드 JSON 복사 command refuses a partial record).
  const partialRecord = useFullRecordStatus(row, target?.runId ?? null);
  const ctx = useCommandContext();
  const terms = useHighlightTerms();
  useCommandsVersion();

  const runId = target?.runId ?? "";
  const path = target?.sourcePath ?? null;
  useEvidenceView(target?.runId);
  // Directory rows have no content to preview: request nothing (older servers 404 on them).
  const fileKey = target && path && !target.isDirectory ? `${runId}|${path}` : null;
  const key = target ? targetKey(target) : null;
  const [reloadSeq, setReloadSeq] = useState(0);
  const fetchKey = fileKey ? `${fileKey}|${reloadSeq}` : null;

  const previewState = useAsync<SourcePreview>(fetchKey, (signal) =>
    fetchSourcePreview(runId, path as string, signal),
  );
  const metaState = useAsync<SourceMetadata>(fetchKey, (signal) =>
    fetchSourceMetadata(runId, path as string, { signal }),
  );
  const preview = previewState.status === "ok" ? previewState.data : null;

  const loadedMeta = metaState.status === "ok" ? metaState.data : null;
  const { metadata, hashBusy, hashError, ensureSha256 } = useSourceHash({
    runId,
    path,
    fileKey,
    preview,
    loaded: loadedMeta,
  });
  const metaSize = loadedMeta?.size ?? null;

  // Decoded artifact rows carry the record's byte range (F2): hex opens there.
  const highlight = useMemo(
    () => target?.highlight ?? recordByteRange(row) ?? undefined,
    [target?.highlight, row],
  );

  const title = target ? targetTitle(target, preview, row) : "원본 뷰어";

  // ---- announcements (S5 singleton live region) ---------------------------
  useEffect(() => {
    if (!target) return;
    if (!path) {
      announce(`원본 파일이 없는 행입니다: ${target.ref.locator}`);
    } else if (target.isDirectory) {
      announce(`디렉터리입니다: ${path}`);
    } else if (previewState.status === "ok") {
      announce(`원본 로드됨: ${title}`);
    } else if (previewState.status === "error") {
      announce(`원본을 불러오지 못했습니다: ${previewState.error}`);
    }
  }, [target, path, previewState, title]);

  const { modes, best, userChoice, activeMode, selectMode } = useViewerMode(target, key, previewState);
  // Record first (F18): artifact rows and events with a source record list 메타 before hex.
  const recordFirst = target?.ref.collection === "artifacts" || target?.preferredMode === "meta";
  const tabs = tabModes(modes, recordFirst);
  const hasActiveTab = tabs.some((m) => m.mode === activeMode);

  // The SHA-256 of a small file is read when the 메타 tab is on screen, which is where it is shown.
  // Hashing every row the examiner passes through made the server read the whole file each time.
  // 메타 counts as shown only once chosen or resolved — not as the placeholder while the preview
  // is still deciding (a document that ends on 문서 never asked for its hash, D30-20). Record rows
  // resolve to 메타 before their preview arrives, so the preview must have settled too.
  const previewSettled = previewState.status !== "loading" && previewState.status !== "idle";
  const metaShown = userChoice === "meta" || (userChoice === null && best === "meta" && previewSettled);
  // biome-ignore lint/correctness/useExhaustiveDependencies: hash once per file, when 메타 is shown
  useEffect(() => {
    if (!metaShown) return;
    if (metaSize !== null && metaSize <= AUTO_HASH_MAX_BYTES) ensureSha256().catch(() => undefined);
  }, [fileKey, metaSize, metaShown]);
  const history = useViewerHistory(target, row);

  // ---- session marks ------------------------------------------------------
  const [marks, setMarks] = useState<Record<string, string[]>>({});

  const commands = useViewerCommands({
    ...viewerActions({
      target,
      row,
      highlight,
      partial: Boolean(partialRecord),
      ensureSha256,
      onMarked: (markKey, label) =>
        setMarks((current) => ({
          ...current,
          [markKey]: [...(current[markKey] || []).filter((m) => m !== label), label],
        })),
    }),
    ...history,
  });

  const byId = (id: string) => commands.find((command) => command.id === id) as Command;
  const sourceCommands = [
    byId(VIEWER_COMMAND_IDS.openOriginal),
    byId(VIEWER_COMMAND_IDS.hash),
    byId(VIEWER_COMMAND_IDS.copyPath),
    byId(VIEWER_COMMAND_IDS.cite),
    byId(VIEWER_COMMAND_IDS.recordJson),
  ];
  const markCommands = commands.filter((command) => command.id.startsWith("viewer.mark."));
  const runCommand = useCallback(
    (command: Command) => {
      const reason = command.disabledReason?.(ctx);
      if (reason) {
        announce(reason);
        return;
      }
      void command.run(ctx);
    },
    [ctx],
  );

  useRouteFilterKey(); // the reason below reads the route (intake, active source filter)
  const rowsForSource = getCommand(ROWS_FOR_SOURCE_COMMAND);
  const rowsForSourceReason = !target
    ? NO_TARGET_REASON
    : !path
      ? "원본 파일 경로가 없는 행입니다."
      : !rowsForSource
        ? "같은 출처 행 목록을 처리할 화면이 연결되지 않았습니다."
        : rowsForSource.disabledReason?.(ctx);

  // ---- focus on Enter-open ------------------------------------------------
  const regionRef = useRef<HTMLElement>(null);
  useEffect(() => {
    if (!focusSeq || previewState.status === "loading") return;
    const tab = regionRef.current?.querySelector<HTMLElement>(`#${tabId(activeMode)}`);
    if (target && tab) tab.focus();
    else regionRef.current?.focus();
    acknowledgeViewerFocus(focusSeq);
  }, [focusSeq, previewState.status, activeMode, target]);

  const onKeyDown = (event: KeyboardEvent<HTMLElement>) => {
    if (!event.altKey || (event.key !== "ArrowLeft" && event.key !== "ArrowRight")) return;
    /* WHY: macOS Option+arrow in the note, find or hex/archive fields moves the caret by word; the
       viewer took it as history back, so an examiner editing a note about the evidence lost the caret. */
    if (textFieldOwnsKey(eventToShortcut(event.nativeEvent) ?? "", event.target)) return;
    event.preventDefault();
    event.stopPropagation();
    runCommand(byId(event.key === "ArrowLeft" ? VIEWER_COMMAND_IDS.back : VIEWER_COMMAND_IDS.forward));
  };

  const openGalleryPath = (nextPath: string) => {
    if (!target) return;
    setViewerTarget(
      {
        runId: target.runId,
        ref: { collection: target.ref.collection, kind: target.ref.kind, locator: `source:${nextPath}` },
        sourcePath: nextPath,
        preferredMode: "image",
      },
      null,
    );
  };

  const copyAndAnnounce = (text: string, sentence: string) => {
    writeClipboard(text).then(
      () => announce(sentence),
      (error: unknown) => announce(`복사 실패: ${errorText(error)}`),
    );
  };

  const busy = previewState.status === "loading";

  // 레코드 요약 (F18): decoded-record rows open on 대상 · 시각 의미 · 증거 · 원본 위치.
  const sourceRecord = useSourceRecord(row, target?.runId ?? null);
  const headModel =
    target && row
      ? recordHeadModel(
          row,
          sourceRecord?.row ?? null,
          target,
          currentTimezone(),
          modes.some((m) => m.mode === "sqlite" && m.available),
        )
      : null;
  const openRecordLocation = (open: RecordOpen) => {
    if (!target) return;
    if (open.kind === "route") {
      useAppStore.getState().navigate(open.route);
      return;
    }
    const highlight =
      open.kind === "hex"
        ? { offset: open.offset, ...(open.length !== undefined ? { length: open.length } : {}) }
        : { table: open.table, ...(open.rowid !== undefined ? { rowid: open.rowid } : {}) };
    setViewerTarget({ ...target, highlight }, row);
    selectMode(open.kind);
  };
  const repeatsTitle =
    isMailMessage(sourceRecord?.row?.artifactType) ||
    (rowMailTitle(row) === title && !row?.fields.parentMail);

  return (
    <section
      ref={regionRef}
      className="viewer"
      aria-label="원본 뷰어"
      aria-busy={busy}
      tabIndex={-1}
      onKeyDown={onKeyDown}
    >
      {/* One header line (visual-polish S5): history · title · review + action menus; then one tab row. */}
      <div className="viewer-header">
        <div className="viewer-nav">
          <DisabledReason reason={history.canBack() ? undefined : "이전에 본 대상이 없습니다."}>
            <button
              type="button"
              className="viewer-icon-button"
              aria-label="이전 대상 (Alt+←)"
              title={history.canBack() ? "이전 대상 (Alt+←)" : undefined}
              onClick={() => runCommand(byId(VIEWER_COMMAND_IDS.back))}
            >
              <Icon name="arrow-left" />
            </button>
          </DisabledReason>
          <DisabledReason reason={history.canForward() ? undefined : "다음 대상이 없습니다."}>
            <button
              type="button"
              className="viewer-icon-button"
              aria-label="다음 대상 (Alt+→)"
              title={history.canForward() ? "다음 대상 (Alt+→)" : undefined}
              onClick={() => runCommand(byId(VIEWER_COMMAND_IDS.forward))}
            >
              <Icon name="arrow-right" />
            </button>
          </DisabledReason>
        </div>
        <div className="viewer-heading">
          <h2 className="viewer-title" title={path ? shownPath(path, target?.runId) : undefined}>
            {title}
          </h2>
          {/* Parent folder, middle-ellipsized (review #6); the full path is the tooltip. */}
          {target?.sourcePath && !(row && headModel) ? (
            <p className="viewer-path">
              <MiddlePath path={shownPath(target.sourcePath, target.runId)} />
            </p>
          ) : null}
        </div>
        <ViewerToolbar
          sourceCommands={sourceCommands}
          markCommands={markCommands}
          ctx={ctx}
          onRun={runCommand}
          rowsForSource={{
            reason: rowsForSourceReason,
            run: () => void dispatchCommand(ROWS_FOR_SOURCE_COMMAND, ctx),
          }}
        />
        {/* Wide layout only: the drawer has its own close button (Esc). */}
        {drawer ? null : (
          <button
            type="button"
            className="viewer-icon-button"
            aria-label="뷰어를 새 창으로 (Ctrl+Shift+V)"
            aria-keyshortcuts="Control+Shift+V"
            title="뷰어를 새 창으로 (Ctrl+Shift+V): 듀얼 모니터"
            data-testid="viewer-popout"
            onClick={() => void runShellCommand(POPOUT_COMMAND_ID)}
          >
            <Icon name="external" />
          </button>
        )}
        {drawer ? null : (
          <button
            type="button"
            className="viewer-icon-button"
            aria-label="뷰어 접기"
            title="뷰어 접기"
            data-testid="viewer-collapse"
            onClick={collapseViewerPane}
          >
            <Icon name="chevron-right" />
          </button>
        )}
      </div>
      {target && row ? <DetailContext row={row} runId={target.runId} /> : null}
      <DeletedNotice row={row} target={target} />
      {/* 특이사항 (U-F4): the row's flags with their evidence, above the tabs (every mode). */}
      {/* Keyed by row: each row starts with its own default (open for A), never the last row's toggle. */}
      <FlagBanner key={row?.rowKey ?? key ?? "none"} row={row} />
      {/* 함께 볼 것 (F19): ±5분 · 같은 대상 · 같은 원본 파일 with counts and keys. */}
      {target && row && headModel ? (
        <RecordHead
          model={repeatsTitle ? { ...headModel, summary: "", target: null, time: null } : headModel}
          target={target}
          row={row}
          onOpen={openRecordLocation}
        />
      ) : null}
      {target ? <PivotStrip row={row} runId={target.runId} /> : null}
      <ModeTabs modes={modes} active={activeMode} onSelect={selectMode} recordFirst={recordFirst} />
      {/* Inactive modes get an empty, hidden panel so every tab's aria-controls resolves to a
          tabpanel labelled by that tab; only the active mode renders content. */}
      {tabs
        .filter((m) => m.mode !== activeMode)
        .map((m) => (
          <div
            data-testid="viewer.tabpanel.viewer-panel"
            key={m.mode}
            className="viewer-panel"
            role="tabpanel"
            id={panelId(m.mode)}
            aria-labelledby={tabId(m.mode)}
            hidden
          />
        ))}
      <div
        data-testid="viewer.tabpanel.viewer-panel-2"
        className="viewer-panel"
        role="tabpanel"
        id={hasActiveTab ? panelId(activeMode) : VIEWER_PANEL_ID}
        // Name the panel by its tab; with no tabs (empty viewer) give it a name of its own.
        aria-labelledby={hasActiveTab ? tabId(activeMode) : undefined}
        aria-label={hasActiveTab ? undefined : "원본 내용"}
        // biome-ignore lint/a11y/noNoninteractiveTabindex: WAI-ARIA tabpanel is focusable so scrolled content without controls is reachable
        tabIndex={0}
      >
        {!target ? (
          <div className="viewer-empty">
            <span className="viewer-empty-icon" aria-hidden="true">
              <Icon name="eye" />
            </span>
            <p>
              그리드에서 행을 선택하면 원본이 여기에 표시됩니다. <kbd>Enter</kbd> 키로 뷰어로 이동하세요.
            </p>
          </div>
        ) : (
          <ViewerBody
            target={target}
            mode={activeMode}
            resolving={previewState.status === "loading" && best === null && userChoice === null}
            highlight={highlight}
            previewState={previewState}
            metadata={metadata}
            metadataError={metaState.status === "error" ? metaState.error : hashError}
            hashBusy={hashBusy}
            row={row}
            sessionMarks={key ? marks[key] || [] : []}
            terms={terms}
            onComputeHash={() => {
              ensureSha256().catch((error: unknown) => announce(`해시 계산 실패: ${errorText(error)}`));
            }}
            onOpenHex={(offset, length = 1) => {
              openRecordLocation({ kind: "hex", offset, length });
              requestViewerFocus();
            }}
            onOpenPath={openGalleryPath}
            onCopy={copyAndAnnounce}
            onOpenOriginal={() => runCommand(byId(VIEWER_COMMAND_IDS.openOriginal))}
            onRetry={() => setReloadSeq((n) => n + 1)}
          />
        )}
      </div>
    </section>
  );
}
