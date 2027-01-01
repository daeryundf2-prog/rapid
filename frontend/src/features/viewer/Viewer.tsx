import { type KeyboardEvent, useEffect, useRef, useState } from "react";
import { announce, DisabledReason } from "../../a11y";
import {
  fetchSourceMetadata,
  fetchSourcePreview,
  type SourceMetadata,
  type SourcePreview,
} from "../../api/viewer";
import { collapseViewerPane } from "../../commands/builtin";
import { runCommand as runShellCommand } from "../../commands/registry";
import type { Command } from "../../contracts/command";
import type { ViewerTarget } from "../../contracts/viewer";
import { Icon } from "../../icons";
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
import { CachedPictureNote } from "./CachedPictureNote";
import { NO_TARGET_REASON, ROWS_FOR_SOURCE_COMMAND, VIEWER_COMMAND_IDS, writeClipboard } from "./commands";
import { DeletedNotice, deletedFacts } from "./DeletedNotice";
import { DetailContext, ListPlace } from "./DetailContext";
import { useFullRecordStatus } from "./fullRecord";
import { targetKey } from "./history";
import { ModeTabs, panelId, tabId, tabModes, VIEWER_PANEL_ID } from "./ModeTabs";
import { openedPathLocator } from "./modes";
import { PivotStrip } from "./PivotStrip";
import { POPOUT_COMMAND_ID } from "./popout/host";
import { RecordHead } from "./RecordHead";
import { RecycledContent } from "./RecycledContent";
import { recordByteRange } from "./record";
import { type RecordOpen, recordHeadModel } from "./recordHeadModel";
import { contentNote } from "./recycledBody";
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
  const highlight = target?.highlight ?? recordByteRange(row) ?? undefined;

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
  const tabs = best === null && userChoice === null ? [] : tabModes(modes, best);
  const hasActiveTab = tabs.some((m) => m.mode === activeMode);

  // WHY: hashing every row the examiner passes through made the server read each evidence file whole; 메타 is where the digest shows.
  const metaShown = userChoice === "meta";
  // biome-ignore lint/correctness/useExhaustiveDependencies: hash once per file, when 메타 is shown
  useEffect(() => {
    if (!metaShown) return;
    if (metaSize !== null && metaSize <= AUTO_HASH_MAX_BYTES) ensureSha256().catch(() => undefined);
  }, [fileKey, metaSize, metaShown]);
  const history = useViewerHistory(target, row);

  const commands = useViewerCommands({
    ...viewerActions({
      target,
      row,
      highlight,
      partial: Boolean(partialRecord),
      ensureSha256,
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
  const runCommand = (command: Command) => {
    const reason = command.disabledReason?.(ctx);
    if (reason) {
      announce(reason);
      return;
    }
    void command.run(ctx);
  };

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
    event.preventDefault();
    event.stopPropagation();
    runCommand(byId(event.key === "ArrowLeft" ? VIEWER_COMMAND_IDS.back : VIEWER_COMMAND_IDS.forward));
  };

  const openPath = (
    nextPath: string,
    hint: Pick<ViewerTarget, "preferredMode" | "caution" | "folderCaution"> = {},
  ) => {
    if (!target) return;
    setViewerTarget(
      {
        runId: target.runId,
        ref: {
          collection: target.ref.collection,
          kind: target.ref.kind,
          locator: openedPathLocator(nextPath),
        },
        sourcePath: nextPath,
        ...hint,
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

  const sourceRecord = useSourceRecord(row, target?.runId ?? null);
  const fullHead =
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
  const headModel =
    fullHead && repeatsTitle ? { ...fullHead, summary: "", target: null, time: null } : fullHead;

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
              className="icon-btn sm"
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
              className="icon-btn sm"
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
        </div>
        <ViewerToolbar
          sourceCommands={sourceCommands}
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
            className="icon-btn sm"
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
            className="icon-btn sm"
            aria-label="뷰어 접기"
            title="뷰어 접기"
            data-testid="viewer-collapse"
            onClick={collapseViewerPane}
          >
            <Icon name="chevron-right" />
          </button>
        )}
      </div>
      <DeletedNotice row={row} target={target} />
      {target ? (
        <RecycledContent
          key={`recycled-${key}`}
          row={sourceRecord?.row ?? row}
          runId={target.runId}
          onOpenPath={(file, caution, folderCaution) => openPath(file, { caution, folderCaution })}
        />
      ) : null}
      {target ? <CachedPictureNote row={row} runId={target.runId} /> : null}
      {/* 특이사항 (U-F4): the row's flags with their evidence, above the tabs (every mode). */}
      <FlagBanner key={row?.rowKey ?? key ?? "none"} row={row} />
      <ModeTabs tabs={tabs} loading={busy} active={activeMode} onSelect={selectMode}>
        {target && row ? <ListPlace row={row} runId={target.runId} /> : null}
      </ModeTabs>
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
            head={headModel}
            terms={terms}
            onComputeHash={() => {
              ensureSha256().catch((error: unknown) => announce(`해시 계산 실패: ${errorText(error)}`));
            }}
            onOpenHex={(offset, length = 1) => {
              openRecordLocation({ kind: "hex", offset, length });
              requestViewerFocus();
            }}
            onOpenPath={(file, content) => {
              const { folderCaution } = target ?? {};
              // WHY: evidence: what is not certain about an archive holds for its members; a picture beside this one has its own doubt.
              const caution = file.includes("::")
                ? [...(deletedFacts(row, target)?.limits ?? []), target?.caution].filter(Boolean).join(" ")
                : [folderCaution, contentNote(content)].filter(Boolean).join(" ");
              openPath(file, { preferredMode: "image", caution, folderCaution });
            }}
            onCopy={copyAndAnnounce}
            onOpenOriginal={() => runCommand(byId(VIEWER_COMMAND_IDS.openOriginal))}
            onShowHex={() => {
              selectMode("hex");
              requestViewerFocus();
            }}
            onRetry={() => setReloadSeq((n) => n + 1)}
          />
        )}
      </div>
      {target ? (
        <div className="viewer-foot">
          {row ? <DetailContext row={row} runId={target.runId} /> : null}
          {/* 함께 볼 것 (F19): ±5분 · 같은 대상 · 같은 원본 파일 with counts and keys. */}
          <PivotStrip row={row} runId={target.runId} />
          {headModel ? (
            <RecordHead
              model={headModel}
              target={target}
              onOpen={openRecordLocation}
              onCopyPath={() => runCommand(byId(VIEWER_COMMAND_IDS.copyPath))}
            />
          ) : path ? (
            <p className="viewer-path mono viewer-break">{shownPath(path, target.runId)}</p>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}
