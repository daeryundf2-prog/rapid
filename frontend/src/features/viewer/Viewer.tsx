import { type KeyboardEvent, useCallback, useEffect, useMemo, useReducer, useRef, useState } from "react";
import { announce, DisabledReason } from "../../a11y";
import { useRunOutputsPending } from "../../api/runsProgress";
import {
  fetchSourceBlob,
  fetchSourceMetadata,
  fetchSourcePreview,
  type SourceMetadata,
  type SourcePreview,
} from "../../api/viewer";
import { CLASSIC_COLLAPSE_REASON, collapseViewerPane } from "../../commands/builtin";
import { runCommand as runShellCommand } from "../../commands/registry";
import { MiddlePath } from "../../components/MiddlePath";
import type { Command } from "../../contracts/command";
import type { MarkAction, ViewerMode, ViewerTarget } from "../../contracts/viewer";
import { Icon } from "../../icons";
import { useAppStore } from "../../state/store";
import { resolveCaseLink } from "../case/caseLink";
import { FlagBanner } from "../flags/FlagCell";
import { currentTimezone } from "../grid/columns/common";
import { storeNotice } from "../grid/reviewActions";
import { useViewPrefs } from "../review/viewPrefs";
import {
  acknowledgeViewerFocus,
  dispatchCommand,
  getCommand,
  registerCommand,
  requestViewerFocus,
  setViewerTarget,
  useCommandContext,
  useCommandsVersion,
  useHighlightTerms,
  useRouteFilterKey,
  useViewerFocusRequest,
  useViewerRouteMode,
  useViewerRowContext,
  useViewerTarget,
} from "./adapter";
import { applyMark, buildCitation, MARK_LABELS } from "./citation";
import {
  buildViewerCommands,
  NO_TARGET_REASON,
  ROWS_FOR_SOURCE_COMMAND,
  VIEWER_COMMAND_IDS,
  type ViewerController,
  writeClipboard,
} from "./commands";
import { DetailContext } from "./DetailContext";
import { layoutFields } from "./fieldSheets";
import {
  isIndexedDocument,
  LIVE_SOURCE_PENDING,
  NO_SEARCH_BUILD,
  viewerSource,
  viewerSourceKey,
} from "./fileSource";
import { PARTIAL_COPY_REASON, useFullRecordStatus } from "./fullRecord";
import { targetKey } from "./history";
import { ModeTabs, panelId, tabId, tabModes, VIEWER_PANEL_ID } from "./ModeTabs";
import { resolveModes } from "./modes";
import { PivotStrip } from "./PivotStrip";
import { POPOUT_COMMAND_ID } from "./popout/host";
import { RecordHead } from "./RecordHead";
import { recordByteRange } from "./record";
import { hasRecordHead, type RecordOpen, recordHeadModel } from "./recordHeadModel";
import { viewerSession } from "./session";
import { useSourceRecord } from "./sourceRecord";
import { errorText, useAsync } from "./useAsync";
import { ViewerBody } from "./ViewerBody";
import { ViewerToolbar } from "./ViewerToolbar";
import "./viewer.css";

/** Files up to this size get their SHA-256 computed automatically after load. */
export const AUTO_HASH_MAX_BYTES = 32 * 1024 * 1024;

function baseName(path: string): string {
  const parts = path.split(/[\\/]|::/);
  return parts[parts.length - 1] || path;
}

/**
 * Viewer heading: the file name, else the row's own title (a cross-case indicator, an NTFS
 * record) — a bare locator ("/rows/0") only when the row has no title at all.
 */
export function targetTitle(
  target: ViewerTarget,
  preview: SourcePreview | null,
  row?: { title?: string; ref?: { locator: string } } | null,
): string {
  if (isIndexedDocument(target) && target.sourcePath) return baseName(target.sourcePath);
  if (preview?.name) return preview.name;
  if (target.sourcePath) return baseName(target.sourcePath);
  const rowTitle = row && row.ref?.locator === target.ref.locator ? row.title?.trim() : "";
  return rowTitle || target.ref.locator;
}

export function Viewer({ drawer = false }: { drawer?: boolean } = {}) {
  const target = useViewerTarget();
  // 클래식 분할 always shows the viewer: 뷰어 접기 says why instead of hiding it unseen.
  const classicSplit = useViewPrefs((s) => s.classicSplit);
  const row = useViewerRowContext();
  const focusSeq = useViewerFocusRequest();
  // What the row still lacks (the 레코드 JSON 복사 command refuses a partial record).
  const partialRecord = useFullRecordStatus(row, target?.runId ?? null);
  const ctx = useCommandContext();
  const terms = useHighlightTerms();
  useCommandsVersion();

  const runId = target?.runId ?? "";
  const source = useMemo(() => viewerSource(target), [target]);
  const indexed = isIndexedDocument(target);
  const fileKey = viewerSourceKey(runId, source);
  const key = target ? targetKey(target) : null;
  const livePending = useRunOutputsPending(target?.runId ?? null);
  // WHY: a distinct key re-requests the evidence source once the run publishes its outputs.
  const sourceKey = livePending && fileKey ? `${fileKey}#live` : fileKey;
  const blocked = source === null ? NO_SEARCH_BUILD : livePending ? LIVE_SOURCE_PENDING : null;

  const previewState = useAsync<SourcePreview>(sourceKey, (signal) =>
    source === null || blocked !== null
      ? Promise.reject(new Error(blocked ?? NO_SEARCH_BUILD))
      : fetchSourcePreview(runId, source, signal),
  );
  const metaState = useAsync<SourceMetadata>(sourceKey, (signal) =>
    source === null || blocked !== null
      ? Promise.reject(new Error(blocked ?? NO_SEARCH_BUILD))
      : fetchSourceMetadata(runId, source, { signal }),
  );
  const preview = previewState.status === "ok" ? previewState.data : null;
  const sourcePending = indexed && previewState.status === "loading";
  const sourceError = indexed ? (previewState.error ?? (source === null ? NO_SEARCH_BUILD : null)) : null;
  const availableSource = livePending || (indexed && !preview) ? null : source;

  // ---- hashes (on demand; automatic for small files) ----------------------
  const [hashed, setHashed] = useState<{
    key: string;
    data: SourceMetadata | null;
    busy: boolean;
    error?: string;
  }>({ key: "", data: null, busy: false });
  const hashedForFile = hashed.key === fileKey ? hashed : null;
  const metadata = sourceError
    ? null
    : (hashedForFile?.data ?? (metaState.status === "ok" ? metaState.data : null));
  const freeSha =
    preview?.image?.hashes?.sha256 ||
    preview?.media?.source_hashes?.sha256 ||
    metadata?.hashes?.sha256 ||
    null;
  const hashPromise = useRef<{ key: string; promise: Promise<string | null> } | null>(null);

  const ensureSha256 = useCallback(async (): Promise<string | null> => {
    if (!fileKey || availableSource === null) return null;
    if (!indexed && freeSha && !preview?.container_path) return freeSha;
    if (!indexed && hashedForFile?.data?.hashes?.sha256) return hashedForFile.data.hashes.sha256;
    if (hashPromise.current?.key === fileKey) return hashPromise.current.promise;
    setHashed({ key: fileKey, data: null, busy: true });
    const promise = fetchSourceMetadata(runId, availableSource, { hash: true })
      .then(
        (data) => {
          setHashed({ key: fileKey, data, busy: false });
          return data.hashes?.sha256 ?? null;
        },
        (error: unknown) => {
          setHashed({ key: fileKey, data: null, busy: false, error: errorText(error) });
          throw error;
        },
      )
      .finally(() => {
        if (hashPromise.current?.promise === promise) hashPromise.current = null;
      });
    hashPromise.current = { key: fileKey, promise };
    return promise;
  }, [fileKey, availableSource, runId, freeSha, preview?.container_path, hashedForFile, indexed]);

  const metaSize = metaState.status === "ok" ? metaState.data.size : null;

  // Decoded artifact rows carry the record's byte range (F2): hex opens there.
  const highlight = useMemo(
    () => target?.highlight ?? recordByteRange(row) ?? undefined,
    [target?.highlight, row],
  );

  // ---- announcements (S5 singleton live region) ---------------------------
  useEffect(() => {
    if (!target || sourcePending) return;
    if (sourceError) {
      announce(`원본을 불러오지 못했습니다: ${sourceError}`);
    } else if (!indexed && !target.sourcePath) {
      announce(`원본 파일이 없는 행입니다: ${target.ref.locator}`);
    } else if (target.isDirectory) {
      announce(`디렉터리입니다: ${target.sourcePath}`);
    } else if (previewState.status === "ok") {
      announce(`원본 로드됨: ${previewState.data.name}`);
    } else if (previewState.status === "error") {
      announce(`원본을 불러오지 못했습니다: ${previewState.error}`);
    }
  }, [target, previewState, sourceError, sourcePending, indexed]);

  // ---- modes --------------------------------------------------------------
  const { modes, best } = useMemo(
    () =>
      resolveModes({
        target,
        preview,
        previewError: indexed ? null : previewState.error,
        loading: previewState.status === "loading",
        unavailableReason: livePending ? LIVE_SOURCE_PENDING : null,
      }),
    [target, preview, previewState, indexed, livePending],
  );
  const { mode: routeMode, setMode: setRouteMode } = useViewerRouteMode();
  // The chosen tab lives in the viewer session so a remount (stage switch) keeps it.
  const [userMode, setUserModeState] = useState(() => viewerSession().userMode);
  const setUserMode = useCallback((value: { key: string; mode: ViewerMode } | null) => {
    viewerSession().userMode = value;
    setUserModeState(value);
  }, []);
  // URL `mode=` restores the tab for the first target; later rows auto-select again.
  // biome-ignore lint/correctness/useExhaustiveDependencies: runs once per target key
  useEffect(() => {
    if (!key) return;
    if (!viewerSession().restoredMode) {
      viewerSession().restoredMode = true;
      if (routeMode) setUserMode({ key, mode: routeMode });
      return;
    }
    if (routeMode !== undefined && userMode?.key !== key) setRouteMode(undefined);
  }, [key]);
  const userChoice =
    userMode && userMode.key === key && modes.find((m) => m.mode === userMode.mode)?.available
      ? userMode.mode
      : null;
  const activeMode: ViewerMode = userChoice ?? best ?? target?.preferredMode ?? "meta";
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
    if (!metaShown || sourcePending) return;
    if (metaSize !== null && metaSize <= AUTO_HASH_MAX_BYTES) ensureSha256().catch(() => undefined);
  }, [fileKey, metaSize, metaShown, sourcePending]);
  const selectMode = useCallback(
    (mode: ViewerMode) => {
      if (key) setUserMode({ key, mode });
      setRouteMode(mode);
    },
    [key, setRouteMode, setUserMode],
  );

  // ---- history ------------------------------------------------------------
  // Alt+←/→ history survives a remount of the viewer (review B2-3): it lives in the session.
  const history = useRef(viewerSession().history);
  const historyRows = useRef(viewerSession().rows);
  const [, bumpHistory] = useReducer((value: number) => value + 1, 0);
  useEffect(() => {
    if (!target) return;
    history.current.visit(target);
    historyRows.current.set(targetKey(target), row);
    bumpHistory();
  }, [target, row]);
  const goHistory = useCallback((direction: "back" | "forward") => {
    const next = direction === "back" ? history.current.back() : history.current.forward();
    if (next) setViewerTarget(next, historyRows.current.get(targetKey(next)) ?? null);
    bumpHistory();
  }, []);

  // ---- session marks ------------------------------------------------------
  const [marks, setMarks] = useState<Record<string, string[]>>({});

  // ---- controller + commands ----------------------------------------------
  const controller = useRef<ViewerController | null>(null);
  controller.current = {
    getTarget: () => target,
    /* WHY: a directory row has no bytes to preview, but marking it still records a verdict on that path,
       so only source reads (commands.ts) add the directory reason; marks wait only on the source build. */
    sourceReason: () =>
      sourceError ??
      (livePending ? LIVE_SOURCE_PENDING : sourcePending ? "원본을 불러오는 중입니다" : undefined),
    openOriginal: async () => {
      if (!target || availableSource === null) return;
      try {
        const blob = await fetchSourceBlob(target.runId, availableSource);
        // Bytes only: were the link ever navigated instead of downloaded, an evidence HTML/SVG
        // would otherwise run as a document in the console's origin (a blob: URL shares it).
        const url = URL.createObjectURL(blob.slice(0, blob.size, "application/octet-stream"));
        const anchor = document.createElement("a");
        anchor.href = url;
        // An archive member downloads as itself (source-file streams the member's bytes).
        anchor.download = baseName(target.sourcePath ?? preview?.name ?? target.ref.locator);
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();
        setTimeout(() => URL.revokeObjectURL(url), 60_000);
        announce(`원본을 내려받았습니다: ${anchor.download}`);
      } catch (error) {
        announce(`원본 열기 실패: ${errorText(error)}`);
      }
    },
    copyHash: async () => {
      try {
        const sha = await ensureSha256();
        if (!sha) throw new Error("SHA-256을 계산하지 못했습니다.");
        await writeClipboard(sha);
        announce(`SHA-256을 복사했습니다: ${sha.slice(0, 12)}…`);
      } catch (error) {
        announce(`해시 복사 실패: ${errorText(error)}`);
      }
    },
    copyPath: async () => {
      if (!target?.sourcePath) return;
      try {
        await writeClipboard(target.sourcePath);
        announce("경로를 복사했습니다.");
      } catch (error) {
        announce(`경로 복사 실패: ${errorText(error)}`);
      }
    },
    copyCitation: async () => {
      if (!target) return;
      try {
        const sha = await ensureSha256().catch(() => null);
        // The case prefix (사건/증거) must be known first (the viewer window loads it on demand).
        await resolveCaseLink(target.runId);
        await writeClipboard(buildCitation({ ...target, highlight }, sha, row, currentTimezone()));
        announce("인용을 복사했습니다.");
      } catch (error) {
        announce(`인용 복사 실패: ${errorText(error)}`);
      }
    },
    recordJsonReason: () => {
      if (!row) return "뷰어에 표시된 레코드가 없습니다.";
      return partialRecord ? PARTIAL_COPY_REASON : undefined;
    },
    copyRecordJson: async () => {
      if (!row || partialRecord) return;
      const details = row.fields.details;
      const record = details && typeof details === "object" ? details : layoutFields(row);
      try {
        await writeClipboard(JSON.stringify(record, null, 2));
        announce("레코드 JSON을 복사했습니다.");
      } catch (error) {
        announce(`복사 실패: ${errorText(error)}`);
      }
    },
    mark: async (action: MarkAction) => {
      if (!target || sourceError || sourcePending) return;
      try {
        const result = await applyMark(target, action, row);
        const markKey = targetKey(target);
        setMarks((current) => ({
          ...current,
          [markKey]: [
            ...(current[markKey] || []).filter((m) => m !== MARK_LABELS[action]),
            MARK_LABELS[action],
          ],
        }));
        announce(`표시됨: ${MARK_LABELS[action]}${storeNotice(result)}`);
        // The viewer window (U-F2) tells the main window to refresh its grid's review data.
        window.dispatchEvent(
          new CustomEvent("rapidtriage:viewer-marked", { detail: { runId: target.runId } }),
        );
      } catch (error) {
        announce(`표시 실패: ${errorText(error)}`);
      }
    },
    back: () => goHistory("back"),
    forward: () => goHistory("forward"),
    canBack: () => history.current.canBack(),
    canForward: () => history.current.canForward(),
  };

  const commands = useMemo(
    () =>
      buildViewerCommands({
        getTarget: () => controller.current?.getTarget() ?? null,
        sourceReason: () => (controller.current ? controller.current.sourceReason() : NO_TARGET_REASON),
        openOriginal: () => controller.current?.openOriginal() ?? Promise.resolve(),
        copyHash: () => controller.current?.copyHash() ?? Promise.resolve(),
        copyPath: () => controller.current?.copyPath() ?? Promise.resolve(),
        copyCitation: () => controller.current?.copyCitation() ?? Promise.resolve(),
        copyRecordJson: () => controller.current?.copyRecordJson() ?? Promise.resolve(),
        recordJsonReason: () =>
          controller.current ? controller.current.recordJsonReason() : NO_TARGET_REASON,
        mark: (action) => controller.current?.mark(action) ?? Promise.resolve(),
        back: () => controller.current?.back(),
        forward: () => controller.current?.forward(),
        canBack: () => controller.current?.canBack() ?? false,
        canForward: () => controller.current?.canForward() ?? false,
      }),
    [],
  );
  useEffect(() => {
    const unregister = commands.map((command) => registerCommand(command));
    return () => {
      for (const off of unregister) off();
    };
  }, [commands]);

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
    : !target.sourcePath
      ? "원본 파일 경로가 없는 행입니다."
      : !rowsForSource
        ? "같은 출처 행 목록을 처리할 화면이 연결되지 않았습니다."
        : rowsForSource.disabledReason?.(ctx);

  // ---- focus on Enter-open ------------------------------------------------
  const regionRef = useRef<HTMLElement>(null);
  useEffect(() => {
    if (!focusSeq || sourcePending || previewState.status === "loading") return;
    const tab = regionRef.current?.querySelector<HTMLElement>(`#${tabId(activeMode)}`);
    if (target && tab) tab.focus();
    else regionRef.current?.focus();
    acknowledgeViewerFocus(focusSeq);
  }, [focusSeq, sourcePending, previewState.status, activeMode, target]);

  const onKeyDown = (event: KeyboardEvent<HTMLElement>) => {
    if (!event.altKey || (event.key !== "ArrowLeft" && event.key !== "ArrowRight")) return;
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

  // 레코드 요약 (F18): decoded-record rows open on 대상 · 시각 의미 · 증거 · 원본 위치.
  const sourceRecord = useSourceRecord(row, target?.runId ?? null);
  const headModel =
    target && row && hasRecordHead(row, target.runId)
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
  const title = target ? targetTitle(target, preview, row) : "원본 뷰어";

  return (
    <section
      ref={regionRef}
      className="viewer"
      aria-label="원본 뷰어"
      aria-busy={previewState.status === "loading"}
      tabIndex={-1}
      onKeyDown={onKeyDown}
    >
      {/* One header line (visual-polish S5): history · title · review + action menus; then one tab row. */}
      <div className="viewer-header">
        <div className="viewer-nav">
          <DisabledReason reason={history.current.canBack() ? undefined : "이전에 본 대상이 없습니다."}>
            <button
              type="button"
              className="viewer-icon-button"
              aria-label="이전 대상 (Alt+←)"
              title={history.current.canBack() ? "이전 대상 (Alt+←)" : undefined}
              onClick={() => runCommand(byId(VIEWER_COMMAND_IDS.back))}
            >
              <Icon name="arrow-left" />
            </button>
          </DisabledReason>
          <DisabledReason reason={history.current.canForward() ? undefined : "다음 대상이 없습니다."}>
            <button
              type="button"
              className="viewer-icon-button"
              aria-label="다음 대상 (Alt+→)"
              title={history.current.canForward() ? "다음 대상 (Alt+→)" : undefined}
              onClick={() => runCommand(byId(VIEWER_COMMAND_IDS.forward))}
            >
              <Icon name="arrow-right" />
            </button>
          </DisabledReason>
        </div>
        <div className="viewer-heading">
          <h2 className="viewer-title" title={target?.sourcePath ?? undefined}>
            {title}
          </h2>
          {/* Parent folder, middle-ellipsized (review #6); the full path is the tooltip. */}
          {target?.sourcePath ? (
            <p className="viewer-path">
              <MiddlePath path={target.sourcePath} />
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
            title="뷰어를 새 창으로 (Ctrl+Shift+V) — 듀얼 모니터"
            data-testid="viewer-popout"
            onClick={() => void runShellCommand(POPOUT_COMMAND_ID)}
          >
            <Icon name="external" />
          </button>
        )}
        {drawer ? null : (
          <DisabledReason reason={classicSplit ? CLASSIC_COLLAPSE_REASON : undefined}>
            <button
              type="button"
              className="viewer-icon-button"
              aria-label="뷰어 접기"
              title={classicSplit ? undefined : "뷰어 접기"}
              data-testid="viewer-collapse"
              onClick={collapseViewerPane}
            >
              <Icon name="chevron-right" />
            </button>
          </DisabledReason>
        )}
      </div>
      {target && row ? <DetailContext row={row} runId={target.runId} /> : null}
      {/* 특이사항 (U-F4): the row's flags with their evidence, above the tabs (every mode). */}
      {/* Keyed by row: each row starts with its own default (open for A), never the last row's toggle. */}
      <FlagBanner key={row?.rowKey ?? key ?? "none"} row={row} />
      {/* 함께 볼 것 (F19): ±5분 · 같은 대상 · 같은 원본 파일 with counts and keys. */}
      {target && row && headModel ? (
        <RecordHead model={headModel} target={target} row={row} onOpen={openRecordLocation} />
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
              그리드에서 행을 선택하면 원본이 여기에 표시됩니다 — <kbd>Enter</kbd> 키로 뷰어로 이동하세요.
            </p>
          </div>
        ) : (
          <ViewerBody
            target={target}
            sourceAddress={availableSource}
            mode={activeMode}
            resolving={
              sourcePending || (previewState.status === "loading" && best === null && userChoice === null)
            }
            highlight={highlight}
            previewState={previewState}
            metadata={metadata}
            metadataError={sourceError ?? metaState.error ?? hashedForFile?.error ?? null}
            hashBusy={Boolean(hashedForFile?.busy)}
            row={row}
            sessionMarks={key ? marks[key] || [] : []}
            terms={terms}
            onComputeHash={() => {
              ensureSha256().catch((error: unknown) => announce(`해시 계산 실패: ${errorText(error)}`));
            }}
            onOpenHex={(offset) => {
              openRecordLocation({ kind: "hex", offset, length: 1 });
              requestViewerFocus();
            }}
            onOpenPath={openGalleryPath}
            onCopy={copyAndAnnounce}
            onOpenOriginal={() => runCommand(byId(VIEWER_COMMAND_IDS.openOriginal))}
          />
        )}
      </div>
    </section>
  );
}
