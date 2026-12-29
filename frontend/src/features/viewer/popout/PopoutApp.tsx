/**
 * The viewer window (U-F2, `?popout=viewer`): the same Viewer (mode tabs · toolbar · banners ·
 * 메타) filling its own browser window, following the main window over the channel.
 *
 * Keys inside the window: Alt+←/→ (the viewer's history, mirrored to the main window), 1–8 (mode
 * tabs), R/X/I/B (run by the main window on the same row, so its grid chips update). J/K stay in the
 * main window's grid.
 */

import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { announce, LiveRegion } from "../../../a11y";
import { authToken, setAuthToken } from "../../../api/client";
import { followOutputsId } from "../../../api/outputsId";
import { viewerTargetKey as viewerTargetKeyOf } from "../../../app/viewerBridge";
import { registerCommands } from "../../../commands/registry";
import { ToastRegion } from "../../../components/ToastRegion";
import type { GridRow } from "../../../contracts/collection";
import { type Command, KEY_MAP } from "../../../contracts/command";
import type { ViewerMode, ViewerTarget } from "../../../contracts/viewer";
import { Icon } from "../../../icons";
import { EMPTY_ROUTE } from "../../../router";
import { useShortcuts } from "../../../shortcuts";
import { applyThemeAttribute } from "../../../state/slices/prefs";
import { useAppStore } from "../../../state/store";
import { forgetRun } from "../../case/forgetRun";
import { useFamilyCatalogLoader } from "../../flags/catalog";
import { onReviewApplied } from "../../grid/reviewActions";
import { useJudgeCursor } from "../../review/judgeCursor";
import {
  getViewerRouteMode,
  getViewerRow,
  getViewerTarget,
  setViewerRouteMode,
  setViewerTarget,
  subscribeViewerAdapter,
} from "../adapter";
import { recordsKind } from "../fileKind";
import { tabId } from "../ModeTabs";
import { MODE_LABELS, MODE_ORDER } from "../modes";
import { targetTitle } from "../targetTitle";
import { Viewer } from "../Viewer";
import {
  type ChannelLike,
  cloneable,
  createChannel,
  fromHost,
  hostIdFromSearch,
  isMainToPopout,
  isRouteHash,
  type PopoutState,
  type PopoutToMain,
  TOKEN_MESSAGE,
  writeBounds,
} from "./protocol";
import "./popout.css";

/** How long the window waits for the token before showing state anyway (sessionStorage copy). */
const TOKEN_WAIT_MS = 1500;
const BOUNDS_SAVE_MS = 400;

/** Window title: the grid row's own title (one line, ≤80 chars), else the viewer's heading. */
export function popoutTitle(target: ViewerTarget | null, row: GridRow | null): string {
  if (!target) return "원본 뷰어";
  const own = row && row.ref.locator === target.ref.locator ? row.title.replace(/\s+/g, " ").trim() : "";
  const text = own || targetTitle(target, null, row);
  return text.length > 80 ? `${text.slice(0, 79)}…` : text;
}

export type PopoutPhase = "connecting" | "ready" | "orphan";

const MARK_KEYS: ReadonlyArray<{ id: string; shortcut?: string; label: string }> = [
  { id: "review.mark.relevant", shortcut: KEY_MAP.markRelevant, label: "관련 있음 표시" },
  { id: "review.mark.excluded", shortcut: KEY_MAP.markExcluded, label: "제외 표시" },
  { id: "review.mark.needs-review", shortcut: KEY_MAP.markNeedsReview, label: "재검토 표시" },
  { id: "review.mark.bookmark", shortcut: KEY_MAP.bookmark, label: "북마크" },
  {
    id: "review.mark.include-in-report",
    shortcut: KEY_MAP.markIncludeInReport,
    label: "보고서 포함 표시",
  },
  { id: "review.clear", label: "판정 해제 (미판정으로)" },
  { id: "review.unreport", label: "보고서 포함 해제" },
];

function windowBounds() {
  return {
    left: window.screenX,
    top: window.screenY,
    width: window.outerWidth || window.innerWidth,
    height: window.outerHeight || window.innerHeight,
  };
}

/** Select a mode tab as a click would (disabled tabs announce their reason). */
function selectModeTab(mode: ViewerMode): void {
  const tab = document.getElementById(tabId(mode));
  if (!tab) {
    announce(`${MODE_LABELS[mode]} 모드는 이 행에 없습니다.`);
    return;
  }
  tab.click();
  tab.focus();
}

function windowCommands(post: (message: PopoutToMain) => void): Command[] {
  return [
    ...MARK_KEYS.map(
      ({ id, shortcut, label }): Command => ({
        id,
        label: `${label} (메인 창의 같은 행)`,
        group: "review",
        shortcut,
        icon: id.endsWith("bookmark") ? "bookmark" : "flag",
        disabledReason: () =>
          useJudgeCursor.getState().mainScope?.reason ??
          (getViewerTarget() ? undefined : "뷰어에 표시된 행이 없습니다"),
        run: () => post({ type: "command", id }),
      }),
    ),
    {
      id: "review.undo",
      label: "판정 되돌리기 (메인 창에서)",
      group: "review",
      shortcut: KEY_MAP.undoVerdict,
      icon: "refresh",
      run: () => post({ type: "command", id: "review.undo" }),
    },
    {
      id: "navigate.rows-for-source",
      label: "같은 출처의 다른 행 (메인 창 목록)",
      group: "navigate",
      icon: "filter",
      disabledReason: () => (getViewerTarget()?.sourcePath ? undefined : "원본 파일 경로가 없는 행입니다."),
      run: () => post({ type: "command", id: "navigate.rows-for-source" }),
    },
    {
      id: "navigate.records-of-file",
      label: "이 파일에서 뽑은 기록 보기 (메인 창 목록)",
      group: "navigate",
      icon: "list",
      disabledReason: () =>
        recordsKind(getViewerTarget()?.sourcePath ?? "") ? undefined : "뽑은 기록 목록이 없는 파일입니다",
      run: () => post({ type: "command", id: "navigate.records-of-file" }),
    },
    ...MODE_ORDER.map(
      (mode, index): Command => ({
        id: `popout.mode.${mode}`,
        label: `뷰어 모드: ${MODE_LABELS[mode]}`,
        group: "viewer",
        shortcut: index < 8 ? String(index + 1) : undefined,
        icon: "eye",
        disabledReason: () => (getViewerTarget() ? undefined : "뷰어에 표시된 행이 없습니다"),
        run: () => selectModeTab(mode),
      }),
    ),
    {
      id: "popout.return",
      label: "뷰어 창 닫고 메인 창으로 되돌리기",
      group: "viewer",
      icon: "panel-right",
      run: () => {
        post({ type: "return" });
        window.close();
      },
    },
  ];
}

export function PopoutApp() {
  const queryClient = useQueryClient();
  const [phase, setPhase] = useState<PopoutPhase>(() =>
    typeof window !== "undefined" && window.opener ? "connecting" : "orphan",
  );
  const [title, setTitle] = useState("원본 뷰어");
  // The row the window shows (its locator — no evidence content): tests and QA tools read it.
  const [locator, setLocator] = useState("");
  const channelRef = useRef<ChannelLike | null>(null);
  // The main window this one belongs to (URL `host=`): messages of other console tabs are ignored.
  const hostRef = useRef(hostIdFromSearch());
  useShortcuts();
  // The server catalogue (rules added after this bundle): loaded once the token is in.
  useFamilyCatalogLoader(phase === "ready");
  // 시스템 설정 따르기: the window follows an OS light/dark change itself, at once (the main
  // window only sends its state again on its next change; review #109).
  useEffect(() => {
    if (!window.matchMedia) return;
    const list = window.matchMedia("(prefers-color-scheme: light)");
    const onChange = () => useAppStore.getState().setSystemTheme(list.matches ? "light" : "dark");
    list.addEventListener?.("change", onChange);
    return () => list.removeEventListener?.("change", onChange);
  }, []);

  const post = (message: PopoutToMain) => {
    try {
      channelRef.current?.postMessage({ ...cloneable(message), host: hostRef.current });
    } catch {
      // Channel gone: the main window's closed-poll recovers.
    }
  };

  // Channel, token hand-off, state application and the echo guard.
  // biome-ignore lint/correctness/useExhaustiveDependencies: mount-only wiring
  useEffect(() => {
    if (phase === "orphan") return;
    const channel = createChannel();
    channelRef.current = channel;
    let tokenReady = Boolean(authToken());
    let pending: PopoutState | null = null;
    let applying = false;
    let lastTargetKey = viewerTargetKeyOf(getViewerTarget());
    let lastMode = getViewerRouteMode();

    const apply = (message: PopoutState) => {
      applying = true;
      try {
        applyThemeAttribute(message.theme);
        // A fresh route every time (never the window's own hash, which links must not steer).
        useAppStore.setState({
          theme: message.theme,
          timezone: message.tz,
          runs: message.run ? [message.run] : [],
          route: { ...EMPTY_ROUTE, runId: message.runId, ...(message.q ? { q: message.q } : {}) },
        });
        if (message.runId) followOutputsId(message.runId, message.outputs ?? {});
        if (getViewerRouteMode() !== message.mode) setViewerRouteMode(message.mode);
        if (viewerTargetKeyOf(getViewerTarget()) !== viewerTargetKeyOf(message.target)) {
          setViewerTarget(message.target, message.row);
        } else if (message.row) {
          setViewerTarget(getViewerTarget(), message.row);
        }
        useJudgeCursor.setState({ mainScope: message.scope ?? null });
        lastTargetKey = viewerTargetKeyOf(getViewerTarget());
        lastMode = getViewerRouteMode();
        setTitle(popoutTitle(message.target, message.row));
        setLocator(message.target?.ref.locator ?? "");
      } finally {
        applying = false;
      }
      setPhase("ready");
    };

    const forget = (runId: string) => {
      if (pending?.runId === runId) pending = { ...pending, target: null, row: null };
      applying = true;
      try {
        forgetRun(queryClient, runId);
        useAppStore.setState((s) => ({ runs: s.runs.filter((run) => run.run_id !== runId) }));
        lastTargetKey = viewerTargetKeyOf(getViewerTarget());
        setTitle(popoutTitle(getViewerTarget(), getViewerRow()));
        setLocator(getViewerTarget()?.ref.locator ?? "");
      } finally {
        applying = false;
      }
    };

    const acceptToken = () => {
      tokenReady = true;
      if (!pending) return;
      const next = pending;
      pending = null;
      apply(next);
    };

    const onToken = (event: MessageEvent) => {
      // Only the main window that opened us, only our origin.
      if (event.origin !== window.location.origin || event.source !== window.opener) return;
      const data = event.data as { type?: unknown; token?: unknown } | null;
      if (!data || data.type !== TOKEN_MESSAGE || typeof data.token !== "string" || !data.token) return;
      setAuthToken(data.token);
      acceptToken();
    };
    window.addEventListener("message", onToken);

    if (channel) {
      channel.onmessage = (event) => {
        const data = event.data;
        if (!fromHost(data, hostRef.current) || !isMainToPopout(data)) return;
        if (data.type === "main-closed") {
          window.close();
          return;
        }
        if (data.type === "run-replaced") {
          forget(data.runId);
          return;
        }
        if (tokenReady) apply(data);
        else pending = data;
      };
    }
    // A token copied with sessionStorage is fine too; never wait forever.
    const tokenTimer = setTimeout(acceptToken, TOKEN_WAIT_MS);

    // Changes made inside the window (history, tab choice) go back to the main window.
    const offAdapter = subscribeViewerAdapter(() => {
      if (applying) return;
      const target = getViewerTarget();
      const key = viewerTargetKeyOf(target);
      if (key !== lastTargetKey) {
        lastTargetKey = key;
        const row = getViewerRow();
        post({ type: "history", target, row });
        setTitle(popoutTitle(target, row));
        setLocator(target?.ref.locator ?? "");
      }
      const mode = getViewerRouteMode();
      if (mode !== lastMode) {
        lastMode = mode;
        post({ type: "mode", mode });
      }
    });

    // Route links inside the viewer (원본 행, IOC 발생 위치, 케이스 링크) open in the main window.
    const onLinkClick = (event: MouseEvent) => {
      if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey)
        return;
      const anchor = (event.target as Element | null)?.closest?.("a[href^='#/']");
      const hash = anchor?.getAttribute("href");
      if (!anchor || !isRouteHash(hash)) return;
      event.preventDefault();
      post({ type: "navigate", hash });
    };
    document.addEventListener("click", onLinkClick, true);

    // WHY: a note written in this window belongs to the evidence row of the main window's list, which reads it again.
    const offReview = onReviewApplied((runId) => post({ type: "invalidate", runId }));

    let boundsTimer: ReturnType<typeof setTimeout> | undefined;
    const onResize = () => {
      clearTimeout(boundsTimer);
      boundsTimer = setTimeout(() => writeBounds(windowBounds()), BOUNDS_SAVE_MS);
    };
    window.addEventListener("resize", onResize);
    const onUnload = () => {
      writeBounds(windowBounds());
      post({ type: "closed" });
    };
    window.addEventListener("beforeunload", onUnload);
    window.addEventListener("pagehide", onUnload);

    post({ type: "hello" });

    const offCommands = registerCommands(windowCommands(post));

    return () => {
      clearTimeout(tokenTimer);
      clearTimeout(boundsTimer);
      window.removeEventListener("message", onToken);
      document.removeEventListener("click", onLinkClick, true);
      window.removeEventListener("resize", onResize);
      window.removeEventListener("beforeunload", onUnload);
      window.removeEventListener("pagehide", onUnload);
      offAdapter();
      offCommands();
      offReview();
      channel?.close();
      channelRef.current = null;
    };
  }, []);

  useEffect(() => {
    document.title = `뷰어: ${title}`;
  }, [title]);

  return (
    <div className="popout-shell" data-testid="popout-shell">
      <header className="popout-bar">
        <span className="popout-bar-title">
          <Icon name="external" />
          뷰어 창
        </span>
        <span className="popout-bar-note" data-testid="popout-status">
          {phase === "orphan"
            ? "메인 창과 연결되지 않았습니다. 이 창을 닫고 메인 창에서 Ctrl+Shift+V로 다시 여세요"
            : phase === "connecting"
              ? "메인 창과 연결하는 중…"
              : "메인 창의 선택을 따라갑니다 · J/K는 메인 창에서"}
        </span>
        <button
          type="button"
          className="button ghost"
          data-testid="popout-return"
          onClick={() => {
            post({ type: "return" });
            window.close();
          }}
        >
          <Icon name="panel-right" />
          메인 창으로 되돌리기
        </button>
      </header>
      <main
        id="viewer"
        className="popout-main"
        aria-label="뷰어 창"
        tabIndex={-1}
        data-row={locator || undefined}
      >
        {phase === "orphan" ? null : <Viewer drawer />}
      </main>
      <ToastRegion />
      <LiveRegion />
    </div>
  );
}
