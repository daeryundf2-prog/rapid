import { useCallback, useEffect, useMemo, useState } from "react";
import type { SourcePreview } from "../../api/viewer";
import type { ViewerMode, ViewerTarget } from "../../contracts/viewer";
import { useViewerRouteMode } from "./adapter";
import { resolveModes } from "./modes";
import { viewerSession } from "./session";
import type { AsyncState } from "./useAsync";

export function useViewerMode(
  target: ViewerTarget | null,
  key: string | null,
  previewState: AsyncState<SourcePreview>,
) {
  const { modes, best } = useMemo(
    () =>
      resolveModes({
        target,
        preview: previewState.data,
        previewError: previewState.status === "error" ? previewState.error : null,
        loading: previewState.status === "loading",
      }),
    [target, previewState],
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
  const selectMode = useCallback(
    (mode: ViewerMode) => {
      if (key) setUserMode({ key, mode });
      setRouteMode(mode);
    },
    [key, setRouteMode, setUserMode],
  );
  return { modes, best, userChoice, activeMode, selectMode };
}
