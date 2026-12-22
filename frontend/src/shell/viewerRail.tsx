/** The viewer slot and the rails that stand in for it while it is collapsed or in its own window. */

import { expandViewerPane, focusViewer, VIEWER_EXPAND_ID } from "../commands/paneFocus";
import { focusPopout, returnViewerFromPopout } from "../features/viewer/popout/host";
import { Icon } from "../icons";
import { useAppStore } from "../state/store";
import { Slot } from "./slots";

export function ViewerSlot({ drawer }: { drawer: boolean }) {
  return <Slot name="viewer" drawer={drawer} fallback={<p className="pane-empty">선택된 행이 없습니다</p>} />;
}

/**
 * The collapsed viewer (review #19): an icon-only rail (panel-right-open) with a tooltip; a dot
 * on the icon says a row is selected and waiting in the viewer.
 */
export function ViewerRail() {
  const hasRow = useAppStore((s) => Boolean(s.route.row));
  const label = hasRow ? "뷰어 펼치기 (선택한 행 있음)" : "뷰어 펼치기";
  return (
    <div className="viewer-rail" data-testid="viewer-rail">
      <button
        type="button"
        id={VIEWER_EXPAND_ID}
        className="viewer-rail-button"
        aria-label="뷰어 펼치기"
        aria-description={hasRow ? "선택한 행이 있습니다" : undefined}
        aria-expanded={false}
        title={label}
        data-has-row={hasRow ? "" : undefined}
        onClick={() => {
          expandViewerPane();
          // Focus follows into the viewer once it renders (the rail button goes away).
          focusViewer();
        }}
      >
        <span className="viewer-rail-icon">
          <Icon name="panel-right-open" />
          {hasRow ? <span className="viewer-rail-dot" aria-hidden="true" /> : null}
        </span>
      </button>
    </div>
  );
}

/**
 * The viewer lives in its own window (U-F2): the pane is a rail that says so, with 되돌리기 and a
 * button that brings the viewer window forward. Both buttons sit at the top of the rail: at the
 * bottom, 되돌리기 lay under the bottom-right toast stack (a lingering toast took its clicks).
 */
export function PopoutRail() {
  return (
    <div className="viewer-rail viewer-rail-popout" data-testid="viewer-popout-rail">
      <button
        type="button"
        className="viewer-rail-button"
        aria-label="뷰어 창 앞으로 가져오기"
        title="뷰어 창 앞으로 가져오기"
        onClick={() => focusPopout()}
      >
        <span className="viewer-rail-icon">
          <Icon name="external" />
        </span>
      </button>
      <button
        type="button"
        className="viewer-rail-button"
        aria-label="창으로 보는 중 · 되돌리기 (뷰어 창을 닫고 이 열에 다시 표시)"
        title="되돌리기 — 뷰어 창을 닫고 이 열에 다시 표시"
        data-testid="viewer-popout-return"
        onClick={() => {
          returnViewerFromPopout();
          focusViewer();
        }}
      >
        <span className="viewer-rail-icon">
          <Icon name="panel-right-open" />
        </span>
      </button>
      <p className="viewer-rail-text">창으로 보는 중</p>
    </div>
  );
}
