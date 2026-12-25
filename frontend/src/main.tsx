import { QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./app/App";
import { createAppQueryClient } from "./app/queryClient";
import { registerAppSlots } from "./app/registerSlots";
import { isPopoutWindow } from "./features/viewer/popout/protocol";
import { canonicalizeHash, captureLaunchToken } from "./router";
import { initPrefs } from "./state/slices/prefs";
import { emit, sessionStarted } from "./telemetry/telemetry";
// Bundled fonts (U-V2, no CDN): Pretendard Variable subset + JetBrains Mono Variable,
// built from the npm packages by src/assets/fonts/build_fonts.py.
import "./assets/fonts/fonts.css";
import "./tokens/tokens.css";
import "./app/shell.css";
import "./app/statusbar.css";
import "./app/overlays.css";
import "./app/panes.css";
import "./tokens/controls.css";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { lazyFeature } from "./components/lazyFeature";

const PopoutApp = lazyFeature(() => import("./features/viewer/popout/PopoutApp").then((m) => m.PopoutApp));

// The viewer window (U-F2, `?popout=viewer`): the same bundle, only the viewer; it gets its token
// from the main window by postMessage and never reads a route.
const popout = isPopoutWindow();
if (!popout) {
  // `#token=` launch fragment → session storage; any route sharing the fragment is kept.
  captureLaunchToken();
  // Legacy `#/case/{run}/{collection}` links → `#/case/{run}/{stage}/{view}` (console-ia §3).
  canonicalizeHash();
}
initPrefs();
if (!popout) {
  registerAppSlots();
  emit(sessionStarted(window.innerWidth, navigator.language));
}

const queryClient = createAppQueryClient();

const container = document.getElementById("root");
if (!container) throw new Error("missing #root container");

createRoot(container).render(
  <StrictMode>
    <ErrorBoundary label="화면" outermost>
      <QueryClientProvider client={queryClient}>{popout ? <PopoutApp /> : <App />}</QueryClientProvider>
    </ErrorBoundary>
  </StrictMode>,
);
