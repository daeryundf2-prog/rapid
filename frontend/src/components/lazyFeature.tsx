import { type ComponentType, useEffect, useState } from "react";

/**
 * Keep the shell and its key handlers mounted while just this feature loads.
 *
 * Not React.lazy + Suspense: a Suspense reveal is throttled (~300 ms) even when the chunk is
 * already in, and React.lazy keeps a failed load forever. Here a loaded feature renders
 * synchronously, and a failed load is forgotten: the next mount, or 다시 시도, imports again.
 * A failed stylesheet is fetched again then (Vite's preload helper skips a stylesheet it tried
 * once). A failed script stays failed in Chromium, which keeps a failed module URL for the
 * page's lifetime, so the error also offers a reload; the route (row, mode) lives in the URL.
 */
export function lazyFeature<Props extends object>(load: () => Promise<ComponentType<Props>>) {
  let loaded: ComponentType<Props> | null = null;
  let pending: Promise<unknown> | null = null;
  let failedBefore = false;
  const start = () => {
    pending ??= (failedBefore ? refetchFailedStylesheets() : Promise.resolve()).then(load).then(
      (component) => {
        loaded = component;
      },
      (error: unknown) => {
        pending = null;
        failedBefore = true;
        throw error;
      },
    );
    return pending;
  };

  function Feature(props: Props) {
    const [failed, setFailed] = useState(false);
    const [, setReady] = useState(false);
    useEffect(() => {
      if (loaded || failed) return;
      let live = true;
      start().then(
        () => live && setReady(true),
        () => live && setFailed(true),
      );
      return () => {
        live = false;
      };
    }, [failed]);

    if (loaded) {
      const Content = loaded;
      return <Content {...props} />;
    }
    if (failed) return <LoadError onRetry={() => setFailed(false)} />;
    // Start the import in the first render, as React.lazy does, not after the commit.
    void start().catch(() => {});
    return <span className="skeleton" role="status" aria-label="불러오는 중" />;
  }

  /** Start the import ahead of the mount (hover, focus, or a mode known before its data). */
  Feature.preload = () => {
    void start().catch(() => {});
  };
  return Feature;
}

// Stylesheet links whose load failed (an errored link still has an empty `sheet`, so record the
// error event itself; `error` does not bubble, hence the capture listener).
const failedStylesheets = new Set<HTMLLinkElement>();
document.addEventListener(
  "error",
  (event) => {
    if (event.target instanceof HTMLLinkElement && event.target.rel === "stylesheet") {
      failedStylesheets.add(event.target);
    }
  },
  true,
);

/** Replace each failed stylesheet link with a fresh one and wait for those to load. */
function refetchFailedStylesheets(): Promise<unknown> {
  const failed = [...failedStylesheets];
  failedStylesheets.clear();
  return Promise.all(
    failed.map(
      (old) =>
        new Promise((resolve, reject) => {
          const link = old.cloneNode() as HTMLLinkElement;
          link.addEventListener("load", resolve);
          link.addEventListener("error", reject);
          old.replaceWith(link);
        }),
    ),
  );
}

function LoadError({ onRetry }: { onRetry: () => void }) {
  return (
    <div role="alert">
      화면을 불러오지 못했습니다.{" "}
      <button type="button" className="button" onClick={onRetry}>
        다시 시도
      </button>{" "}
      <button type="button" className="button ghost" onClick={() => window.location.reload()}>
        새로고침
      </button>
    </div>
  );
}
