import { type ComponentType, useEffect, useState } from "react";

/**
 * Keep the shell and its key handlers mounted while just this feature loads.
 *
 * Not React.lazy + Suspense: a Suspense reveal is throttled (~300 ms) even when the chunk is
 * already in, and React.lazy keeps a failed load forever. Here a loaded feature renders
 * synchronously, and a failed load is forgotten, so the next mount imports again.
 * A failed stylesheet can be fetched again (다시 시도; Vite's preload helper never retries
 * one). A failed script cannot: Chromium keeps a failed module URL for the page's lifetime,
 * so that error asks for a reload; the route (row, mode) lives in the URL.
 */
export function lazyFeature<Props extends object>(load: () => Promise<ComponentType<Props>>) {
  let loaded: ComponentType<Props> | null = null;
  let pending: Promise<unknown> | null = null;
  const start = () => {
    pending ??= refetchFailedStylesheets()
      .then(load)
      .then(
        (component) => {
          loaded = component;
        },
        (error: unknown) => {
          pending = null;
          throw error;
        },
      );
    return pending;
  };

  function Feature(props: Props) {
    const [failure, setFailure] = useState<LoadFailure | null>(null);
    const [, setReady] = useState(false);
    useEffect(() => {
      if (loaded || failure) return;
      let live = true;
      start().then(
        () => live && setReady(true),
        () => live && setFailure(failedStylesheets.size > 0 ? "stylesheet" : "script"),
      );
      return () => {
        live = false;
      };
    }, [failure]);

    if (loaded) {
      const Content = loaded;
      return <Content {...props} />;
    }
    if (failure) return <LoadError failure={failure} onRetry={() => setFailure(null)} />;
    // Start the import in the first render, as React.lazy does, not after the commit.
    void start().catch(() => {});
    // Not a live region: the shell's one status region speaks; several placeholders at once
    // would each announce.
    return <span className="skeleton" aria-hidden="true" />;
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

/** What failed: a stylesheet can be fetched again in place; a script needs a reload. */
type LoadFailure = "stylesheet" | "script";

function LoadError({ failure, onRetry }: { failure: LoadFailure; onRetry: () => void }) {
  const reload = (
    <button type="button" className="button" onClick={() => window.location.reload()}>
      새로고침
    </button>
  );
  if (failure === "script") {
    return <div role="alert">화면을 불러오지 못했습니다. 새로고침이 필요합니다. {reload}</div>;
  }
  return (
    <div role="alert">
      화면을 불러오지 못했습니다.{" "}
      <button type="button" className="button" onClick={onRetry}>
        다시 시도
      </button>{" "}
      {reload}
    </div>
  );
}
