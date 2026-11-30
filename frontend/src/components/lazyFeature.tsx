import { type ComponentType, lazy, Suspense } from "react";

/** Keep the shell and its key handlers mounted while just this feature loads. */
export function lazyFeature<Props extends object>(load: () => Promise<ComponentType<Props>>) {
  const Content = lazy(async () => {
    try {
      return { default: await load() };
    } catch {
      return { default: LoadError };
    }
  });

  function Feature(props: Props) {
    return (
      <Suspense fallback={<span className="skeleton" role="status" aria-label="불러오는 중" />}>
        <Content {...props} />
      </Suspense>
    );
  }

  // Native import shares in-flight requests. A speculative failure is handled on activation.
  Feature.preload = () => {
    void load().catch(() => {});
  };
  return Feature;
}

function LoadError() {
  return (
    <div role="alert">
      화면을 불러오지 못했습니다.{" "}
      <button type="button" onClick={() => window.location.reload()}>
        새로고침
      </button>
    </div>
  );
}
