interface ViewerSkeletonProps {
  label: string;
  shape?: "text" | "table" | "page" | "media" | "audio";
}

const ROWS = [1, 2, 3, 4];

export function ViewerSkeleton({ label, shape = "text" }: ViewerSkeletonProps) {
  return (
    <span className="viewer-loading" aria-busy="true">
      {label ? <span className="viewer-note">{label}</span> : null}
      <span className="viewer-skeleton" data-shape={shape} aria-hidden="true">
        {shape === "page" || shape === "media" || shape === "audio" ? (
          <span className="skeleton viewer-skeleton-surface" />
        ) : (
          ROWS.map((row) => (
            <span className="viewer-skeleton-line" key={row}>
              <span className="skeleton" />
              <span className="skeleton" />
              {shape === "table" ? <span className="skeleton" /> : null}
            </span>
          ))
        )}
      </span>
    </span>
  );
}
