import type { InputHTMLAttributes } from "react";
import { useState } from "react";
import { BrowsePanel } from "./BrowsePanel";

/** A folder path: typed, or picked from the drives of this PC. */
export function FolderInput({
  name,
  value,
  onChange,
  ...input
}: {
  /** What the folder is for, in the name of the browse button. */
  name: string;
  value: string;
  onChange: (path: string) => void;
} & Omit<InputHTMLAttributes<HTMLInputElement>, "onChange" | "value" | "name">) {
  const [browsing, setBrowsing] = useState(false);
  return (
    <>
      <div className="case-actions" style={{ justifyContent: "stretch" }}>
        <input
          {...input}
          type="text"
          style={{ flex: 1 }}
          value={value}
          onChange={(event) => onChange(event.target.value)}
        />
        {input.disabled ? null : (
          <button
            type="button"
            className="button"
            aria-expanded={browsing}
            aria-label={`${name} 찾아보기`}
            onClick={() => setBrowsing((open) => !open)}
          >
            찾아보기
          </button>
        )}
      </div>
      {browsing ? (
        <BrowsePanel
          directoriesOnly
          initialPath={value}
          onPick={(path) => {
            onChange(path);
            setBrowsing(false);
          }}
        />
      ) : null}
    </>
  );
}
