import { type ReactNode, useCallback, useId, useState } from "react";
import { WaitPanel } from "../../components/WaitPanel";
import { Icon } from "../../icons";
import { readStoredJson, writeStored } from "../../state/storage";

const LAYOUT_KEY = "rt.dashboard.layout.v1";

interface CardLayout {
  collapsed: string[];
}

function isLayout(value: unknown): value is CardLayout {
  const v = value as CardLayout | null;
  return !!v && Array.isArray(v.collapsed) && v.collapsed.every((x) => typeof x === "string");
}

export interface CardLayoutState {
  collapsed: readonly string[];
  setCollapsed: (id: string, on: boolean) => void;
}

export function useCardLayout(defaultCollapsed: readonly string[] = []): CardLayoutState {
  const [collapsed, setLayout] = useState<string[]>(
    () => readStoredJson(LAYOUT_KEY, isLayout)?.collapsed ?? [...defaultCollapsed],
  );
  const setCollapsed = useCallback((id: string, on: boolean) => {
    setLayout((prev) => {
      const next = on ? [...new Set([...prev, id])] : prev.filter((x) => x !== id);
      writeStored(LAYOUT_KEY, JSON.stringify({ collapsed: next }));
      return next;
    });
  }, []);
  return { collapsed, setCollapsed };
}

export interface CardProps {
  id: string;
  title: string;
  /** Short text after the title (e.g. a total). */
  meta?: ReactNode;
  collapsed: boolean;
  onCollapsedChange: (collapsed: boolean) => void;
  children: ReactNode;
}

export function Card({ id, title, meta, collapsed, onCollapsedChange, children }: CardProps) {
  const headingId = useId();
  const bodyId = useId();
  return (
    <section
      className={`dash-card${collapsed ? " collapsed" : ""}`}
      aria-labelledby={headingId}
      data-card={id}
    >
      {/* A div, not <header>: the shell top bar is the page's only banner landmark. */}
      <div className="dash-card-head">
        <button
          type="button"
          className="dash-card-toggle"
          aria-expanded={!collapsed}
          aria-controls={bodyId}
          onClick={() => onCollapsedChange(!collapsed)}
        >
          <Icon name={collapsed ? "chevron-right" : "chevron-down"} />
          <h2 id={headingId}>{title}</h2>
        </button>
        {meta !== undefined && meta !== null ? <span className="dash-card-meta">{meta}</span> : null}
      </div>
      <div id={bodyId} className="dash-card-body" hidden={collapsed}>
        {collapsed ? null : children}
      </div>
    </section>
  );
}

/** X18 loading card body: the wait panel (label + elapsed seconds once the load is not instant). */
export function CardLoading({ label = "불러오는 중…" }: { label?: string }) {
  return <WaitPanel label={label} />;
}

/** X9 empty state: what the card is for and how to fill it. */
export function CardEmpty({ title, children }: { title?: string; children?: ReactNode }) {
  return (
    <div className="dash-empty">
      {title ? <p className="dash-empty-title">{title}</p> : null}
      {children ? <p className="dash-empty-text">{children}</p> : null}
    </div>
  );
}

export function CardError({ error }: { error: unknown }) {
  const message = error instanceof Error ? error.message : String(error ?? "");
  return <p className="error-banner">불러오지 못했습니다: {message}</p>;
}
