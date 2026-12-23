import { type ComponentType, type ReactNode, useSyncExternalStore } from "react";
import { ErrorBoundary } from "../components/ErrorBoundary";
import type { Route } from "../router";
import { useAppStore } from "../state/store";

export interface SlotProps {
  tree: Record<never, never>;
  grid: Record<never, never>;
  /** `drawer` is true when the viewer is rendered as the < 1200 px overlay drawer. */
  viewer: { drawer: boolean };
  "case-picker": Record<never, never>;
  /** Evidence integrity seal after the case picker (F8, features/case/IntegritySeal). */
  "integrity-seal": Record<never, never>;
  /** Extra status-bar chips (analysis job progress). */
  "status-extra": Record<never, never>;
}

export type SlotName = keyof SlotProps;

type AnySlotComponent = ComponentType<never>;

const stacks = new Map<SlotName, AnySlotComponent[]>();
const listeners = new Set<() => void>();
let version = 0;

function emit(): void {
  version++;
  for (const l of listeners) l();
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

const getVersion = () => version;

export function registerSlot<N extends SlotName>(
  name: N,
  component: ComponentType<SlotProps[N]>,
): () => void {
  const stack = stacks.get(name) ?? [];
  const entry = component as AnySlotComponent;
  stack.push(entry);
  stacks.set(name, stack);
  emit();
  return () => {
    const current = stacks.get(name);
    if (!current) return;
    const index = current.lastIndexOf(entry);
    if (index >= 0) current.splice(index, 1);
    emit();
  };
}

export function getSlotComponent<N extends SlotName>(name: N): ComponentType<SlotProps[N]> | undefined {
  const stack = stacks.get(name);
  return stack?.[stack.length - 1] as ComponentType<SlotProps[N]> | undefined;
}

export function useSlotComponent<N extends SlotName>(name: N): ComponentType<SlotProps[N]> | undefined {
  useSyncExternalStore(subscribe, getVersion, getVersion);
  return getSlotComponent(name);
}

type SlotElementProps<N extends SlotName> = { name: N; fallback?: ReactNode } & SlotProps[N];

const SLOT_LABELS: Record<SlotName, string> = {
  tree: "탐색 트리",
  grid: "목록",
  viewer: "원본 뷰어",
  "case-picker": "케이스 선택",
  "integrity-seal": "무결성 표시",
  "status-extra": "상태 표시",
};

const componentIds = new WeakMap<AnySlotComponent, number>();
let nextComponentId = 1;

function componentId(component: AnySlotComponent): number {
  let id = componentIds.get(component);
  if (!id) {
    id = nextComponentId++;
    componentIds.set(component, id);
  }
  return id;
}

function slotRouteKey(name: SlotName, route: Route): string {
  if (name === "viewer") {
    return `${route.runId ?? ""}|${route.row?.collection ?? ""}|${route.row?.locator ?? ""}|${route.mode ?? ""}`;
  }
  if (name === "grid") {
    return `${route.runId ?? ""}|${route.collection ?? ""}|${route.kind ?? ""}|${route.analysisId ?? ""}`;
  }
  return route.runId ?? "";
}

/** Render whatever is registered for `name` (or `fallback`). */
export function Slot<N extends SlotName>(props: SlotElementProps<N>) {
  const { name, fallback = null, ...rest } = props;
  const Component = useSlotComponent(name) as ComponentType<Record<string, unknown>> | undefined;
  const routeKey = useAppStore((s) => slotRouteKey(name, s.route));
  if (!Component) return <>{fallback}</>;
  return (
    <ErrorBoundary
      label={SLOT_LABELS[name]}
      resetKey={`${componentId(Component as AnySlotComponent)}:${routeKey}`}
    >
      <Component {...(rest as Record<string, unknown>)} />
    </ErrorBoundary>
  );
}
