import type { StateCreator } from "zustand";
import { readStored, readStoredJson, writeStored } from "../storage";
import type { AppState } from "../store";

/**
 * Colour modes (each a complete token set in tokens.css with the same meanings): the default dark
 * and light, high-contrast dark / light (AAA text), 색약 안전 (status colours chosen for red-green
 * and blue-yellow colour-vision deficiency) and 저조도 (dim, warm, low blue for night sessions).
 */
export type Theme = "dark" | "light" | "hc-dark" | "hc-light" | "cvd" | "dim";
/** The OS preference (`prefers-color-scheme`), used while the user has not chosen a mode. */
export type SystemTheme = "dark" | "light";
/** Row height tokens: compact 24 px · default 28 px · comfortable 32 px. */
export type Density = "compact" | "default" | "comfortable";
/** react-resizable-panels layout: panel id → percentage. */
export type PanelLayout = Record<string, number>;

export const THEME_KEY = "rapidtriage.v2.theme";
export const DENSITY_KEY = "rapidtriage.v2.density";
export const PANELS_KEY = "rapidtriage.v2.panels";
export const TIMEZONE_KEY = "rapidtriage.v2.timezone";
export const TREE_PANEL_KEY = "rapidtriage.v2.treePanel";

/**
 * Which tree-fold memory a collection uses (F24, review X2): the explore event lists (timeline,
 * search) start with the evidence tree folded to a strip; the browsing views and the review
 * board's panel (판정 filters, 태그 관리 — not the evidence tree) start open. Each kind remembers
 * the analyst's own choice.
 */
export type TreePanelKind = "timeline" | "search" | "review" | "browse";
export type TreePanelPins = Partial<Record<TreePanelKind, "hidden" | "shown">>;
export const TREE_PANEL_FOLDED_BY_DEFAULT: readonly TreePanelKind[] = ["timeline", "search"];

export function treePanelKind(collection: string | null | undefined): TreePanelKind {
  return collection === "timeline" || collection === "search" || collection === "review"
    ? collection
    : "browse";
}

/** The wide stage panel is folded to its strip (never in the narrow drawer layout). */
export function treePanelHidden(
  state: Pick<PrefsSlice, "treePanelPins"> & { treeIsDrawer: boolean; route: { collection: string | null } },
): boolean {
  if (state.treeIsDrawer) return false;
  const kind = treePanelKind(state.route.collection);
  const pin = state.treePanelPins[kind];
  return pin ? pin === "hidden" : TREE_PANEL_FOLDED_BY_DEFAULT.includes(kind);
}

function isTreePanelPins(value: unknown): value is TreePanelPins {
  return (
    !!value &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.entries(value).every(
      ([key, pin]) =>
        ["timeline", "search", "review", "browse"].includes(key) && (pin === "hidden" || pin === "shown"),
    )
  );
}

export const DENSITIES: readonly Density[] = ["compact", "default", "comfortable"];
export const DENSITY_LABEL: Record<Density, string> = {
  compact: "좁게 (24px)",
  default: "기본 (28px)",
  comfortable: "넓게 (32px)",
};
export const THEMES: readonly Theme[] = ["dark", "light", "hc-dark", "hc-light", "cvd", "dim"];
export const THEME_LABEL: Record<Theme, string> = {
  dark: "다크",
  light: "라이트",
  "hc-dark": "고대비 다크",
  "hc-light": "고대비 라이트",
  cvd: "색약 안전",
  dim: "저조도 (야간)",
};
/** One line per mode for the settings dialog. */
export const THEME_HINT: Record<Theme, string> = {
  dark: "기본 어두운 화면",
  light: "밝은 사무실, 보고서 검토",
  "hc-dark": "검은 바탕, 글자 7:1 이상, 굵은 테두리",
  "hc-light": "흰 바탕, 검은 글자 7:1 이상, 굵은 테두리",
  cvd: "적록·청황 색약에서도 판정 색이 갈림",
  dim: "어둡고 따뜻한 색, 파란빛을 줄인 긴 야간 작업용",
};

export function isTheme(value: unknown): value is Theme {
  return (THEMES as readonly unknown[]).includes(value);
}

function storedTheme(): Theme | null {
  const value = readStored(THEME_KEY);
  return isTheme(value) ? value : null;
}

function storedDensity(): Density {
  const value = readStored(DENSITY_KEY);
  return (DENSITIES as readonly string[]).includes(value ?? "") ? (value as Density) : "default";
}

function storedTimezone(): string | null {
  const value = readStored(TIMEZONE_KEY);
  return value && value.length <= 64 ? value : null;
}

function isPanelLayout(value: unknown): value is PanelLayout {
  return (
    !!value &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.values(value).every((v) => typeof v === "number" && Number.isFinite(v) && v >= 0)
  );
}

export function systemTheme(): SystemTheme {
  return typeof window !== "undefined" && window.matchMedia?.("(prefers-color-scheme: light)").matches
    ? "light"
    : "dark";
}

/** Mode on screen: the user's choice, else the OS light/dark preference. */
export function effectiveTheme(theme: Theme | null, system: SystemTheme = systemTheme()): Theme {
  return theme ?? system;
}

/**
 * `data-theme` is always the mode on screen (tokens.css has one block per mode; without the
 * attribute, i.e. before any script ran, :root is the dark mode). Print uses the light palette.
 */
export function applyThemeAttribute(theme: Theme | null, system: SystemTheme = systemTheme()): void {
  document.documentElement.dataset.theme = effectiveTheme(theme, system);
}

export function applyDensityAttribute(density: Density): void {
  document.documentElement.dataset.density = density;
}

export interface PrefsSlice {
  /** Explicit user choice (persisted per browser); null = follow the OS light/dark preference. */
  theme: Theme | null;
  /** Current OS preference, kept live by the shell's media listener (useSystemThemeSync). */
  systemTheme: SystemTheme;
  density: Density;
  panelLayout: PanelLayout | null;
  /** Explicit display timezone ("utc" | "local" | IANA); null = default (evidence tz, else local). */
  timezone: string | null;
  setTimezone: (timezone: string | null) => void;
  setTheme: (theme: Theme | null) => void;
  toggleTheme: () => void;
  /** OS preference changed: re-applies the attribute while no mode is chosen. */
  setSystemTheme: (theme: SystemTheme) => void;
  setDensity: (density: Density) => void;
  cycleDensity: () => void;
  setPanelLayout: (layout: PanelLayout | null) => void;
  /** Wide stage panel folded / shown per collection kind, the analyst's pins (persisted). */
  treePanelPins: TreePanelPins;
  /** Pin the current collection kind's stage panel folded (strip) or shown. */
  setTreePanelHidden: (hidden: boolean) => void;
}

export const createPrefsSlice: StateCreator<AppState, [], [], PrefsSlice> = (set, get) => ({
  theme: storedTheme(),
  systemTheme: systemTheme(),
  density: storedDensity(),
  panelLayout: readStoredJson(PANELS_KEY, isPanelLayout),
  timezone: storedTimezone(),
  treePanelPins: readStoredJson(TREE_PANEL_KEY, isTreePanelPins) ?? {},
  setTreePanelHidden: (hidden) => {
    const kind = treePanelKind(get().route.collection);
    const pins: TreePanelPins = { ...get().treePanelPins, [kind]: hidden ? "hidden" : "shown" };
    writeStored(TREE_PANEL_KEY, JSON.stringify(pins));
    set({ treePanelPins: pins });
  },
  setTimezone: (timezone) => {
    writeStored(TIMEZONE_KEY, timezone);
    set({ timezone });
  },
  setTheme: (theme) => {
    writeStored(THEME_KEY, theme);
    applyThemeAttribute(theme, get().systemTheme);
    set({ theme });
  },
  /** 다크 ↔ 라이트 by the brightness of the mode on screen (light-surfaced modes → dark). */
  toggleTheme: () => {
    get().setTheme(isLightTheme(effectiveTheme(get().theme, get().systemTheme)) ? "dark" : "light");
  },
  setSystemTheme: (theme) => {
    set({ systemTheme: theme });
    if (get().theme === null) applyThemeAttribute(null, theme);
  },
  setDensity: (density) => {
    writeStored(DENSITY_KEY, density);
    applyDensityAttribute(density);
    set({ density });
  },
  cycleDensity: () => {
    const index = DENSITIES.indexOf(get().density);
    get().setDensity(DENSITIES[(index + 1) % DENSITIES.length] ?? "default");
  },
  setPanelLayout: (layout) => {
    writeStored(PANELS_KEY, layout ? JSON.stringify(layout) : null);
    set({ panelLayout: layout });
  },
});

/** Modes with light surfaces (dark text). */
export function isLightTheme(theme: Theme): boolean {
  return theme === "light" || theme === "hc-light";
}

/** Screen-reader confirmation after a colour-mode change ("색상 모드: 고대비 다크"). */
export function themeAnnouncement(theme: Theme | null, system: SystemTheme): string {
  const shown = THEME_LABEL[effectiveTheme(theme, system)];
  return theme === null ? `색상 모드: 시스템 설정 따르기 (${shown})` : `색상 모드: ${shown}`;
}

/** Apply the persisted (or OS) mode and density attributes before first paint. */
export function initPrefs(): void {
  applyThemeAttribute(storedTheme());
  applyDensityAttribute(storedDensity());
}
