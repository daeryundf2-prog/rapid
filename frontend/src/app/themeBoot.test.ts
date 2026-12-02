import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { THEME_KEY, THEMES } from "../state/slices/prefs";

/** The inline <script id="theme-boot"> of index.html (review B2-10: no flash of the wrong mode). */
function bootScript(): string {
  const html = readFileSync(join(__dirname, "..", "..", "index.html"), "utf8");
  const match = html.match(/<script id="theme-boot">([\s\S]*?)<\/script>/);
  if (!match?.[1]) throw new Error("index.html has no theme-boot script");
  return match[1];
}

function runBoot(osLight: boolean): void {
  vi.stubGlobal(
    "matchMedia",
    (query: string) => ({ matches: osLight && query === "(prefers-color-scheme: light)" }) as MediaQueryList,
  );
  new Function(bootScript())();
}

afterEach(() => {
  vi.unstubAllGlobals();
  window.localStorage.clear();
  delete document.documentElement.dataset.theme;
});

describe("index.html theme boot", () => {
  it("reads the same storage key and the same mode list as prefs.ts", () => {
    expect(bootScript()).toContain(`"${THEME_KEY}"`);
    expect(bootScript()).toContain(JSON.stringify(THEMES).replaceAll(",", ", "));
  });

  it("applies every stored mode before the app runs, whatever the OS", () => {
    for (const mode of THEMES) {
      window.localStorage.setItem(THEME_KEY, mode);
      runBoot(true);
      expect(document.documentElement.dataset.theme).toBe(mode);
    }
  });

  it("follows the OS light/dark preference when nothing or junk is stored", () => {
    runBoot(true);
    expect(document.documentElement.dataset.theme).toBe("light");
    window.localStorage.setItem(THEME_KEY, "<x>");
    runBoot(false);
    expect(document.documentElement.dataset.theme).toBe("dark");
  });
});
