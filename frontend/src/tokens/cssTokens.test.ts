import { readdirSync, readFileSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { describe, expect, it } from "vitest";

const srcRoot = resolve(__dirname, "..");

function walk(dir: string, exts: readonly string[]): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(full, exts));
    else if (exts.some((ext) => full.endsWith(ext))) out.push(full);
  }
  return out;
}

describe("CSS custom property references (review #27)", () => {
  it("every var(--token) without a fallback in src/**/*.css is defined in CSS or set in TS", () => {
    const cssFiles = walk(srcRoot, [".css"]);
    const tsFiles = walk(srcRoot, [".ts", ".tsx"]);
    const defined = new Set<string>();
    for (const file of cssFiles) {
      const text = readFileSync(file, "utf8");
      for (const match of text.matchAll(/(--[a-zA-Z0-9-]+)\s*:/g)) {
        if (match[1]) defined.add(match[1]);
      }
    }
    for (const file of tsFiles) {
      const text = readFileSync(file, "utf8");
      for (const match of text.matchAll(/["'`](--[a-zA-Z0-9-]+)["'`]/g)) {
        if (match[1]) defined.add(match[1]);
      }
    }
    const missing: string[] = [];
    for (const file of cssFiles) {
      const text = readFileSync(file, "utf8");
      const rel = relative(srcRoot, file).split(sep).join("/");
      for (const match of text.matchAll(/var\(\s*(--[a-zA-Z0-9-]+)\s*\)/g)) {
        const token = match[1];
        if (token && !defined.has(token)) missing.push(`${rel}: ${token}`);
      }
    }
    expect(missing).toEqual([]);
  });
});
