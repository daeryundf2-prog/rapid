import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

describe("vite.config.ts native configLoader compatibility (review #38)", () => {
  it("imports local TypeScript helper with explicit .ts file extension", () => {
    const configPath = resolve(import.meta.dirname, "../../vite.config.ts");
    const source = readFileSync(configPath, "utf-8");
    expect(source).not.toMatch(/from\s+["']\.\/src\/featureMap\/elements["']/);
    expect(source).toMatch(/from\s+["']\.\/src\/featureMap\/elements\.ts["']/);
  });
});
