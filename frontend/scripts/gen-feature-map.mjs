// Run the generator with the same jsdom and Vite transforms as the console registry tests.
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
for (const [entry, ...args] of [
  ["vitest/vitest.mjs", "run", "src/featureMap.test.ts", "-t", "synchronized"],
  ["@biomejs/biome/bin/biome", "format", "--write", "feature-map.json"],
]) {
  execFileSync(
    process.execPath,
    [fileURLToPath(new URL(`../node_modules/${entry}`, import.meta.url)), ...args],
    {
      cwd: root,
      env: { ...process.env, UPDATE_CONSOLE_FEATURE_MAP: "1" },
      stdio: "inherit",
    },
  );
}
