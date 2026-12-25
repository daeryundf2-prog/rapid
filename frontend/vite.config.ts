import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import type { Plugin } from "vite";
import { defineConfig } from "vitest/config";

import { withFeatureSelectors } from "./src/featureMap/elements.ts";

const here = fileURLToPath(new URL(".", import.meta.url));

/**
 * Inputs of the shipped console (D16 #10): everything under src/ except tests and the generated
 * schema type declarations (types only, no runtime code), plus the page, the build config and the
 * dependency pins. Keep aligned with tests/test_d16_time.py `console_source_digest`, which fails
 * when the committed bundle in rapidtriage/web/static/v2 was not rebuilt from these files.
 */
function sourceFiles(): string[] {
  const files = readdirSync(join(here, "src"), { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile() && !entry.name.startsWith("."))
    .map((entry) => relative(here, join(entry.parentPath, entry.name)).split(sep).join("/"))
    .filter(
      (path) =>
        !path.startsWith("src/schemas/") && !/\.test\.tsx?$/.test(path) && path !== "src/testSetup.ts",
    );
  return [...files, "index.html", "vite.config.ts", "package.json", "package-lock.json"].sort();
}

/** sha256 over `path NUL sha256(bytes) LF` of every source file, sorted by path. */
function consoleSourceDigest(): string {
  const digest = createHash("sha256");
  for (const path of sourceFiles()) {
    const content = createHash("sha256")
      .update(readFileSync(join(here, path)))
      .digest("hex");
    digest.update(`${path}\0${content}\n`);
  }
  return digest.digest("hex");
}

/** `<meta name="rapidtriage-console-source">` in the built page: the source the bundle came from. */
function consoleSourceStamp(): Plugin {
  return {
    name: "rapidtriage-console-source",
    apply: "build",
    transformIndexHtml: () => [
      {
        tag: "meta",
        attrs: { name: "rapidtriage-console-source", content: `sha256:${consoleSourceDigest()}` },
        injectTo: "head",
      },
    ],
  };
}

/** WHY: verdict console: with two copies of React in the bundle the first hook fails and the console never opens. */
function oneReact(): Plugin {
  return {
    name: "rapidtriage-one-react",
    apply: "build",
    generateBundle(_options, bundle) {
      const folders = new Map<string, Set<string>>([
        ["react", new Set()],
        ["react-dom", new Set()],
      ]);
      for (const output of Object.values(bundle)) {
        if (output.type !== "chunk") continue;
        for (const id of output.moduleIds) {
          const [, folder, name] =
            /^\0*(.*\/node_modules\/(react|react-dom))\/cjs\//.exec(id.replaceAll("\\", "/")) ?? [];
          if (folder && name) folders.get(name)?.add(folder);
        }
      }
      for (const [name, found] of folders)
        if (found.size !== 1)
          this.error(
            `the bundle must hold one ${name}, found ${found.size}; install the packages again with npm ci: ${[...found].join(", ")}`,
          );
    },
  };
}

export default defineConfig({
  resolve: { dedupe: ["react", "react-dom"] },
  plugins: [
    {
      name: "console-feature-selectors",
      enforce: "pre",
      transform(source, id) {
        if (
          !id.startsWith(`${join(here, "src").split(sep).join("/")}/`) ||
          !id.endsWith(".tsx") ||
          /(?:\.test|testSupport|testUtils)\.tsx$/.test(id)
        )
          return null;
        return withFeatureSelectors(id, source);
      },
    },
    react(),
    consoleSourceStamp(),
    oneReact(),
  ],
  base: "/v2/",
  build: {
    outDir: "../rapidtriage/web/static/v2",
    emptyOutDir: true,
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            { name: "runtime", tags: ["$initial"], test: /[\\/]node_modules[\\/]/, priority: 2 },
            { name: "families", test: /families\.fallback\.json$/, priority: 1 },
            { name: "shell", tags: ["$initial"] },
          ],
        },
      },
    },
  },
  server: {
    port: 5174,
    proxy: {
      // RAPIDTRIAGE_API_PORT lets parallel worktrees run their own API (default 8710).
      "/api": `http://127.0.0.1:${process.env.RAPIDTRIAGE_API_PORT || "8710"}`,
    },
  },
  test: {
    environment: "jsdom",
    include: ["src/**/*.test.{ts,tsx}"],
    setupFiles: ["src/testSetup.ts"],
  },
});
