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

/** WHY: format: what a PDF needs beside itself (CJK character maps, the 14 standard fonts, the decoders of scanned pages), served by the console itself. */
const PDF_ASSETS: Readonly<Record<string, RegExp>> = {
  "legacy/build": /^pdf\.worker\.min\.mjs$/,
  cmaps: /\.bcmap$|^LICENSE$/,
  // WHY: provenance: the Liberation fonts beside these are under the GPL; Windows has its own Arial for the same text.
  standard_fonts: /\.pfb$|^LICENSE_FOXIT$/,
  wasm: /^(?:jbig2|openjpeg)_nowasm_fallback\.js$|^LICENSE_.*(?:JBIG2|OPENJPEG)$/,
};

function pdfAssets(): Plugin {
  const root = join(here, "node_modules", "pdfjs-dist");
  return {
    name: "rapidtriage-pdf-assets",
    apply: "build",
    generateBundle() {
      for (const [folder, wanted] of Object.entries(PDF_ASSETS)) {
        for (const name of readdirSync(join(root, folder)).sort()) {
          if (!wanted.test(name)) continue;
          this.emitFile({
            type: "asset",
            // WHY: provenance: a folder named build is left out of the repository.
            fileName: `pdfjs/${folder === "legacy/build" ? "worker" : folder}/${name}`,
            source: readFileSync(join(root, folder, name)),
          });
        }
      }
    },
  };
}

export default defineConfig({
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
    pdfAssets(),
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
