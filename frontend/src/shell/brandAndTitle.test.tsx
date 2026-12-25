import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { cleanup } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

afterEach(cleanup);

describe("Rapid UI product branding", () => {
  it("uses Rapid in frontend/index.html title and favicon aria-label", () => {
    const indexHtml = readFileSync(resolve(import.meta.dirname, "../../index.html"), "utf-8");
    expect(indexHtml).toContain("<title>Rapid</title>");
    expect(indexHtml).not.toMatch(/<title>.*(RapidForensic|RapidTriage).*<\/title>/);

    const faviconSvg = readFileSync(
      resolve(import.meta.dirname, "../../../rapidtriage/web/static/favicon.svg"),
      "utf-8",
    );
    expect(faviconSvg).toContain('aria-label="Rapid"');
    expect(faviconSvg).not.toMatch(/RapidForensic|RapidTriage/);
  });
});
