import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { cleanup, render } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { routeDocumentTitle } from "../app/documentTitle";
import { Brand } from "./BrandMark";

afterEach(cleanup);

describe("Rapid UI product branding", () => {
  it("renders Rapid wordmark without legacy product names", () => {
    const { container } = render(<Brand />);
    const word = container.querySelector(".brand-word");
    expect(word?.textContent?.trim()).toBe("Rapid");
    expect(container.textContent).not.toMatch(/RapidForensic|RapidTriage/);
  });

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

  it("uses Rapid as base document title for landing and case routes", () => {
    expect(routeDocumentTitle({ runId: null, collection: null }, null)).toBe("Rapid");
    const caseTitle = routeDocumentTitle(
      { runId: "run-1", collection: "files" },
      { run_id: "run-1", request: { root: "D:/evidence/sample.E01" } },
    );
    expect(caseTitle).toBe("파일/미디어 · sample.E01 — Rapid");
    expect(caseTitle).not.toMatch(/RapidForensic|RapidTriage/);
  });
});
