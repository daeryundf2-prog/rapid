import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test } from "@playwright/test";
import { HEADERS, openRoute } from "./helpers";

/** WHY: format: one page of 200 x 200 points with a red square on it, and the table of offsets that a PDF ends with. */
function redPage(): Buffer {
  const drawing = "1 0 0 rg 0 0 200 200 re f";
  const objects = [
    "<</Type/Catalog/Pages 2 0 R>>",
    "<</Type/Pages/Kids[3 0 R]/Count 1>>",
    "<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]/Contents 4 0 R/Resources<<>>>>",
    `<</Length ${drawing.length}>>\nstream\n${drawing}\nendstream`,
  ];
  let text = "%PDF-1.4\n";
  const offsets = objects.map((body, at) => {
    const offset = text.length;
    text += `${at + 1} 0 obj\n${body}\nendobj\n`;
    return `${String(offset).padStart(10, "0")} 00000 n \n`;
  });
  const table = text.length;
  text += `xref\n0 5\n0000000000 65535 f \n${offsets.join("")}trailer\n<</Size 5/Root 1 0 R>>\nstartxref\n${table}\n%%EOF\n`;
  return Buffer.from(text, "latin1");
}

let runId = "";
test.beforeAll(async ({ request }) => {
  test.setTimeout(240_000);
  const base = mkdtempSync(join(tmpdir(), "rt-v2-tiles-"));
  const folder = join(base, "evidence", "Users", "kim", "Documents");
  mkdirSync(folder, { recursive: true });
  writeFileSync(join(folder, "contract.pdf"), redPage());
  writeFileSync(join(folder, "broken.pdf"), "%PDF-1.7\nnothing that can be read");
  writeFileSync(join(folder, "names.csv"), "이름,전화\n고객1,010-0000-0000\n");
  writeFileSync(
    join(folder, "letter.rtf"),
    "{\\rtf1\\ansi\\pard\\qc{\\b Contract}\\par\\pard payment is due\\par}",
  );
  const created = await request.post("/api/runs", {
    headers: HEADERS,
    data: {
      root: join(base, "evidence"),
      mode: "fraud",
      output_dir: join(base, "run"),
      read_only: true,
      wait: true,
    },
    timeout: 200_000,
  });
  expect(created.status(), await created.text()).toBe(202);
  runId = ((await created.json()) as { run_id: string }).run_id;
});

test("documents are drawn under the console's own policy: a PDF by its worker, a table as cells", async ({
  page,
}) => {
  const outside: string[] = [];
  page.on("request", (request) => {
    if (!/^(?:blob|data):|^http:\/\/127\.0\.0\.1[:/]/.test(request.url())) outside.push(request.url());
  });
  await openRoute(page, `#/case/${runId}/explore/files?view=thumbnails`);
  const tile = (name: string) => page.getByRole("gridcell", { name: new RegExp(`^${name}`) });
  await expect(tile("broken.pdf")).toContainText("깨진 PDF", { timeout: 30_000 });
  await expect(tile("names.csv").getByText("고객1", { exact: true })).toBeVisible();

  const drawn = tile("contract.pdf").locator("img");
  await expect(drawn).toBeVisible({ timeout: 30_000 });
  const middle = await drawn.evaluate(async (image: HTMLImageElement) => {
    await image.decode();
    const canvas = document.createElement("canvas");
    canvas.width = image.naturalWidth;
    canvas.height = image.naturalHeight;
    const context = canvas.getContext("2d");
    context?.drawImage(image, 0, 0);
    return [...(context?.getImageData(canvas.width >> 1, canvas.height >> 1, 1, 1).data ?? [])];
  });
  expect(middle[0]).toBeGreaterThan(240);
  expect(middle[1]).toBeLessThan(20);
  expect(outside).toEqual([]);
});

test("an opened document shows its shape above its text", async ({ page }) => {
  await openRoute(page, `#/case/${runId}/explore/files`);
  const viewer = page.getByRole("region", { name: "원본 뷰어" });
  const open = (name: string) => page.getByRole("gridcell", { name, exact: true }).click();
  await open("letter.rtf");
  const pane = viewer.getByTestId("document-pane");
  await expect(pane).toHaveAttribute("data-shape", "page");
  await expect(pane.locator("strong", { hasText: "Contract" })).toHaveCSS("font-weight", "700");
  await expect(pane.locator('[data-align="center"]')).toHaveText(/Contract/);
  await expect(viewer.locator(".viewer-lines")).toContainText("payment is due");

  await open("names.csv");
  await expect(pane.getByRole("cell", { name: "고객1", exact: true })).toBeVisible();
  await expect(viewer.locator(".viewer-lines")).toContainText("고객1");
});
