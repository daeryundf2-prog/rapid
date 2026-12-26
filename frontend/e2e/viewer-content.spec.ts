import { execFileSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, type Page, test } from "@playwright/test";
import { HEADERS, openList, removeScratch, TOKEN } from "./helpers";

let base: string | undefined;
let runId: string;

test.beforeAll(async ({ request }) => {
  base = mkdtempSync(join(tmpdir(), "rt-v2-viewer-content-"));
  const root = join(base, "evidence");
  execFileSync(
    process.env.RAPIDTRIAGE_PYTHON || "python",
    [
      "-c",
      `
import base64, sys, wave, zipfile
from pathlib import Path
from tests.test_parser_quality_core import build_hwp
from tests.test_rapidtriage_docs import write_minimal_docx, write_minimal_pdf, write_minimal_pptx, write_minimal_xlsx_workbook

root = Path(sys.argv[1])
root.mkdir()
write_minimal_docx(root / 'word.docx', 'Word sample')
write_minimal_pdf(root / 'page.pdf', 'PDF sample')
write_minimal_pptx(root / 'slides.pptx', 'Slide sample')
write_minimal_xlsx_workbook(root / 'book.xlsx', 'Cell sample')
(root / 'legacy.hwp').write_bytes(build_hwp('HWP sample'))
with zipfile.ZipFile(root / 'document.hwpx', 'w') as z:
    z.writestr('Contents/section0.xml', '<section xmlns:h="test"><h:p><h:t>HWPX sample</h:t></h:p></section>')
(root / 'note.txt').write_text('Text sample', encoding='utf-8')
(root / 'note.md').write_text('# Markdown sample', encoding='utf-8')
(root / 'table.csv').write_text('Name,Value\\nSample,42', encoding='utf-8')
(root / 'image.png').write_bytes(bytes.fromhex('89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000b49444154789c6360000200000500017a5eab3f0000000049454e44ae426082'))
with wave.open(str(root / 'sound.wav'), 'wb') as f:
    f.setparams((1, 2, 8000, 0, 'NONE', ''))
    f.writeframes(b'\\x00\\x00' * 16000)
(root / 'sound.wav.vtt').write_text('WEBVTT\\n\\n00:00.500 --> 00:01.250\\nAudio cue\\n', encoding='utf-8')
(root / 'broken.mp4').write_bytes(b'not a playable video')
# One-second 32×18 VP8 clip generated with FFmpeg; no extra tool is needed for the test.
(root / 'video.webm').write_bytes(base64.b64decode(
    'GkXfo59ChoEBQveBAULygQRC84EIQoKEd2VibUKHgQJChYECGFOAZwH/////////EU2bdKtNu4tT'
    'q4QVSalmU6yBoU27i1OrhBZUrmtTrIHLTbuMU6uEElTDZ1OsggEY7AEAAAAAAABoAAAAAAAAAAAA'
    'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
    'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAVSalmpSrXsYMPQkBNgIxMYXZm'
    'NjMuMS4xMDFXQYxMYXZmNjMuMS4xMDEWVK5ryK4BAAAAAAAAP9eBAXPFiHZuu03+DH5fnIEAIrWc'
    'g3VuZIiBAIaFVl9WUDiDgQEj44OEDuaygOCQsIEguoESmoECVbCEVbmBARJUw2fWc3OfY8CAZ8iZ'
    'RaOHRU5DT0RFUkSHjExhdmY2My4xLjEwMXNzsWPAi2PFiHZuu03+DH5fZ8igRaOHRU5DT0RFUkSH'
    'k0xhdmM2My4xLjEwMSBsaWJ2cHgfQ7Z1QIfngQCjvYEAAIDQAgCdASogABIAAEcIhYWIhYSIAgIC'
    'daoD+AIIIQg9AP7/TRL//FhX8WFfxYV/8WFf/PzO7cX85gCjlYEA+gCxAQAFEKwAGAAYWC/0AAhw'
    'AKOVgQH0ALEBAAUQrAAYABhYL/QACHAAo5WBAu4AsQEABRCsABgAGFgv9AAIcAA='))
`,
      root,
    ],
    { cwd: join(import.meta.dirname, "../..") },
  );
  const response = await request.post("/api/runs", {
    headers: HEADERS,
    data: { root, mode: "fraud", output_dir: join(base, "run"), read_only: true, wait: true },
  });
  expect(response.status(), await response.text()).toBe(202);
  runId = (await response.json()).run_id;
});

test.afterAll(() => {
  if (base) removeScratch(base);
});

async function openFile(page: Page, file: string, inventoryCategory?: "other" | "videos") {
  await page.goto(`/v2/#token=${TOKEN}`);
  await expect(page).not.toHaveURL(/token=/);
  await page.evaluate(
    ({ run, name, category }) => {
      // WHY: The fraud profile inventories WAV as other and videos under their own evidence category.
      const inventory = category ? `&category=inventory%3A${category}` : "";
      window.location.hash = `#/case/${run}/explore/files?path=${encodeURIComponent(name)}${inventory}`;
    },
    { run: runId, name: file, category: inventoryCategory },
  );
  await page.getByRole("grid").getByText(file, { exact: true }).first().click();
  const viewer = page.getByRole("region", { name: "원본 뷰어" });
  await expect(viewer).toBeVisible();
  return viewer;
}

for (const [file, body] of [
  ["word.docx", "Word sample"],
  ["slides.pptx", "Slide sample"],
  ["book.xlsx", "A1: Cell sample"],
  ["legacy.hwp", "HWP sample"],
  ["document.hwpx", "HWPX sample"],
  ["note.txt", "Text sample"],
  ["note.md", "# Markdown sample"],
  ["table.csv", "Sample,42"],
] as const) {
  test(`${file} opens on its readable content`, async ({ page }) => {
    const viewer = await openFile(page, file);
    await expect(viewer.locator(".viewer-lines")).toContainText(body);
  });
}

test("a PDF opens on its extracted text where the browser's PDF renderer is off", async ({ page }) => {
  await page.addInitScript(() =>
    Object.defineProperty(Navigator.prototype, "pdfViewerEnabled", { get: () => false }),
  );
  const viewer = await openFile(page, "page.pdf");
  await expect(viewer.getByText(/원본 모양이 아니라 뽑은 글자/)).toBeVisible();
  await expect(viewer.locator(".viewer-lines")).toContainText("PDF sample");
});

test("the photo decodes in the image tab", async ({ page }) => {
  const viewer = await openFile(page, "image.png");
  const image = viewer.getByRole("img", { name: "image.png", exact: true });
  await expect
    .poll(() => image.evaluate((img) => img instanceof HTMLImageElement && img.naturalWidth))
    .toBe(1);
});

test("the WAV cue seeks in the actual audio player", async ({ page }) => {
  const viewer = await openFile(page, "sound.wav", "other");
  await viewer.getByText(/전사·자막 확인/).click();
  const cue = viewer.getByRole("button", { name: /Audio cue/ });
  await expect(cue).toBeEnabled();
  await cue.click();
  await expect
    .poll(() =>
      viewer
        .locator("audio")
        .evaluate((audio) => (audio instanceof HTMLAudioElement ? audio.currentTime : 0)),
    )
    .toBeGreaterThanOrEqual(0.5);
});

test("unplayable video offers the original instead of broken controls", async ({ page }) => {
  const viewer = await openFile(page, "broken.mp4", "videos");
  await expect(viewer.getByText(/브라우저가 재생하지 못하는 형식/)).toBeVisible();
  await expect(
    viewer.locator(".viewer-unavailable").getByRole("button", { name: "원본 받기" }),
  ).toBeVisible();
  await expect(viewer.locator("video")).toHaveCount(0);
});

test("WebM renders frames in the video player", async ({ page }) => {
  const viewer = await openFile(page, "video.webm", "videos");
  const video = viewer.locator("video");
  await expect(video).toBeVisible();
  await expect
    .poll(() => video.evaluate((element) => element instanceof HTMLVideoElement && element.videoWidth))
    .toBe(32);
});

for (const width of [1440, 390]) {
  test(`viewer loading respects reduced motion at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 });
    await page.emulateMedia({ reducedMotion: "reduce" });
    let release: (() => void) | undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    await page.route("**/api/runs/*/source-preview?**", async (route) => {
      await gate;
      await route.continue();
    });
    try {
      const viewer = await openFile(page, "book.xlsx");
      const skeleton = viewer.locator(".viewer-skeleton .skeleton").first();
      await expect(skeleton).toBeVisible();
      await expect(skeleton).toHaveCSS("animation-duration", "0s");
      if (process.env.RAPIDTRIAGE_VIEWER_CAPTURE)
        await page.screenshot({ path: `${process.env.RAPIDTRIAGE_VIEWER_CAPTURE}/pending-${width}.png` });
      release?.();
      await expect(viewer.locator(".viewer-lines")).toContainText("A1: Cell sample");
      if (process.env.RAPIDTRIAGE_VIEWER_CAPTURE)
        await page.screenshot({ path: `${process.env.RAPIDTRIAGE_VIEWER_CAPTURE}/loaded-${width}.png` });
    } finally {
      release?.();
    }
  });
}

for (const width of [1440, 1100]) {
  test(`J opens each file on its content, near the top, whatever tab the last row was on (${width})`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height: 900 });
    await openList(page, `#/case/${runId}/explore/files`);
    const rows = page.locator('[role="grid"] [role="row"][data-row-key]');
    await rows.first().locator(".grid-cell-first").click();
    if (width === 1100) await page.keyboard.press("Enter");
    const viewer = page.getByRole("region", { name: "원본 뷰어" });
    const tabs = viewer.getByRole("tab");
    const place = viewer.getByRole("group", { name: "지금 조건의 목록에서 위치" });
    const next = place.getByRole("button", { name: /^다음 행/ });
    const count = await rows.count();
    expect(count).toBeGreaterThan(3);
    for (let index = 1; index <= count; index += 1) {
      await expect(place).toContainText(new RegExp(`^${index} / `));
      await expect(viewer).toHaveAttribute("aria-busy", "false");
      await expect(tabs.first()).toHaveAttribute("aria-selected", "true");
      await expect(tabs.first()).not.toHaveText(/헥스|메타/);
      await expect(tabs.last()).toHaveText("메타");
      const top = await viewer.evaluate((element) => {
        const panel = [...element.querySelectorAll('[role="tabpanel"]')].find(
          (p) => !p.hasAttribute("hidden"),
        );
        return (panel?.getBoundingClientRect().top ?? 1e6) - element.getBoundingClientRect().top;
      });
      expect(top).toBeLessThanOrEqual(150);
      await tabs.last().click();
      if (index < count) await next.click();
    }
  });
}
