import { join } from "node:path";
import { expect, type Page, test } from "@playwright/test";
import { HEADERS, openRoute, removeScratch, runSampleCase } from "./helpers";

const SHOTS = process.env.HASH_LIST_SHOTS;
let runId = "";
let outputDir = "";
let hashes: Array<{ name: string; md5: string; sha256: string }> = [];

test.beforeAll(async ({ request }) => {
  test.setTimeout(240_000);
  ({ runId, outputDir } = await runSampleCase(request, "rt-v2-hash-"));
  const files = await request.get(`/api/runs/${runId}/files?offset=0&limit=100`, { headers: HEADERS });
  const { candidates } = (await files.json()) as {
    candidates: Array<{ name: string; hashes?: { md5: string; sha256: string } }>;
  };
  hashes = candidates.flatMap((row) => (row.hashes ? [{ name: row.name, ...row.hashes }] : []));
  expect(hashes.length).toBeGreaterThanOrEqual(2);
  await expect
    .poll(
      async () => {
        const index = await request.get(`/api/runs/${runId}/search/index`, { headers: HEADERS });
        const { status } = (await index.json()) as { status: string };
        if (status === "none") {
          await request.post(`/api/runs/${runId}/search/index/build`, { headers: HEADERS, data: {} });
        }
        return status;
      },
      { timeout: 120_000 },
    )
    .toBe("ready");
});

test.afterAll(() => removeScratch(outputDir));

const dialog = (page: Page) => page.getByRole("dialog", { name: "해시 목록" });
const rows = (page: Page) =>
  page.locator('[role="grid"] [role="row"][aria-rowindex]:not([aria-rowindex="1"])');

async function upload(page: Page, name: string, kind: RegExp, text: string) {
  await dialog(page).getByRole("button", { name: "해시 목록 올리기" }).click();
  const form = dialog(page).getByRole("form", { name: "해시 목록 올리기" });
  await expect(form.getByRole("button", { name: "파일 고르기…" })).toBeFocused();
  await form
    .getByLabel("올릴 파일")
    .setInputFiles({ name: `${name}.txt`, mimeType: "text/plain", buffer: Buffer.from(text) });
  await expect(form.getByLabel("목록 이름")).toHaveValue(name);
  await form.getByRole("radio", { name: kind }).check();
  await form.getByRole("button", { name: "올리기", exact: true }).click();
}

test("a list with an unreadable line is uploaded, searched, hidden and deleted", async ({ page }) => {
  const [first, second] = hashes;
  if (!first || !second) throw new Error("the sample case has no stored hashes");
  await openRoute(page, `#/case/${runId}/explore/files`);
  await expect(rows(page).first()).toBeVisible();

  await page.keyboard.press("Control+k");
  await page.getByRole("combobox", { name: "명령 또는 검색어" }).fill("해시 목록");
  await page.keyboard.press("Enter");
  await expect(dialog(page).getByText("올린 해시 목록이 없습니다.")).toBeVisible();
  await upload(page, "찾을 파일", /^찾는 목록/, `${first.md5}\n${second.sha256}\n해시가 아닌 줄\n`);
  const result = dialog(page).getByTestId("hash-upload-result");
  await expect(result).toBeFocused();
  await expect(result).toContainText("일부만 읽음");
  await expect(result).toContainText("MD5 1개, SHA-256 1개 · 형식: 텍스트");
  await result.getByText("목록에 넣지 못한 줄 1개").click();
  await expect(result.getByRole("row", { name: /^3 / })).toContainText("해시가 아닌 줄");
  await expect(dialog(page).getByTestId("hash-coverage")).toContainText(/파일 목록 \d+개 중 \d+개/);
  if (SHOTS) await page.screenshot({ path: join(SHOTS, "hash-1.png") });

  await dialog(page).getByRole("button", { name: "찾을 파일 목록으로 찾기" }).click();
  await expect(dialog(page)).toBeHidden();
  const chip = page.getByRole("button", { name: /^해시 목록: 찾을 파일/, pressed: true });
  await expect(chip).toBeVisible();
  await expect(rows(page).filter({ hasText: first.name }).first()).toBeVisible();
  await expect(rows(page).filter({ hasText: second.name }).first()).toBeVisible();
  const found = await rows(page).count();
  expect(await page.locator("body").innerText()).not.toMatch(/hs-[0-9a-f]{12}/);

  await page.getByRole("button", { name: "검색 옵션" }).click();
  await page.getByRole("button", { name: "해시 목록 열기…" }).click();
  await upload(page, "정상 파일", /^알려진 정상 목록/, `${first.sha256}\n`);
  await expect(result).toContainText("모두 읽음");
  const hide = dialog(page).getByRole("button", { name: "정상 파일 목록의 파일을 검색에서 숨기기" });
  await hide.click();
  await expect(hide).toHaveAttribute("aria-pressed", "true");
  await page.keyboard.press("Escape");
  await expect(dialog(page)).toBeHidden();
  const hidden = page.getByTestId("search-hidden-lists");
  await expect(hidden).toContainText("숨김: 정상 파일");
  await expect(rows(page).filter({ hasText: first.name })).toHaveCount(0);
  await expect(rows(page).filter({ hasText: second.name }).first()).toBeVisible();
  if (SHOTS) await page.screenshot({ path: join(SHOTS, "hash-2.png") });

  await hidden.getByRole("button", { name: "정상 파일 목록 숨기기 끄기" }).click();
  await expect(hidden).toBeHidden();
  await expect(rows(page)).toHaveCount(found);

  await page.getByRole("button", { name: "검색 옵션" }).click();
  await page.getByRole("button", { name: "해시 목록 열기…" }).click();
  for (const name of ["찾을 파일", "정상 파일"]) {
    await dialog(page)
      .getByRole("button", { name: `${name} 목록 지우기` })
      .click();
    const confirm = dialog(page).getByRole("group", { name: "해시 목록 지우기 확인" });
    await confirm.getByRole("button", { name: "지우기" }).click();
    await expect(confirm).toBeHidden();
  }
  await expect(dialog(page).getByText("올린 해시 목록이 없습니다.")).toBeVisible();
});
