import { expect, type Page, type Request, test } from "@playwright/test";
import { openList, runSampleCase } from "./helpers";

const ALL = /이 목록에서 찾기/;
const CHOOSE = "판정할 행을 고르세요";
let runId = "";

test.use({ viewport: { width: 1440, height: 900 } });

test.beforeAll(async ({ request }) => {
  ({ runId } = await runSampleCase(request, "rt-v2-e2e-verdict-scope-"));
});

const rows = (page: Page) => page.locator('[role="grid"] [role="row"][data-row-key]');
const box = (page: Page, index: number) => rows(page).nth(index).getByRole("checkbox");
const cell = (page: Page, index: number) => rows(page).nth(index).locator('[role="gridcell"]').nth(1);
const scopeText = (page: Page) => page.getByTestId("status-hint-scope");
const keyOf = async (page: Page, index: number) =>
  (await rows(page).nth(index).getAttribute("data-row-key")) ?? "";
const locatorsOf = (request: Request) =>
  ((request.postDataJSON() as { targets: Array<{ locator: string }> }).targets ?? []).map((t) => t.locator);
const locatorOf = (key: string) => key.slice(key.indexOf(":/") + 1);
const isVerdict = (request: Request) => request.method() === "POST" && /review-batch/.test(request.url());

async function openFiles(page: Page) {
  await openList(page, `#/case/${runId}/explore/files`);
  await expect(rows(page).nth(7)).toBeVisible();
  await cell(page, 0).click();
}

async function judge(page: Page, key = "r"): Promise<string[]> {
  const text = (await scopeText(page).innerText()).replace(/\s+/g, " ");
  if (text.includes(CHOOSE) || text.includes("없음 ·")) {
    const sent: Request[] = [];
    const note = (request: Request) => void (isVerdict(request) && sent.push(request));
    page.on("request", note);
    await page.keyboard.press(key);
    await expect(
      page.getByText(text.includes(CHOOSE) ? `표시: ${CHOOSE}` : "표시: 선택한 행이 모두").first(),
    ).toBeAttached();
    page.off("request", note);
    return sent.flatMap(locatorsOf);
  }
  const [request] = await Promise.all([page.waitForRequest(isVerdict), page.keyboard.press(key)]);
  await request.response();
  return locatorsOf(request);
}

for (const gesture of ["checkbox", "Ctrl+click"] as const) {
  const pick = (page: Page, index: number) =>
    gesture === "checkbox" ? box(page, index).click() : cell(page, index).click({ modifiers: ["Control"] });

  test(`${gesture}: only the picked rows are judged, and none after the last one is let go`, async ({
    page,
  }) => {
    await openFiles(page);
    const three = await Promise.all([2, 4, 6].map((i) => keyOf(page, i)));
    for (const i of [2, 4, 6]) await pick(page, i);
    await expect(scopeText(page)).toHaveText("판정 대상 선택 3건");
    expect(await judge(page)).toEqual(three.map(locatorOf));

    await pick(page, 6);
    expect(await judge(page, "i")).toEqual(three.slice(0, 2).map(locatorOf));
    await pick(page, 2);
    await expect(scopeText(page)).toContainText("선택 1건");
    expect(await judge(page, "x")).toEqual([locatorOf(three[1] as string)]);
    await pick(page, 4);
    await expect(scopeText(page)).toHaveText(`판정 대상 ${CHOOSE}`);
    expect(await judge(page)).toEqual([]);
    const verdict = page
      .getByRole("region", { name: "원본 뷰어" })
      .locator('[data-status-button="relevant"]');
    await expect(verdict).toHaveAttribute("aria-disabled", "true");
    await cell(page, 4).click();
    expect(await judge(page)).toEqual([locatorOf(three[1] as string)]);
  });

  test(`${gesture}: a picked row stays the target through a sort and a filter`, async ({ page }) => {
    await openFiles(page);
    const key = await keyOf(page, 4);
    const name = (await cell(page, 4).innerText()).trim();
    await pick(page, 4);
    const header = page.getByRole("columnheader", { name: /^이름/ }).first();
    for (let i = 0; i < 2; i += 1) {
      await header.click();
      await expect(header).toHaveAttribute("aria-sort", i === 0 ? "ascending" : "descending");
      expect(await judge(page, i === 0 ? "r" : "i")).toEqual([locatorOf(key)]);
    }
    const filter = page.getByPlaceholder(ALL);
    const other = (await rows(page).locator('[role="gridcell"]:nth-child(2)').allInnerTexts())
      .map((text) => text.trim())
      .find((text) => text && !text.includes(name) && !name.includes(text)) as string;
    await filter.fill(other);
    await expect(page.locator(`[role="row"][data-row-key="${key}"]`)).toHaveCount(0);
    await expect(scopeText(page)).toContainText("숨은 선택 1건 제외");
    await filter.blur();
    expect(await judge(page)).toEqual([]);
  });
}

test("the cursor follows its row through a sort and rests when a filter takes the row away", async ({
  page,
}) => {
  await openFiles(page);
  await cell(page, 3).click();
  const key = await keyOf(page, 3);
  const name = (await cell(page, 3).innerText()).trim();
  await page.getByRole("columnheader", { name: /^이름/ }).first().click();
  const row = page.locator(`[role="grid"] [role="row"][data-row-key="${key}"]`);
  await expect(row).toHaveAttribute("tabindex", "0");
  await expect(row).toHaveClass(/is-focused/);
  expect(await judge(page)).toEqual([locatorOf(key)]);
  const other = (await rows(page).locator('[role="gridcell"]:nth-child(2)').allInnerTexts())
    .map((text) => text.trim())
    .find((text) => text && !text.includes(name) && !name.includes(text)) as string;
  const filter = page.getByPlaceholder(ALL);
  await filter.fill(other);
  await expect(row).toHaveCount(0);
  await expect(scopeText(page)).toHaveText(`판정 대상 ${CHOOSE}`);
  await filter.blur();
  expect(await judge(page)).toEqual([]);
  await page.keyboard.press("j");
  await expect(scopeText(page)).toContainText("행");
  await expect(scopeText(page)).not.toContainText(CHOOSE);
  const first = await keyOf(page, 0);
  expect(first).not.toBe(key);
  expect(await judge(page)).toEqual([locatorOf(first)]);
});

const file = (page: Page, name: string) => rows(page).filter({ hasText: name }).first();

test("a stage without a list judges nothing, and the ticks are still the target back on the list", async ({
  page,
}) => {
  await openFiles(page);
  const two = await Promise.all([2, 4].map((i) => keyOf(page, i)));
  for (const i of [2, 4]) await box(page, i).click();
  await expect(scopeText(page)).toHaveText("판정 대상 선택 2건");
  const sent: Request[] = [];
  page.on("request", (request) => void (isVerdict(request) && sent.push(request)));
  for (const [stage, url] of [
    ["Alt+1", "/intake"],
    ["Alt+2", "/process"],
    ["Alt+5", "/report"],
  ] as const) {
    await page.keyboard.press(stage);
    await expect(page).toHaveURL(new RegExp(url));
    await page.keyboard.press("r");
    await expect(page.getByText("표시: 이 단계에는 판정할 행이 없습니다").first()).toBeAttached();
  }
  expect(sent).toHaveLength(0);
  await page.keyboard.press("Alt+3");
  await expect(rows(page).nth(7)).toBeVisible();
  await expect(scopeText(page)).toHaveText("판정 대상 선택 2건");
  expect(await judge(page)).toEqual(two.map(locatorOf));
});

test("ticks judged once stay the target through a filter that keeps them", async ({ page }) => {
  await openFiles(page);
  const two = await Promise.all([3, 5].map((i) => keyOf(page, i)));
  for (const i of [3, 5]) await box(page, i).click();
  expect(await judge(page)).toEqual(two.map(locatorOf));
  const filter = page.getByPlaceholder(ALL);
  const listed = page.waitForResponse((response) => /q=\./.test(response.url()));
  await filter.fill(".");
  await listed;
  await filter.blur();
  await expect(scopeText(page)).toContainText("선택");
  expect((await judge(page, "i")).sort()).toEqual(two.map(locatorOf).sort());
});

test("after every pick was let go no sort, filter or refresh chooses a row", async ({ page }) => {
  await openList(page, `#/case/${runId}/explore/files`);
  await expect(rows(page).nth(7)).toBeVisible();
  await box(page, 3).click();
  await box(page, 3).click();
  await expect(scopeText(page)).toHaveText(`판정 대상 ${CHOOSE}`);
  const header = page.getByRole("columnheader", { name: /^이름/ }).first();
  await header.click();
  await expect(header).toHaveAttribute("aria-sort", "ascending");
  await expect(scopeText(page)).toHaveText(`판정 대상 ${CHOOSE}`);
  expect(await judge(page)).toEqual([]);

  await cell(page, 0).click();
  const kept = await keyOf(page, 0);
  const other = (await cell(page, 4).innerText()).trim();
  const filter = page.getByPlaceholder(ALL);
  await filter.fill(other);
  await expect(page.locator(`[role="row"][data-row-key="${kept}"]`)).toHaveCount(0);
  await expect(file(page, other)).toBeVisible();
  await file(page, other).getByRole("checkbox").click();
  await file(page, other).getByRole("checkbox").click();
  await filter.fill("");
  await expect(rows(page).nth(7)).toBeVisible();
  await expect(scopeText(page)).toHaveText(`판정 대상 ${CHOOSE}`);
});

test("Z after a verdict on ticked rows goes back to those rows", async ({ page }) => {
  await openFiles(page);
  const three = await Promise.all([2, 4, 6].map((i) => keyOf(page, i)));
  for (const i of [2, 4, 6]) await box(page, i).click();
  expect(await judge(page)).toEqual(three.map(locatorOf));
  await page.keyboard.press("j");
  await expect(scopeText(page)).not.toContainText("선택");
  await page.keyboard.press("z");
  await expect(scopeText(page)).toHaveText("판정 대상 선택 3건");
  expect(await judge(page, "i")).toEqual(three.map(locatorOf));
});

test("Alt+Left: a verdict's refresh does not put the list's row back in the viewer", async ({ page }) => {
  await openFiles(page);
  await cell(page, 1).click();
  const first = await keyOf(page, 1);
  await expect(scopeText(page)).toContainText("행");
  await cell(page, 3).click();
  await page.keyboard.press("Alt+ArrowLeft");
  await expect(rows(page).nth(1)).toHaveAttribute("tabindex", "0");
  await expect(scopeText(page)).not.toContainText(CHOOSE);
  const listed = page.waitForResponse((response) => /\/files\?/.test(response.url()));
  expect(await judge(page)).toEqual([locatorOf(first)]);
  await listed;
  expect(await judge(page, "i")).toEqual([locatorOf(first)]);
});

const NOT_DRAWN = "invoice-wire-transfer.txt";
const DRAWN = "breach-summary.docx";
const named = (page: Page, name: string) =>
  rows(page).filter({ has: page.getByRole("gridcell", { name, exact: true }) });
const tileOf = (page: Page, name: string) => page.locator(`[data-thumb-index][aria-label^="${name}"]`);

async function openRow(page: Page, name: string) {
  const row = named(page, name);
  await row.getByRole("gridcell", { name, exact: true }).click();
  await expect(scopeText(page)).toContainText("행");
  return locatorOf((await row.getAttribute("data-row-key")) ?? "");
}

test("the picture view names and judges its picks, and Z takes back what its bar judged", async ({
  page,
}) => {
  await openFiles(page);
  await openRow(page, NOT_DRAWN);
  await page.keyboard.press("Alt+Shift+2");
  const tiles = page.locator("[data-thumb-index]");
  await expect(tiles.first()).toBeVisible();
  // WHY: evidence: the viewer still shows a text file, which the picture view does not list.
  await expect(tileOf(page, NOT_DRAWN)).toHaveCount(0);
  await expect(scopeText(page)).toHaveText(`판정 대상 ${CHOOSE}`);
  expect(await judge(page)).toEqual([]);
  await tiles.first().click();
  await expect(scopeText(page)).toContainText("행");
  const [picture] = await judge(page);
  expect(picture).toBeTruthy();
  await tiles.first().click({ modifiers: ["Control"] });
  await expect(scopeText(page)).toContainText("선택 1건");
  const bar = page.getByRole("toolbar", { name: "선택 항목 작업" });
  const [request] = await Promise.all([
    page.waitForRequest(isVerdict),
    bar.getByRole("button", { name: "재검토" }).click(),
  ]);
  expect(locatorsOf(request)).toEqual([picture]);
  await request.response();
  await expect(bar).toContainText("Z 되돌리기");
  const [undo] = await Promise.all([page.waitForRequest(isVerdict), page.keyboard.press("z")]);
  expect(locatorsOf(undo)).toEqual([picture]);
  await tiles.first().click({ modifiers: ["Control"] });
  await expect(scopeText(page)).toHaveText(`판정 대상 ${CHOOSE}`);
  expect(await judge(page)).toEqual([]);
});

test("the picture chosen again after Alt+Left is the one judged", async ({ page }) => {
  await openFiles(page);
  const row = await openRow(page, NOT_DRAWN);
  expect(await judge(page)).toEqual([row]);
  await page.keyboard.press("Alt+Shift+2");
  const tile = page.locator("[data-thumb-index]").first();
  await tile.click();
  const [picture] = await judge(page);
  expect(picture).not.toBe(row);
  await page.keyboard.press("Alt+ArrowLeft");
  // WHY: evidence: the viewer is back on a text file, which the picture view does not list, so no evidence row is chosen.
  await expect(tileOf(page, NOT_DRAWN)).toHaveCount(0);
  await expect(scopeText(page)).toHaveText(`판정 대상 ${CHOOSE}`);
  expect(await judge(page, "i")).toEqual([]);
  await tile.click();
  expect(await judge(page, "i")).toEqual([picture]);
});

test("Alt+Left to a document that has a tile: shown, marked and judged are the same file", async ({
  page,
}) => {
  await openFiles(page);
  const row = await openRow(page, DRAWN);
  await page.keyboard.press("Alt+Shift+2");
  const title = page.getByRole("region", { name: "원본 뷰어" }).getByRole("heading", { level: 2 }).first();
  const marked = page.locator("[data-thumb-index][data-active]");
  const first = tileOf(page, DRAWN);
  const other = page.locator(`[data-thumb-index]:not([aria-label^="${DRAWN}"])`).first();
  await expect(first).toHaveAttribute("data-active", "true");
  const otherName = ((await other.locator(".thumb-name").textContent()) ?? "").trim();
  await other.click();
  await expect(title).toContainText(otherName);
  const [picture] = await judge(page);
  expect(picture).not.toBe(row);

  for (const [key, name, target, verdict] of [
    ["Alt+ArrowLeft", DRAWN, row, "i"],
    ["Alt+ArrowRight", otherName, picture, "x"],
    ["Alt+ArrowLeft", DRAWN, row, "r"],
  ] as const) {
    await page.keyboard.press(key);
    await expect(title).toContainText(name);
    await expect(marked).toHaveCount(1);
    await expect(marked).toHaveAttribute("aria-label", new RegExp(`^${name.replaceAll(".", "\\.")}`));
    await expect(marked).toHaveAttribute("tabindex", "0");
    const listed = page.waitForResponse((response) => /\/files\?/.test(response.url()));
    expect(await judge(page, verdict)).toEqual([target]);
    await listed;
    // WHY: evidence: the list that is read again after a verdict must not move the mark or the next verdict.
    await expect(title).toContainText(name);
    await expect(marked).toHaveAttribute("aria-label", new RegExp(`^${name.replaceAll(".", "\\.")}`));
  }
  await page.keyboard.press("Space");
  await expect(scopeText(page)).toHaveText(`판정 대상 선택 1건 · '${DRAWN}' 행`);
  expect(await judge(page, "i")).toEqual([row]);
});

test("after Alt+Left the highlighted row is the one shown and judged", async ({ page }) => {
  await openFiles(page);
  await cell(page, 3).click();
  const first = await keyOf(page, 3);
  await cell(page, 6).click();
  await page.keyboard.press("Alt+ArrowLeft");
  await expect(rows(page).nth(3)).toHaveAttribute("tabindex", "0");
  await expect(rows(page).nth(6)).toHaveAttribute("tabindex", "-1");
  await expect(scopeText(page)).not.toContainText(CHOOSE);
  expect(await judge(page)).toEqual([locatorOf(first)]);
});

test("back from a screen without a list shows the evidence again, and the keys go on from its row", async ({
  page,
}) => {
  await openFiles(page);
  await cell(page, 4).click();
  const title = page.getByRole("region", { name: "원본 뷰어" }).getByRole("heading", { level: 2 }).first();
  const shown = (await title.getAttribute("title")) ?? "";
  expect(shown).not.toBe("");
  const next = await keyOf(page, 5);
  await page.evaluate((hash) => {
    window.location.hash = hash;
  }, `#/case/${runId}/explore/derived/people`);
  await expect(rows(page)).toHaveCount(0);
  await page.goBack();
  await expect(rows(page).nth(4)).toHaveAttribute("tabindex", "0");
  await expect(title).toHaveAttribute("title", shown);
  await expect(rows(page).nth(4)).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await expect(rows(page).nth(5)).toHaveAttribute("tabindex", "0");
  expect(await judge(page)).toEqual([locatorOf(next)]);

  // WHY: the same between two evidence lists, where the table stays and only its rows change; a range starts at the row too.
  await cell(page, 4).click();
  await page.evaluate((hash) => {
    window.location.hash = hash;
  }, `#/case/${runId}/explore/docs`);
  await expect(rows(page).first()).toHaveAttribute("data-row-key", /^docs:/);
  await page.goBack();
  await expect(rows(page).nth(4)).toBeFocused();
  const pair = (await Promise.all([4, 5].map((i) => keyOf(page, i)))).map(locatorOf);
  await page.keyboard.press("Shift+ArrowDown");
  await expect(scopeText(page)).toHaveText("판정 대상 선택 2건");
  expect((await judge(page, "i")).sort()).toEqual(pair.sort());
});

test("after a reload Shift+click picks from the highlighted row", async ({ page }) => {
  await openFiles(page);
  for (const [list, key] of [
    ["files", /^files:/],
    ["timeline", /^timeline:/],
  ] as const) {
    await page.evaluate((hash) => {
      window.location.hash = hash;
    }, `#/case/${runId}/explore/${list}`);
    await expect(rows(page).first()).toHaveAttribute("data-row-key", key);
    await expect(rows(page).nth(5)).toBeVisible();
    await cell(page, 2).click();
    await expect(page).toHaveURL(/row=/);
    await page.reload();
    await expect(rows(page).nth(2)).toHaveAttribute("tabindex", "0");
    await expect(scopeText(page)).not.toContainText(CHOOSE);
    // WHY: a page that was just loaded starts at 본문으로 건너뛰기, not in the evidence list.
    expect(await page.evaluate(() => document.activeElement === document.body)).toBe(true);
    await cell(page, 4).click({ modifiers: ["Shift"] });
    await expect(scopeText(page), list).toHaveText("판정 대상 선택 3건");
  }
});

test("a screen without a list judges nothing of the list before", async ({ page }) => {
  await openFiles(page);
  await cell(page, 3).click();
  const sent: Request[] = [];
  page.on("request", (request) => void (isVerdict(request) && sent.push(request)));
  const url = page.url();
  await page.evaluate(() => {
    const { hash } = window.location;
    window.location.hash = `${hash}${hash.includes("?") ? "&" : "?"}view=histogram`;
  });
  await expect(rows(page)).toHaveCount(0);
  expect(page.url()).not.toBe(url);
  for (const key of ["r", "x", "i", "b", "Shift+R"]) {
    await page.keyboard.press(key);
    await expect(page.getByText("이 화면에는 판정할 행이 없습니다").first()).toBeAttached();
  }
  await expect(
    page.getByRole("region", { name: "원본 뷰어" }).locator('[data-status-button="relevant"]'),
  ).toHaveAttribute("aria-disabled", "true");
  expect(sent).toEqual([]);
});

test("the text of a pressed verdict button stays readable under the pointer", async ({ page }) => {
  await openFiles(page);
  for (const [status, key] of [
    ["relevant", "r"],
    ["excluded", "x"],
    ["needs-review", "i"],
  ] as const) {
    await judge(page, key);
    const button = page
      .getByRole("region", { name: "원본 뷰어" })
      .locator(`[data-status-button="${status}"]`);
    await expect(button).toHaveAttribute("aria-pressed", "true");
    const colours = () =>
      button.evaluate((el) => {
        for (const animation of el.getAnimations()) animation.finish();
        const { color, backgroundColor } = getComputedStyle(el);
        return { color, backgroundColor };
      });
    await page.mouse.move(2, 2);
    const resting = await colours();
    await button.hover();
    expect(await colours()).toEqual(resting);
  }
});

test("Z twice takes back two verdicts on one row", async ({ page }) => {
  await openFiles(page);
  await cell(page, 5).click();
  for (const key of ["i", "r", "x"]) await judge(page, key);
  for (const [undone, status] of [
    ["제외", "relevant"],
    ["관련 있음", "needs-review"],
  ]) {
    const [answer] = await Promise.all([
      page.waitForResponse((r) => isVerdict(r.request())),
      page.keyboard.press("z"),
    ]);
    expect(answer.status()).toBe(200);
    expect(answer.request().postDataJSON().status).toBe(status);
    await expect(page.getByText(`되돌림: ${undone} 1건`).first()).toBeAttached();
  }
});

test("a held verdict key judges one row", async ({ page }) => {
  await openFiles(page);
  await page.evaluate(() => localStorage.setItem("rapidtriage.verdictAdvance", "next"));
  await page.reload();
  await expect(rows(page).nth(7)).toBeVisible();
  await cell(page, 0).click();
  const sent: Request[] = [];
  page.on("request", (request) => void (isVerdict(request) && sent.push(request)));
  await page.keyboard.down("r");
  await page.keyboard.down("r");
  await page.keyboard.down("r");
  await page.keyboard.up("r");
  await expect(rows(page).nth(1)).toHaveAttribute("tabindex", "0");
  await expect.poll(() => sent.length).toBe(1);
  await (sent[0] as Request).response();
  expect(sent).toHaveLength(1);
});

test("a row the filter took away stays unchosen after the picture view, another stage and a reload", async ({
  page,
}) => {
  await openFiles(page);
  const other = (await cell(page, 3).innerText()).trim();
  const filter = page.getByPlaceholder(ALL);
  await filter.fill(other);
  await expect(page.locator('[role="row"][data-row-key="files:/candidates/0"]')).toHaveCount(0);
  await expect(scopeText(page)).toHaveText(`판정 대상 ${CHOOSE}`);
  await filter.blur();
  for (const keys of [
    ["Alt+Shift+2", "Alt+Shift+1"],
    ["Alt+1", "Alt+3"],
  ]) {
    for (const key of keys) await page.keyboard.press(key);
    await expect(file(page, other)).toBeVisible();
    await expect(scopeText(page)).toHaveText(`판정 대상 ${CHOOSE}`);
    expect(await judge(page)).toEqual([]);
  }
  await page.reload();
  await expect(file(page, other)).toBeVisible();
  await expect(scopeText(page)).toHaveText(`판정 대상 ${CHOOSE}`);
  expect(await judge(page)).toEqual([]);
  await file(page, other).locator('[role="gridcell"]').nth(1).click();
  await expect(scopeText(page)).toContainText("행");
  expect(await judge(page)).toHaveLength(1);
});

test("a Shift range after a sort starts at the cursor's row", async ({ page }) => {
  await openFiles(page);
  await cell(page, 6).click();
  const header = page.getByRole("columnheader", { name: /^이름/ }).first();
  await header.click();
  await expect(header).toHaveAttribute("aria-sort", "ascending");
  const cursor = page.locator('[role="grid"] [role="row"][tabindex="0"]');
  const at = Number(await cursor.getAttribute("data-index"));
  const to = at > 0 ? at - 1 : at + 1;
  const range = (await Promise.all([at, to].map((i) => keyOf(page, i)))).map(locatorOf);
  await cell(page, to).click({ modifiers: ["Shift"] });
  await expect(scopeText(page)).toHaveText("판정 대상 선택 2건");
  expect((await judge(page)).sort()).toEqual(range.sort());
});

test("a Shift range never starts at a place a row had before", async ({ page }) => {
  await openFiles(page);
  await cell(page, 6).click();
  const name = (await cell(page, 0).innerText()).trim();
  const kept = await keyOf(page, 0);
  await page.getByPlaceholder(ALL).fill(name);
  await expect(page.locator('[role="row"][data-row-key="files:/candidates/6"]')).toHaveCount(0);
  await expect(scopeText(page)).toHaveText(`판정 대상 ${CHOOSE}`);
  await file(page, name)
    .locator('[role="gridcell"]')
    .nth(1)
    .click({ modifiers: ["Shift"] });
  expect(await judge(page)).toEqual([locatorOf(kept)]);

  await page.evaluate((next) => {
    window.location.hash = next;
  }, `#/case/${runId}/explore/timeline`);
  await expect(page.locator('[role="row"][data-row-key^="timeline:"]').nth(4)).toBeVisible();
  await box(page, 4).click();
  await box(page, 4).click();
  const header = page.getByRole("columnheader", { name: /^시각/ }).first();
  const before = await header.getAttribute("aria-sort");
  await header.click();
  await expect(header).not.toHaveAttribute("aria-sort", before ?? "none");
  const cursor = page.locator('[role="grid"] [role="row"][tabindex="0"]');
  await cursor.focus();
  await page.keyboard.press("Shift+ArrowDown");
  await expect(scopeText(page)).toHaveText("판정 대상 선택 2건");
});

test("a list opened from another one never judges the row of the list before", async ({ page }) => {
  await openFiles(page);
  await cell(page, 3).click();
  const before = await keyOf(page, 3);
  const name = (await cell(page, 0).innerText()).trim();
  const search = page.getByRole("searchbox", { name: "이 처리 작업 전체에서 검색" });
  await search.fill(name);
  await search.press("Enter");
  await expect(page).toHaveURL(/\/explore\/search/);
  await expect(rows(page).first()).toBeVisible();
  await expect(scopeText(page)).toHaveText(`판정 대상 ${CHOOSE}`);
  await rows(page).first().focus();
  expect(await judge(page)).toEqual([]);
  await rows(page).first().locator('[role="gridcell"]').nth(1).click();
  await expect(scopeText(page)).not.toContainText(CHOOSE);
  expect(await judge(page)).not.toEqual([locatorOf(before)]);

  await page.evaluate((next) => {
    window.location.hash = next;
  }, `#/case/${runId}/explore/artifacts`);
  const artifacts = page.locator('[role="row"][data-row-key^="artifacts:"]');
  await expect(artifacts.nth(1)).toBeVisible();
  await artifacts.nth(0).locator('[role="gridcell"]').nth(1).click();
  const old = (await artifacts.nth(0).getAttribute("data-row-key")) ?? "";
  const kinds = await artifacts.evaluateAll((all) =>
    all.map((r) => (r.getAttribute("data-row-key") ?? "").split(":")[1]),
  );
  const other = kinds.find((kind) => kind !== kinds[0]) as string;
  await page.evaluate((kind) => {
    window.location.hash = window.location.hash.replace("/explore/artifacts", `/explore/artifacts/${kind}`);
  }, other);
  const first = page.locator(`[role="row"][data-row-key^="artifacts:${other}:"]`).first();
  await expect(first).toBeVisible();
  await expect(page.locator(`[role="row"][data-row-key="${old}"]`)).toHaveCount(0);
  await expect(scopeText(page)).not.toContainText(CHOOSE);
  expect(await judge(page)).toEqual([locatorOf((await first.getAttribute("data-row-key")) ?? "")]);
});

test("a Shift range after J starts at the cursor's row, and Z takes back a tag key too", async ({ page }) => {
  await openFiles(page);
  await cell(page, 2).click();
  await page.keyboard.press("j");
  await page.keyboard.press("j");
  const range = (await Promise.all([4, 5].map((i) => keyOf(page, i)))).map(locatorOf);
  await page.keyboard.press("Shift+J");
  await expect(scopeText(page)).toHaveText("판정 대상 선택 2건");
  expect((await judge(page)).sort()).toEqual(range.sort());

  await cell(page, 7).click();
  const tagged = locatorOf(await keyOf(page, 7));
  await page.keyboard.press("1");
  await expect(page.getByText(/^태그 .*1건 처리했습니다/).first()).toBeAttached();
  // WHY: the tag is the last change of an evidence row, so Z takes it back first and the two verdicts after it.
  const undone: Array<[string, number]> = [];
  page.on("response", (response) => {
    if (!isVerdict(response.request())) return;
    for (const locator of locatorsOf(response.request())) undone.push([locator, response.status()]);
  });
  await page.keyboard.press("z");
  await expect.poll(() => undone).toEqual([[tagged, 200]]);
  await page.keyboard.press("z");
  await expect.poll(() => undone.slice(1).sort()).toEqual(range.map((locator) => [locator, 200]));
});

test("the first row of a list just opened can be judged", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("rapidtriage.verdictAdvance", "next"));
  await openFiles(page);
  for (const i of [0, 1, 2]) await box(page, i).click();
  expect(await judge(page, "i")).toHaveLength(3);
  for (const hash of [`#/case/${runId}/explore/timeline`, `#/case/${runId}/explore/docs`]) {
    await page.evaluate((next) => {
      window.location.hash = next;
    }, hash);
    await expect(rows(page).first()).toBeVisible();
    await expect(scopeText(page)).toContainText(/행$/);
    await expect(scopeText(page)).not.toContainText(CHOOSE);
    const cursor = page.locator('[role="grid"] [role="row"][tabindex="0"]');
    const key = (await cursor.getAttribute("data-row-key")) ?? "";
    expect(await judge(page, "b")).toEqual([locatorOf(key)]);
  }
});

function random(seed: number): (below: number) => number {
  let state = seed;
  return (below) => {
    state = (state * 1103515245 + 12345) % 2147483648;
    return Math.floor((state / 2147483648) * below);
  };
}

for (const seed of [11, 2025, 40961]) {
  test(`random steps: the rows stored are the rows the status bar named (seed ${seed})`, async ({ page }) => {
    test.setTimeout(150_000);
    await openFiles(page);
    const names = new Map<string, string>();
    for (let i = 0; i < (await rows(page).count()); i += 1)
      names.set(locatorOf(await keyOf(page, i)), (await cell(page, i).innerText()).trim());
    const next = random(seed);
    const filter = page.getByPlaceholder(ALL);
    const trace: string[] = [];
    const shortly = { timeout: 1500 };
    const gone = () => void trace.push("row gone");
    let judged = 0;
    const sent: Request[] = [];
    page.on("request", (request) => void (isVerdict(request) && sent.push(request)));
    for (let step = 0; step < 70; step += 1) {
      const count = await rows(page).count();
      const at = count > 0 ? next(count) : 0;
      const op = next(12);
      if (count > 0 && op <= 2) {
        trace.push(`tick ${at}`);
        await box(page, at).click(shortly).catch(gone);
      } else if (count > 0 && op === 3) {
        trace.push(`ctrl ${at}`);
        await cell(page, at)
          .click({ ...shortly, modifiers: ["Control"] })
          .catch(gone);
      } else if (count > 0 && op === 4) {
        trace.push(`click ${at}`);
        await cell(page, at).click(shortly).catch(gone);
      } else if (op === 5) {
        trace.push("j");
        await page.keyboard.press("j");
      } else if (op === 6) {
        trace.push("sort");
        await page
          .getByRole("columnheader", { name: next(2) ? /^이름/ : /^크기/ })
          .first()
          .click();
      } else if (op === 7) {
        const text = ["", "", ".pdf", "a", ".docx"][next(5)] as string;
        trace.push(`filter ${text}`);
        await filter.fill(text);
        await filter.blur();
      } else {
        // WHY: the text is read in the same task as the key press: the verdict is compared with what was on screen.
        const way = ["r", "x", "i", "button"][next(4)] as string;
        const before = sent.length;
        const shown = await page.evaluate((how) => {
          const text = document.querySelector('[data-testid="status-hint-scope"]')?.textContent ?? "";
          if (how === "button")
            document.querySelector<HTMLElement>('.viewer [data-status-button="needs-review"]')?.click();
          else
            (document.activeElement ?? document.body).dispatchEvent(
              new KeyboardEvent("keydown", {
                key: how,
                code: `Key${how.toUpperCase()}`,
                bubbles: true,
                cancelable: true,
              }),
            );
          const ticked = Array.from(
            document.querySelectorAll('[role="grid"] [role="row"][aria-selected="true"][data-row-key]'),
          ).map((row) => row.getAttribute("data-row-key") ?? "");
          return { text, ticked };
        }, way);
        const label = `seed ${seed}, step ${step} (${way}) after ${trace.slice(-8).join(", ")}: ${shown.text}`;
        trace.push(way);
        const picked = /선택 (\d+)건(?! 제외)/.exec(shown.text.replace("숨은 선택", ""));
        if (shown.text.includes(CHOOSE) || shown.text.includes("없음 ·")) {
          await page.evaluate(
            () => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))),
          );
          expect(sent.length, label).toBe(before);
          continue;
        }
        await expect.poll(() => sent.length, { message: label }).toBe(before + 1);
        const stored = locatorsOf(sent.at(-1) as Request);
        await (sent.at(-1) as Request).response();
        judged += 1;
        if (picked) {
          expect(stored.length, label).toBe(Number(picked[1]));
          expect([...stored].sort(), label).toEqual(shown.ticked.map(locatorOf).sort());
        } else {
          expect(stored, label).toHaveLength(1);
          const short = /'(.+?)…?' 행/.exec(shown.text)?.[1] ?? "?";
          expect(names.get(stored[0] as string), label).toContain(short);
        }
      }
    }
    expect(judged).toBeGreaterThan(8);
  });
}
