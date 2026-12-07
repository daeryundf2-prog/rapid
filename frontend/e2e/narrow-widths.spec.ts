// 좁은 화면에서 조작할 수 있는 컨트롤이 화면 밖으로 밀려나지 않는지 본다.
//
// 단위 테스트는 jsdom 에서 돌아 레이아웃이 없다 — 폭이 좁아 버튼이 잘려도 전부 통과한다.
// 실제 브라우저로 폭을 바꿔 보고, 조작 가능한 요소의 사각형이 뷰포트를 벗어나는지 잰다.
// 숨겨진(display:none, visibility:hidden, 크기 0) 요소는 세지 않는다.
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, type Page, test } from "@playwright/test";

const TOKEN = "e2e-token";
const HEADERS = { "X-RapidTriage-Token": TOKEN };
//: 분석관이 실제로 머무는 화면들.
const SCREENS = ["explore/files", "explore/timeline", "explore/artifacts", "report", "review"] as const;
//: 390 은 휴대폰 세로, 768 은 태블릿 세로 / 창을 반으로 나눈 노트북.
const WIDTHS = [390, 768] as const;

let runId = "";

test.beforeAll(async ({ request }) => {
  const outputDir = mkdtempSync(join(tmpdir(), "rt-v2-e2e-narrow-"));
  const response = await request.post("/api/sample-case/run", {
    headers: HEADERS,
    data: { output_dir: outputDir, overwrite: true, read_only: true },
  });
  expect(response.status()).toBe(201);
  const body = (await response.json()) as { run?: { run_id?: string } };
  runId = body.run?.run_id ?? "";
  expect(runId).not.toBe("");
});

async function open(page: Page, hash: string) {
  await page.addInitScript((token) => sessionStorage.setItem("rapidtriage.authToken", token), TOKEN);
  await page.goto(`/v2/${hash}`);
}

/** 뷰포트 밖으로 나간 조작 가능 요소를 "위치 이름" 으로 적어 돌려준다. */
async function controlsOutsideTheViewport(page: Page, width: number): Promise<string[]> {
  return page.evaluate((viewportWidth) => {
    const outside: string[] = [];
    for (const element of document.querySelectorAll("button, a[href], [role='button'], input, select")) {
      const box = element.getBoundingClientRect();
      if (box.width === 0 && box.height === 0) continue;
      const style = getComputedStyle(element);
      if (style.visibility === "hidden" || style.display === "none") continue;
      const name = (element.getAttribute("aria-label") || element.textContent || "").trim().slice(0, 32);
      if (box.right > viewportWidth + 1 || box.left < -1) {
        outside.push(`${Math.round(box.left)}..${Math.round(box.right)} "${name}"`);
      }
    }
    return outside;
  }, width);
}

for (const width of [320, 390]) {
  test(`${width}px: 하단 런 정보와 기록 이름·시간대가 겹치지 않는다`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 });
    await open(page, `#/case/${runId}/explore/files`);
    const run = page.getByTestId("status-run");
    /* WHY: on phones main's status bar (F22) folds the run id away and 기록 이름 — the name every
       verdict records — into its person button, so the facts that stay on screen are checked. */
    const facts = [
      run.getByText("완료", { exact: true }),
      run.getByText("오류 0", { exact: true }),
      page.getByTestId("status-actor-trigger"),
      page.getByTestId("status-tz-menu").getByRole("button"),
      page.getByTestId("status-connection"),
    ];
    const boxes = await Promise.all(
      facts.map(async (fact) => {
        await expect(fact).toBeVisible();
        return fact.evaluate((element) => {
          const { left, right, top, bottom } = element.getBoundingClientRect();
          return { left, right, top, bottom, label: element.textContent?.trim() };
        });
      }),
    );
    const overlaps = boxes.flatMap((box, index) =>
      boxes
        .slice(index + 1)
        .filter(
          (other) =>
            Math.min(box.right, other.right) - Math.max(box.left, other.left) > 1 &&
            Math.min(box.bottom, other.bottom) - Math.max(box.top, other.top) > 1,
        )
        .map((other) => [box.label, other.label]),
    );
    expect(overlaps).toEqual([]);
  });

  test(`${width}px: 시간대 메뉴를 열고 선택할 수 있다`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 });
    await open(page, `#/case/${runId}/explore/files`);
    const trigger = page.getByRole("button", { name: /^표시 시간대:/ });
    await trigger.press("ArrowDown");
    const zone = page.getByRole("menuitemcheckbox", { name: "UTC", exact: true });
    await expect(zone).toBeFocused();
    await expect(zone).toBeInViewport({ ratio: 1 });
    await zone.click();
    await expect(trigger).toHaveAccessibleName("표시 시간대: UTC+00:00");
    await expect(trigger).toBeFocused();
    await trigger.press("ArrowDown");
    await expect(zone).toHaveAttribute("aria-checked", "true");
    await page.keyboard.press("Escape");
    await expect(trigger).toBeFocused();
  });
}

for (const width of WIDTHS) {
  test(`${width}px: 조작할 수 있는 컨트롤이 화면 밖으로 나가지 않는다`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 });
    for (const screen of SCREENS) {
      await open(page, `#/case/${runId}/${screen}`);
      await expect(page.locator("button, a[href]").first()).toBeVisible({ timeout: 15_000 });
      /* WHY: lazy chunks (the timeline's artifact columns) settle their widths after the first control
         shows, so one measurement under load caught a half-laid-out table; the check waits, bounded,
         for the settled layout and still fails with the off-screen controls if they never come back. */
      await expect
        .poll(() => controlsOutsideTheViewport(page, width), {
          message: `${width}px ${screen} 에서 화면 밖으로 밀린 컨트롤`,
          timeout: 10_000,
        })
        .toEqual([]);
    }
  });
}
