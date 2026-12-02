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
  const list = await request.get("/api/runs", { headers: HEADERS });
  runId = ((await list.json()) as { runs: Array<{ run_id: string }> }).runs[0]?.run_id ?? "";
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

for (const width of WIDTHS) {
  test(`${width}px: 조작할 수 있는 컨트롤이 화면 밖으로 나가지 않는다`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 });
    const cut: string[] = [];
    for (const screen of SCREENS) {
      await open(page, `#/case/${runId}/${screen}`);
      // 지연 로딩 청크가 붙고 레이아웃이 자리잡을 때까지 기다린다.
      await expect(page.locator("button, a[href]").first()).toBeVisible({ timeout: 15_000 });
      for (const item of await controlsOutsideTheViewport(page, width)) {
        cut.push(`${screen} ${item}`);
      }
    }
    expect(cut, `${width}px 에서 화면 밖으로 밀린 컨트롤`).toEqual([]);
  });
}
