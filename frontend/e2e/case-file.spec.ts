import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test } from "@playwright/test";
import { HEADERS, loadRoute, removeScratch } from "./helpers";

test("a case leaves as one file and comes in as a case of its own", async ({ page, request }) => {
  const root = mkdtempSync(join(tmpdir(), "rt-e2e-case-file-"));
  try {
    const evidence = join(root, "evidence");
    for (const name of ["evidence", "out", "usb", "received"]) mkdirSync(join(root, name));
    writeFileSync(join(evidence, "invoice.txt"), "invoice wire transfer", "utf8");
    const post = async (url: string, data: unknown) => {
      const answer = await request.post(url, { headers: HEADERS, data });
      expect(answer.ok(), await answer.text()).toBeTruthy();
      return answer.json();
    };
    const number = `E2E-FILE-${Date.now()}`;
    const caseId = (await post("/api/cases", { case_number: number })).case.case_id;
    const added = await post(`/api/cases/${caseId}/evidence`, {
      path: evidence,
      source_type: "folder",
      evidence_number: "1",
    });
    await post(`/api/cases/${caseId}/runs`, {
      evidence_citation_id: added.evidence.citation_id,
      mode: "fraud",
      output_dir: join(root, "out", "run"),
      wait: true,
    });

    await loadRoute(page, "#/");
    await page.getByTestId("landing-open").click();
    await page.getByRole("button", { name: `케이스 ${number} 내보내기`, exact: true }).click();
    await expect(page.getByTestId("case-file-private")).toContainText("암호가 걸려 있지 않습니다");
    await page.getByLabel("저장할 파일").fill(join(root, "usb", "case.rapidcase"));
    await page.getByRole("button", { name: "내보내기", exact: true }).click();
    const sha = await page.getByTestId("case-file-done").locator("dd").last().innerText();
    expect(sha).toMatch(/^[0-9a-f]{64}$/);
    await page.getByRole("dialog").getByRole("button", { name: "닫기", exact: true }).last().click();

    await page.getByTestId("landing-case-file").click();
    await page.getByLabel(/^사건 파일 \(/).fill(join(root, "usb", "case.rapidcase"));
    await expect(page.getByTestId("case-file-contents")).toContainText(number);
    await page.getByLabel("저장할 폴더").fill(join(root, "received"));
    await page.getByLabel(/보낸 사람이 알려 준/).fill(sha);
    await page.getByRole("button", { name: "가져오기", exact: true }).click();
    await expect(page.getByTestId("case-file-done")).toContainText(`${number} (가져옴)`);
    await page.getByRole("button", { name: "사건 열기" }).click();
    await expect(page.getByTestId("case-info")).toContainText("가져온 사건");
    await expect(page.getByRole("button", { name: "위치 지정" })).toBeVisible();
  } finally {
    removeScratch(root);
  }
});
