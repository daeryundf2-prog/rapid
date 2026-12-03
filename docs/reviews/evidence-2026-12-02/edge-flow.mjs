// Disposable Windows QA runner. Run with Windows Node and QC / QC_EVIDENCE set.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { copyFile, mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { createServer } from 'node:net';
import { basename, join } from 'node:path';

assert.equal(process.platform, 'win32');
const qc = process.env.QC;
const screenshots = process.env.QC_EVIDENCE;
assert.ok(qc && screenshots);
const repo = join(qc, 'native-repo');
const require = createRequire(join(repo, 'frontend', 'package.json'));
const { chromium, expect } = require('@playwright/test');
const work = await mkdtemp(join(qc, 'tmp', 'edge-flow-'));
const inputs = join(work, 'inputs');
const evidence = join(inputs, '사건 증거');
const output = join(work, 'outputs');
const runOutput = join(output, 'run');
await mkdir(evidence, { recursive: true });
await mkdir(output);
const filename = '한글 파일.txt';
const source = join(evidence, filename);
await writeFile(source, 'invoice payment\n한글검색 표본입니다.\n', 'utf8');
await copyFile(join(repo, 'tests', 'fixtures', 'known_answer', 'tier0-basic', 'files', 'hello.txt'), join(evidence, 'hello.txt'));
const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');
const before = sha(await readFile(source));
const token = randomBytes(24).toString('hex');
const user = qc.split('\\')[2] ?? '';
const redact = (text) => {
  let safe = String(text).replaceAll(token, '[REDACTED]');
  for (const path of [qc, qc.replaceAll('\\', '\\\\')]) safe = safe.replaceAll(path, '$QC');
  if (user) safe = safe.replaceAll(user, '[USER]');
  return safe;
};
const log = (key, value) => console.log(redact(`${key} ${JSON.stringify(value)}`));

// Reserve an ephemeral port, then start only this isolated loopback server.
const probe = createServer();
probe.listen(0, '127.0.0.1');
await once(probe, 'listening');
const port = probe.address().port;
probe.close();
await once(probe, 'close');
const base = `http://127.0.0.1:${port}`;
const python = process.env.RAPIDTRIAGE_PYTHON || 'python.exe';
const server = spawn(python, ['-X', 'utf8', '-u', '-c', 'import sys; from rapidtriage.cli import web_main; sys.exit(web_main())', '--host', '127.0.0.1', '--port', String(port)], {
  cwd: repo,
  windowsHide: true,
  env: {
    ...process.env,
    PYTHONDONTWRITEBYTECODE: '1',
    RAPIDTRIAGE_AUTH_TOKEN: token,
    RAPIDTRIAGE_NO_BROWSER: '1',
    RAPIDTRIAGE_ANALYSIS_ROOTS: inputs,
    RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS: output,
    RAPIDTRIAGE_STATE_PATH: join(work, 'runs.json'),
    RAPIDTRIAGE_CASES_DB: join(work, 'cases.db'),
    RAPIDTRIAGE_CRASH_LOG_DIR: join(work, 'crashes'),
  },
});
const closed = new Promise((resolve) => server.once('close', resolve));
let browser;
let page;
let step = 'server';
const shot = async (name, current = page) => {
  const mask = [current.locator('#run-root,#run-output-dir')];
  if (user) mask.push(current.getByText(user, { exact: false }));
  await current.screenshot({ path: join(screenshots, `${name}.png`), mask, maskColor: '#404650', animations: 'disabled' });
  log('SCREENSHOT', name);
};
const response = (p, method) => page.waitForResponse((reply) => p.test(new URL(reply.url()).pathname) && reply.request().method() === method, { timeout: 15_000 });
const sourceRow = () => page.getByRole('row').filter({ hasText: filename }).first();
const browserErrors = [];
try {
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Uvicorn startup exceeded 25 seconds')), 25_000);
    server.once('error', (error) => { clearTimeout(timer); reject(error); });
    server.once('exit', (code) => { clearTimeout(timer); reject(new Error(`Uvicorn exited: ${code}`)); });
    server.stderr.on('data', (chunk) => {
      const text = String(chunk);
      if (text.includes(`Uvicorn running on ${base}`)) { clearTimeout(timer); resolve(); }
      if (/error|traceback/i.test(text)) log('SERVER', text.trim());
    });
    server.stdout.resume(); // The CLI startup message contains the ephemeral token. Do not log it.
  });
  const headers = { 'X-RapidTriage-Token': token };
  const check = await fetch(`${base}/api/runs`, { headers });
  assert.equal(check.status, 200);
  assert.deepEqual((await check.json()).runs, []);
  log('SERVER', { base, initialRuns: 0, sourceSha256: before });

  step = 'edge-launch';
  browser = await chromium.launch({ channel: 'msedge', headless: process.env.QC_HEADLESS === '1' });
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, locale: 'ko-KR', colorScheme: 'light', acceptDownloads: true });
  page = await context.newPage();
  page.setDefaultTimeout(10_000);
  page.on('pageerror', (error) => browserErrors.push(redact(error.message)));
  const rail = page.getByRole('navigation', { name: '작업 단계' });
  const stage = (name) => rail.getByRole('button', { name, exact: true }).click();
  await page.goto(`${base}/v2/#token=${token}`);
  await expect(page.getByTestId('landing')).toBeVisible();
  assert.equal(new URL(page.url()).hash, '');
  const browserDetails = await page.evaluate(() => ({ ua: navigator.userAgent, lang: document.documentElement.lang, viewport: [innerWidth, innerHeight], dpr: devicePixelRatio }));
  log('EDGE', { version: browser.version(), mode: process.env.QC_HEADLESS === '1' ? 'headless' : 'headed', ...browserDetails });
  await shot('edge-01-landing');

  step = 'selection-and-run';
  await page.getByTestId('landing-run').click();
  const dialog = page.getByRole('dialog', { name: '케이스 없이 빠른 런' });
  await dialog.getByRole('button', { name: '찾아보기' }).click();
  await dialog.getByRole('button', { name: /\\inputs$/ }).click();
  await dialog.getByRole('button', { name: '사건 증거', exact: true }).click();
  await dialog.getByRole('button', { name: '이 폴더 선택' }).click();
  await expect(dialog.getByLabel('증거 경로 (E01 / 폴더)', { exact: true })).toHaveValue(evidence);
  log('EVIDENCE', { pick: '찾아보기 > inputs > 사건 증거 > 이 폴더 선택', files: [filename, 'hello.txt'] });
  await dialog.getByRole('button', { name: '고급 옵션 펼치기' }).click();
  await dialog.getByLabel('출력 폴더 (비우면 자동)', { exact: true }).fill(runOutput);
  await expect(dialog.getByLabel(/읽기 전용/)).toBeChecked();
  await dialog.getByLabel(/읽기 전용/).uncheck(); // Only in this synthetic scratch run, for the extraction policy.
  await shot('edge-02-selection');
  const [created] = await Promise.all([response(/^\/api\/runs$/, 'POST'), dialog.getByRole('button', { name: '실행', exact: true }).click()]);
  assert.equal(created.status(), 202);
  const runId = (await created.json()).run_id;
  assert.ok(runId);
  const runUrl = `${base}/api/runs/${runId}`;
  let job;
  await expect.poll(async () => {
    const reply = await fetch(runUrl, { headers });
    assert.equal(reply.status, 200);
    job = await reply.json();
    return job.status;
  }, { timeout: 45_000 }).toMatch(/^(completed|failed|cancelled)$/);
  assert.equal(job.status, 'completed', JSON.stringify(job.error));
  const summary = JSON.parse(await readFile(join(runOutput, 'rapidtriage-run-summary.json'), 'utf8'));
  log('RUN', { id: runId, post: 202, status: job.status, outputs: Object.keys(summary.outputs), readOnly: false });
  await stage('처리');
  await expect(page.getByRole('heading', { name: '처리 계획', exact: true })).toBeVisible();
  await shot('edge-03-process');

  step = 'explore-and-source-download';
  await stage('탐색');
  await expect(sourceRow()).toBeVisible();
  await sourceRow().click();
  await page.keyboard.press('Enter');
  const viewer = page.getByRole('region', { name: '원본 뷰어' });
  await expect(viewer.getByRole('heading', { name: filename })).toBeVisible();
  const sourceTab = viewer.getByRole('tab', { name: '원본', exact: true });
  if (await sourceTab.isVisible()) await sourceTab.click();
  await expect(viewer.getByText(/한글검색 표본입니다/).first()).toBeVisible();
  await shot('edge-04-explore');
  await viewer.getByTestId('viewer-actions-menu').click();
  const [original] = await Promise.all([page.waitForEvent('download'), viewer.getByRole('menuitem', { name: '원본 열기', exact: true }).click()]);
  assert.equal(original.suggestedFilename(), filename);
  const originalPath = join(work, original.suggestedFilename());
  await original.saveAs(originalPath);
  assert.equal(sha(await readFile(originalPath)), before);
  log('ORIGINAL_DOWNLOAD', { name: original.suggestedFilename(), sha256: before });

  step = 'global-search';
  const globalSearch = page.getByRole('searchbox', { name: '이 런 전체에서 검색' });
  for (const q of ['invoice', '한글검색']) {
    await globalSearch.fill(q);
    const [searched] = await Promise.all([response(/\/search(?:\/query)?$/, 'GET'), globalSearch.press('Enter')]);
    assert.equal(searched.status(), 200);
    await expect(sourceRow()).toBeVisible();
    log('SEARCH', { q, status: searched.status(), route: new URL(searched.url()).pathname, displayed: filename });
  }
  await shot('edge-05-search');
  await page.getByRole('button', { name: '검색 옵션', exact: true }).click();
  const extensions = page.getByLabel('확장자 (쉼표로 구분)');
  await extensions.pressSequentially('pdf,docx');
  log('EXTENSION_INPUT', { typed: 'pdf,docx', observed: await extensions.inputValue() });
  await shot('edge-06-search-options');
  await extensions.fill('');
  await page.keyboard.press('Escape');

  step = 'extract';
  // A stage remembers its last view; clear the search query by using the file route from the tree.
  const fileNode = page.locator('[data-node-id="files"]');
  if (await fileNode.isVisible()) await fileNode.click();
  else {
    await page.goBack();
    await page.goBack();
  }
  await expect(sourceRow()).toBeVisible();
  const hello = page.getByRole('row').filter({ hasText: 'hello.txt' }).first();
  await hello.getByRole('checkbox').check();
  await sourceRow().getByRole('checkbox').check();
  const batch = page.getByRole('toolbar', { name: '선택 항목 일괄 처리' });
  await batch.getByRole('button', { name: '도구 더보기', exact: true }).click();
  const [extract] = await Promise.all([response(/\/extract$/, 'POST'), page.getByRole('menuitem', { name: '추출', exact: true }).click()]);
  assert.equal(extract.status(), 200);
  const manifest = await extract.json();
  const entry = manifest.entries.find((row) => basename(row.original_path) === filename);
  assert.ok(entry);
  assert.equal(entry.sha256, before);
  assert.equal(manifest.summary.extracted_count, 2);
  const readback = await page.getByRole('status', { name: '추출 결과' });
  await expect(readback).toContainText('추출 2건 / 선택 2건');
  const [zip] = await Promise.all([page.waitForEvent('download'), readback.getByRole('button', { name: 'ZIP 내려받기' }).click()]);
  const zipPath = join(work, zip.suggestedFilename());
  await zip.saveAs(zipPath);
  const zipCheck = spawnSync(python, ['-X', 'utf8', '-c', 'import hashlib,sys,zipfile; z=zipfile.ZipFile(sys.argv[1]); n=[p for p in z.namelist() if p.endswith(sys.argv[2])]; assert len(n)==1 and hashlib.sha256(z.read(n[0])).hexdigest()==sys.argv[3]; print("ZIP Unicode member SHA-256: match")', zipPath, filename, before], { encoding: 'utf8', windowsHide: true });
  assert.equal(zipCheck.status, 0, zipCheck.stderr);
  if (zipCheck.stdout) log('ZIP_CHECK', zipCheck.stdout.trim());
  log('EXTRACT', { post: extract.status(), ...manifest.summary, filename, sha256: entry.sha256, zip: zip.suggestedFilename() });
  await shot('edge-07-extract');

  step = 'review-and-report';
  await batch.getByRole('button', { name: '선택 해제' }).click();
  await sourceRow().click();
  await sourceRow().getByRole('button', { name: '행 메뉴' }).click();
  await page.getByRole('menuitem', { name: /보고서 포함 표시/ }).click();
  await stage('보고');
  await expect(page.getByRole('table', { name: '보고서에 들어갈 항목' })).toContainText(filename);
  await shot('edge-08-report-preview');
  await page.getByRole('button', { name: /^보고서 내보내기/ }).click();
  const reportDialog = page.getByRole('dialog', { name: '보고서 내보내기' });
  const title = reportDialog.locator('input#report-title');
  log('REPORT_LABEL', { sameIdCount: await page.locator('#report-title').count(), associatedLabels: await title.evaluate((el) => el.labels.length), accessibleLocatorCount: await reportDialog.getByRole('textbox', { name: '보고서 제목 (선택)', exact: true }).count() });
  await title.fill('윈도우 합성 검토 보고서');
  await shot('edge-09-report-dialog');
  const [reportReply, download] = await Promise.all([response(/\/case-report$/, 'POST'), page.waitForEvent('download'), reportDialog.getByTestId('export-submit').click()]);
  assert.equal(reportReply.status(), 200);
  const reportPath = join(work, download.suggestedFilename());
  await download.saveAs(reportPath);
  const html = await readFile(reportPath, 'utf8');
  assert.ok(html.includes('윈도우 합성 검토 보고서'));
  assert.ok(html.includes(filename));
  assert.equal(sha(await readFile(source)), before);
  log('REPORT', { post: reportReply.status(), download: download.suggestedFilename(), bytes: Buffer.byteLength(html), containsCjkTitleAndFilename: true, sourceSha256Unchanged: true });
  await reportDialog.getByRole('button', { name: '취소' }).click();
  await shot('edge-10-report-done');

  step = 'narrow-render';
  await page.setViewportSize({ width: 390, height: 844 });
  await stage('탐색');
  await expect(page.getByTestId('grid-region')).toBeVisible();
  log('NARROW', await page.evaluate(() => ({ viewport: [innerWidth, innerHeight], documentScrollWidth: document.documentElement.scrollWidth, dpr: devicePixelRatio, focus: document.activeElement?.getAttribute('aria-label') })));
  await shot('edge-11-narrow');
  log('PAGEERROR', browserErrors);
  log('EDGE_FLOW', 'complete');
} catch (error) {
  log('FAILED', { step, error: error instanceof Error ? error.message : String(error) });
  if (page) {
    log('PAGE', { url: page.url(), text: (await page.locator('body').innerText({ timeout: 3000 }).catch(() => '')).slice(0, 2600), errors: browserErrors });
    await shot(`edge-failed-${step}`).catch(() => {});
  }
  process.exitCode = 1;
} finally {
  if (browser) await browser.close();
  if (server.exitCode === null) server.kill();
  await closed;
  log('CLEANUP', 'isolated Edge and server exited');
}
