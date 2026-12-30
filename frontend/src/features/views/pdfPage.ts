/**
 * WHY: evidence: the first page of a PDF as a picture. The file is not trusted: it is parsed in a worker that is ended
 * when it takes too long, only drawn on a canvas (no links, forms, scripts or attachments), and nothing is loaded from outside.
 */

import type { PDFWorker, RenderTask } from "pdfjs-dist";
import { createLimiter } from "./thumbnails";

const ASSETS = `${import.meta.env.BASE_URL}pdfjs/`;
const MAX_IMAGE_PIXELS = 40_000_000;
const MAX_MILLISECONDS = 15_000;
const MAX_LOADING = 60_000;
const TICK = 250;
const KEPT = 100;
const UNKNOWN_PROBLEM = "그리지 못한 PDF";

interface Engine {
  pdfjs: typeof import("pdfjs-dist");
  port: Worker;
  broken: Promise<never>;
  worker: PDFWorker;
}

let engine: Promise<Engine> | null = null;
/** WHY: evidence: one PDF at a time, so that ending the worker over a bad one costs no other. */
const oneAtATime = createLimiter(1);
/** WHY: evidence: one that is slow to be read from the evidence holds up the next one, not all of them. */
const arriving = createLimiter(2);
const pages = new Map<string, Blob>();

async function start(): Promise<Engine> {
  // WHY: format: this build also runs in the browsers of the last years; the other one needs one of 2026.
  const pdfjs = await import("pdfjs-dist/legacy/build/pdf.mjs");
  const port = new Worker(`${ASSETS}worker/pdf.worker.min.mjs?v=${pdfjs.version}`, { type: "module" });
  const broken = new Promise<never>((_resolve, reject) => {
    port.addEventListener("error", () => reject(new Error("PDF 읽기를 시작하지 못함")), { once: true });
  });
  broken.catch(() => undefined);
  return { pdfjs, port, broken, worker: pdfjs.PDFWorker.create({ port }) };
}

function stop(): void {
  void engine?.then(
    ({ port, worker }) => {
      worker.destroy();
      port.terminate();
      // WHY: format: pdf.js names the fonts of a file g_d<file>_f<font>, and forgets them only when its worker answers.
      for (const font of [...(document.fonts ?? [])]) {
        if (/^"?g_d\d+_/.test(font.family)) document.fonts.delete(font);
      }
    },
    () => undefined,
  );
  engine = null;
}

export function pdfProblem(error: unknown): string {
  const name = error instanceof Error ? error.name : "";
  if (name === "PasswordException") return "암호가 걸린 PDF";
  if (name === "InvalidPDFException" || name === "FormatError") return "깨진 PDF";
  return error instanceof Error && /[가-힣]/.test(error.message) ? error.message : UNKNOWN_PROBLEM;
}

/** WHY: evidence: a scanned page whose image was not read is an empty sheet, which would look like an empty document. */
function sayWhatIsMissing(canvas: HTMLCanvasElement, whole: boolean): void {
  const pen = canvas.getContext("2d");
  if (!pen) return;
  const empty = pen.getImageData(0, 0, canvas.width, canvas.height).data.every((value) => value === 255);
  if (whole && !empty) return;
  const height = Math.max(14, canvas.height / 10);
  pen.setTransform(1, 0, 0, 1, 0, 0);
  pen.fillStyle = "#8a5a00";
  pen.fillRect(0, 0, canvas.width, height);
  pen.fillStyle = "#fff";
  pen.font = `${height * 0.7}px sans-serif`;
  pen.textBaseline = "middle";
  pen.fillText(
    empty ? "그려진 것이 없음" : "일부를 그리지 못함",
    height * 0.3,
    height / 2,
    canvas.width - height * 0.6,
  );
}

async function draw(
  { pdfjs, worker }: Engine,
  data: Uint8Array,
  size: number,
  whole: boolean,
  over: AbortSignal,
): Promise<Blob> {
  const task = pdfjs.getDocument({
    data,
    worker,
    cMapUrl: `${ASSETS}cmaps/`,
    cMapPacked: true,
    standardFontDataUrl: `${ASSETS}standard_fonts/`,
    wasmUrl: `${ASSETS}wasm/`,
    // WHY: evidence: the policy of the worker allows no WebAssembly; the decoders are read as plain scripts of the console.
    useWasm: false,
    enableXfa: false,
    // WHY: evidence: an old Korean PDF names a font that it does not hold; the text is then drawn with one of this PC, or not at all.
    useSystemFonts: true,
    maxImageSize: MAX_IMAGE_PIXELS,
    stopAtErrors: whole,
    disableWorkerRendering: true,
    verbosity: 0,
  });
  let rendering: RenderTask | undefined;
  const giveUp = () => {
    rendering?.cancel();
    void task.destroy();
  };
  over.addEventListener("abort", giveUp, { once: true });
  try {
    const page = await (await task.promise).getPage(1);
    const paper = page.getViewport({ scale: 1 });
    const longest = Math.max(paper.width, paper.height);
    if (!(Number.isFinite(longest) && longest > 0)) throw new Error("쪽 크기를 알 수 없는 PDF");
    const viewport = page.getViewport({ scale: size / longest });
    const canvas = document.createElement("canvas");
    canvas.width = Math.max(1, Math.round(viewport.width));
    canvas.height = Math.max(1, Math.round(viewport.height));
    over.throwIfAborted();
    rendering = page.render({
      canvas,
      viewport,
      background: "#fff",
      annotationMode: pdfjs.AnnotationMode.DISABLE,
    });
    await rendering.promise;
    // WHY: format: pdf.js keeps null for an image that it could not decode, and draws the page without it.
    const read = [...page.objs, ...page.commonObjs].every(([, value]) => value !== null);
    sayWhatIsMissing(canvas, whole && read);
    return await new Promise((resolve, reject) =>
      canvas.toBlob((blob) => (blob ? resolve(blob) : reject(new Error(UNKNOWN_PROBLEM))), "image/png"),
    );
  } finally {
    over.removeEventListener("abort", giveUp);
    await task.destroy();
  }
}

async function drawWhatCanBe(
  ready: Engine,
  data: Uint8Array,
  size: number,
  over: AbortSignal,
): Promise<Blob> {
  try {
    return await draw(ready, data.slice(), size, true, over);
  } catch (error) {
    if (over.aborted || pdfProblem(error) !== UNKNOWN_PROBLEM) throw error;
    return draw(ready, data, size, false, over);
  }
}

/** WHY: evidence: a browser does not draw in a tab that is not shown, so only the time on screen counts. */
function limitOf(
  signal: AbortSignal,
  most: number,
  said: string,
): { over: AbortSignal; stop: (reason: unknown) => void; end: () => void } {
  const limit = new AbortController();
  const left = () => limit.abort(signal.reason);
  signal.addEventListener("abort", left, { once: true });
  if (signal.aborted) left();
  let time = most;
  const timer = window.setInterval(() => {
    if (!document.hidden) time -= TICK;
    if (time <= 0) limit.abort(new Error(said));
  }, TICK);
  return {
    over: limit.signal,
    stop: (reason) => limit.abort(reason),
    end: () => {
      window.clearInterval(timer);
      signal.removeEventListener("abort", left);
    },
  };
}

async function picture(data: Uint8Array, size: number, signal: AbortSignal): Promise<Blob> {
  const limit = limitOf(signal, MAX_MILLISECONDS, "그리는 데 너무 오래 걸리는 PDF");
  const over = new Promise<never>((_resolve, reject) => {
    const give = () => reject(limit.over.reason);
    if (limit.over.aborted) give();
    limit.over.addEventListener("abort", give, { once: true });
  });
  engine ??= start();
  try {
    const drawn = engine.then((ready) =>
      Promise.race([ready.broken, drawWhatCanBe(ready, data, size, limit.over)]),
    );
    return await Promise.race([drawn, over]);
  } catch (error) {
    limit.stop(error);
    stop();
    if (signal.aborted) throw error;
    throw new Error(pdfProblem(error));
  } finally {
    limit.end();
  }
}

export function pdfPage(
  key: string,
  size: number,
  load: (signal: AbortSignal) => Promise<Blob>,
  signal: AbortSignal,
): Promise<Blob> {
  const known = pages.get(key);
  if (known) return Promise.resolve(known);
  return arriving(signal, async () => {
    const limit = limitOf(signal, MAX_LOADING, "읽는 데 너무 오래 걸리는 PDF");
    const data = await load(limit.over)
      .then((blob) => blob.arrayBuffer())
      .then((bytes) => new Uint8Array(bytes))
      .finally(limit.end);
    const drawn = await oneAtATime(signal, () => picture(data, size, signal));
    pages.set(key, drawn);
    for (const oldest of pages.keys()) {
      if (pages.size <= KEPT) break;
      pages.delete(oldest);
    }
    return drawn;
  });
}
