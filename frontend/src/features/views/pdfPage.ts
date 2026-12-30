/**
 * WHY: evidence: the first page of a PDF as a picture. The file is not trusted: it is parsed in a worker that is ended
 * when it takes too long, only drawn on a canvas (no links, forms, scripts or attachments), and nothing is loaded from outside.
 */

import type { PDFWorker } from "pdfjs-dist";
import { createLimiter } from "./thumbnails";

const ASSETS = `${import.meta.env.BASE_URL}pdfjs/`;
const MAX_IMAGE_PIXELS = 40_000_000;
const MAX_MILLISECONDS = 15_000;
const TICK = 250;
const KEPT = 100;
const UNKNOWN_PROBLEM = "그리지 못한 PDF";

interface Engine {
  pdfjs: typeof import("pdfjs-dist");
  port: Worker;
  worker: PDFWorker;
}

let engine: Promise<Engine> | null = null;
/** WHY: evidence: one PDF at a time, so that ending the worker over a bad one costs no other. */
const oneAtATime = createLimiter(1);
const pages = new Map<string, Blob>();

async function start(): Promise<Engine> {
  const pdfjs = await import("pdfjs-dist");
  const port = new Worker(`${ASSETS}worker/pdf.worker.min.mjs?v=${pdfjs.version}`, { type: "module" });
  return { pdfjs, port, worker: pdfjs.PDFWorker.create({ port }) };
}

function stop(): void {
  void engine?.then(
    ({ port, worker }) => {
      worker.destroy();
      port.terminate();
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
  try {
    const page = await (await task.promise).getPage(1);
    const paper = page.getViewport({ scale: 1 });
    const longest = Math.max(paper.width, paper.height);
    if (!(Number.isFinite(longest) && longest > 0)) throw new Error("쪽 크기를 알 수 없는 PDF");
    const viewport = page.getViewport({ scale: size / longest });
    const canvas = document.createElement("canvas");
    canvas.width = Math.max(1, Math.round(viewport.width));
    canvas.height = Math.max(1, Math.round(viewport.height));
    await page.render({
      canvas,
      viewport,
      background: "#fff",
      annotationMode: pdfjs.AnnotationMode.DISABLE,
    }).promise;
    sayWhatIsMissing(canvas, whole);
    return await new Promise((resolve, reject) =>
      canvas.toBlob((blob) => (blob ? resolve(blob) : reject(new Error(UNKNOWN_PROBLEM))), "image/png"),
    );
  } finally {
    await task.destroy();
  }
}

async function drawWhatCanBe(ready: Engine, data: Uint8Array, size: number): Promise<Blob> {
  try {
    return await draw(ready, data.slice(), size, true);
  } catch (error) {
    if (pdfProblem(error) !== UNKNOWN_PROBLEM) throw error;
    return draw(ready, data, size, false);
  }
}

/** WHY: evidence: a browser does not draw in a tab that is not shown, so only the time on screen counts. */
function tooLong(signal: AbortSignal): { over: Promise<never>; end: () => void } {
  let timer = 0;
  const over = new Promise<never>((_resolve, reject) => {
    let left = MAX_MILLISECONDS;
    timer = window.setInterval(() => {
      if (!document.hidden) left -= TICK;
      if (signal.aborted) reject(signal.reason);
      else if (left <= 0) reject(new Error("그리는 데 너무 오래 걸리는 PDF"));
    }, TICK);
  });
  return { over, end: () => window.clearInterval(timer) };
}

export function pdfPage(
  key: string,
  size: number,
  load: (signal: AbortSignal) => Promise<Blob>,
  signal: AbortSignal,
): Promise<Blob> {
  const known = pages.get(key);
  if (known) return Promise.resolve(known);
  return oneAtATime(signal, async () => {
    const data = new Uint8Array(await (await load(signal)).arrayBuffer());
    const limit = tooLong(signal);
    engine ??= start();
    try {
      const picture = await Promise.race([
        engine.then((ready) => drawWhatCanBe(ready, data, size)),
        limit.over,
      ]);
      pages.set(key, picture);
      for (const oldest of pages.keys()) {
        if (pages.size <= KEPT) break;
        pages.delete(oldest);
      }
      return picture;
    } catch (error) {
      stop();
      if (signal.aborted) throw error;
      throw new Error(pdfProblem(error));
    } finally {
      limit.end();
    }
  });
}
