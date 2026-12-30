import { afterEach, beforeEach, expect, it, vi } from "vitest";

const getDocument = vi.hoisted(() => vi.fn());
vi.mock("pdfjs-dist/legacy/build/pdf.mjs", () => ({
  version: "1",
  AnnotationMode: { DISABLE: 0 },
  PDFWorker: { create: () => ({ destroy: () => undefined }) },
  getDocument,
}));

import { pdfPage } from "./pdfPage";

let ended = 0;
class FakeWorker extends EventTarget {
  static last: FakeWorker;
  constructor() {
    super();
    FakeWorker.last = this;
  }
  terminate() {
    ended += 1;
  }
}

/** WHY: format: what pdf.js gives for a PDF of one page; `drawn` settles its drawing. */
function onePage(drawn: Promise<void>, images: Array<[string, unknown]> = []) {
  const rendering = { promise: drawn, cancel: vi.fn() };
  const render = vi.fn((_asked: Record<string, unknown>) => rendering);
  const page = {
    objs: images,
    commonObjs: [],
    getViewport: ({ scale }: { scale: number }) => ({ width: 200 * scale, height: 400 * scale }),
    render,
  };
  const task = {
    promise: Promise.resolve({ getPage: () => Promise.resolve(page) }),
    destroy: vi.fn(() => Promise.resolve()),
  };
  return { task, render, rendering };
}

let written: string[] = [];
let ink = 0;
const signal = () => new AbortController().signal;

beforeEach(() => {
  ended = 0;
  written = [];
  ink = 0;
  vi.stubGlobal("Worker", FakeWorker);
  const pen = {
    getImageData: () => ({ data: new Uint8ClampedArray(8).fill(255).fill(ink, 0, 1) }),
    setTransform: () => undefined,
    fillRect: () => undefined,
    fillText: (text: string) => written.push(text),
  };
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(pen as never);
  vi.spyOn(HTMLCanvasElement.prototype, "toBlob").mockImplementation(function (
    this: HTMLCanvasElement,
    done,
  ) {
    done(new Blob([`${this.width}x${this.height}`]));
  });
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const load = () => Promise.resolve(new Blob(["%PDF-1.7"]));
const failing = (name: string) => ({
  promise: Promise.reject(Object.assign(new Error("x"), { name })),
  destroy: () => Promise.resolve(),
});

it.each([
  ["PasswordException", "암호가 걸린 PDF"],
  ["InvalidPDFException", "깨진 PDF"],
  ["Error", "그리지 못한 PDF"],
])("%s reads %s", async (name, said) => {
  getDocument.mockImplementation(() => failing(name));
  await expect(pdfPage(name, 100, load, signal())).rejects.toThrow(said);
});

it("a PDF that takes too long ends its worker, and the next one gets a new worker", async () => {
  vi.useFakeTimers();
  getDocument.mockImplementation(() => ({
    promise: new Promise(() => undefined),
    destroy: () => Promise.resolve(),
  }));
  const slow = pdfPage("slow", 100, load, signal());
  const said = expect(slow).rejects.toThrow("너무 오래 걸리는");
  await vi.advanceTimersByTimeAsync(16_000);
  await said;
  expect(ended).toBe(1);

  getDocument.mockImplementation(() => failing("InvalidPDFException"));
  await expect(pdfPage("next", 100, load, signal())).rejects.toThrow("깨진 PDF");
});

it("is read without forms and WebAssembly, and only with files of the console", async () => {
  getDocument.mockImplementation(() => failing("InvalidPDFException"));
  await pdfPage("asked", 100, load, signal()).catch(() => undefined);
  const asked = getDocument.mock.lastCall?.[0];
  expect(asked).toMatchObject({ enableXfa: false, useWasm: false });
  for (const key of ["cMapUrl", "standardFontDataUrl", "wasmUrl"]) expect(asked[key]).toMatch(/^\/.*pdfjs\//);
  expect(asked.url).toBeUndefined();
});

it("draws the first page to the size of the tile without links and forms, and keeps the picture", async () => {
  const { task, render } = onePage(Promise.resolve());
  getDocument.mockReset().mockReturnValue(task);
  const picture = await pdfPage("good", 100, load, signal());
  expect(await picture.text()).toBe("50x100");
  expect(render.mock.lastCall?.[0]).toMatchObject({ annotationMode: 0 });
  expect(written).toEqual([]);
  expect(await pdfPage("good", 100, load, signal())).toBe(picture);
  expect(getDocument).toHaveBeenCalledTimes(1);
});

it("says on the picture that an image is missing, and that nothing was drawn", async () => {
  getDocument.mockReturnValue(onePage(Promise.resolve(), [["img_1", null]]).task);
  await pdfPage("no image", 100, load, signal());
  ink = 255;
  getDocument.mockReturnValue(onePage(Promise.resolve()).task);
  await pdfPage("white", 100, load, signal());
  expect(written).toEqual(["일부를 그리지 못함", "그려진 것이 없음"]);
});

it("draws what it can of a page with an error in it, and says so", async () => {
  getDocument.mockReset().mockReturnValueOnce(onePage(Promise.reject(new Error("bad operator"))).task);
  getDocument.mockReturnValueOnce(onePage(Promise.resolve()).task);
  await pdfPage("half", 100, load, signal());
  expect(getDocument.mock.calls.map(([asked]) => asked.stopAtErrors)).toEqual([true, false]);
  expect(written).toEqual(["일부를 그리지 못함"]);
});

it("a tile that is left stops the drawing of its page", async () => {
  const never = onePage(new Promise(() => undefined));
  getDocument.mockReturnValue(never.task);
  const tile = new AbortController();
  const left = pdfPage("left", 100, load, tile.signal);
  await vi.waitFor(() => expect(never.render).toHaveBeenCalled());
  tile.abort(new Error("left"));
  await expect(left).rejects.toThrow("left");
  expect(never.rendering.cancel).toHaveBeenCalled();
  expect(never.task.destroy).toHaveBeenCalled();
});

it("a worker that does not start is not blamed on the file", async () => {
  const waiting = onePage(new Promise(() => undefined));
  getDocument.mockReturnValue(waiting.task);
  const asked = pdfPage("no worker", 100, load, signal());
  await vi.waitFor(() => expect(waiting.render).toHaveBeenCalled());
  FakeWorker.last.dispatchEvent(new Event("error"));
  await expect(asked).rejects.toThrow("PDF 읽기를 시작하지 못함");
  expect(waiting.rendering.cancel).toHaveBeenCalled();
});

it("two files that never arrive hold up the others for a minute at most", async () => {
  vi.useFakeTimers();
  const never = (stop: AbortSignal) =>
    new Promise<Blob>((_resolve, reject) => {
      stop.addEventListener("abort", () => reject(stop.reason));
    });
  const stuck = ["one", "two"].map((name) => pdfPage(name, 100, never, signal()));
  const said = Promise.all(
    stuck.map((asked) => expect(asked).rejects.toThrow("읽는 데 너무 오래 걸리는 PDF")),
  );
  getDocument.mockReturnValue(onePage(Promise.resolve()).task);
  const third = pdfPage("three", 100, load, signal());
  await vi.advanceTimersByTimeAsync(61_000);
  await said;
  await expect(third).resolves.toBeInstanceOf(Blob);
});
