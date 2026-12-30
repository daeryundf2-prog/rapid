import { afterEach, beforeEach, expect, it, vi } from "vitest";

const getDocument = vi.hoisted(() => vi.fn());
vi.mock("pdfjs-dist", () => ({
  version: "1",
  AnnotationMode: { DISABLE: 0 },
  PDFWorker: { create: () => ({ destroy: () => undefined }) },
  getDocument,
}));

import { pdfPage } from "./pdfPage";

let ended = 0;
class FakeWorker {
  terminate() {
    ended += 1;
  }
}

beforeEach(() => {
  ended = 0;
  vi.stubGlobal("Worker", FakeWorker);
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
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
  await expect(pdfPage(name, 100, load, new AbortController().signal)).rejects.toThrow(said);
});

it("a PDF that takes too long ends its worker, and the next one gets a new worker", async () => {
  vi.useFakeTimers();
  getDocument.mockImplementation(() => ({
    promise: new Promise(() => undefined),
    destroy: () => Promise.resolve(),
  }));
  const slow = pdfPage("slow", 100, load, new AbortController().signal);
  const said = expect(slow).rejects.toThrow("너무 오래 걸리는");
  await vi.advanceTimersByTimeAsync(16_000);
  await said;
  expect(ended).toBe(1);

  getDocument.mockImplementation(() => failing("InvalidPDFException"));
  await expect(pdfPage("next", 100, load, new AbortController().signal)).rejects.toThrow("깨진 PDF");
});

it("is read without forms and WebAssembly, and only with files of the console", async () => {
  getDocument.mockImplementation(() => failing("InvalidPDFException"));
  await pdfPage("asked", 100, load, new AbortController().signal).catch(() => undefined);
  const asked = getDocument.mock.lastCall?.[0];
  expect(asked).toMatchObject({ enableXfa: false, useWasm: false });
  for (const key of ["cMapUrl", "standardFontDataUrl", "wasmUrl"]) expect(asked[key]).toMatch(/^\/.*pdfjs\//);
  expect(asked.url).toBeUndefined();
});
