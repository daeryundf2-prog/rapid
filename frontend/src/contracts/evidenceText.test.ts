import { describe, expect, it } from "vitest";
import { csvCell } from "../features/review/csv";
import { isInvalidUnicode, pathArgument, plainText } from "./evidenceText";

describe("evidence names that are not valid Unicode", () => {
  const odd = "C:\\e\\doc\ud800.txt";
  const real = "C:\\e\\doc%ud800.txt";

  it("sends each file of the pair as its own request parameter", () => {
    const sent = new URLSearchParams({ path: pathArgument(odd) }).get("path") ?? "";
    expect(JSON.parse(sent)).toBe(odd);
    expect(pathArgument(real)).toBe(real);
  });

  it("writes a CSV cell that survives UTF-8 encoding", () => {
    const written = new TextDecoder().decode(new TextEncoder().encode(csvCell(odd)));
    expect(written).toBe(real);
  });

  it("leaves valid pairs alone", () => {
    expect(isInvalidUnicode("\u{1f600}")).toBe(false);
    expect(plainText("\u{1f600}\udc80a\ud83d")).toBe("\u{1f600}%udc80a%ud83d");
  });
});
