import { expect, it } from "vitest";
import { typedPath } from "./pathText";

it.each([
  ['"D:\\증거\\pc.E01"', "D:\\증거\\pc.E01"],
  [' "D:\\a b" ', "D:\\a b"],
  ["D:\\a", "D:\\a"],
  ['"D:\\a', '"D:\\a'],
  ['/mnt/a"b"', '/mnt/a"b"'],
])("%s is the path %s", (typed, path) => {
  expect(typedPath(typed)).toBe(path);
});
