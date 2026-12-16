import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";

test("reads comment trivia without treating evidence text as comments", () => {
  const source = [
    'const text = `//literal not a comment`; const quoted = "/* nor this */";',
    "const pattern = /[/*]/; // actual",
    "const element = <p>// jsx text {/* WHY: preserve evidence bytes */}</p>;",
    "/** multiline",
    " * rationale */",
  ].join("\n");
  const script = fileURLToPath(new URL("./read-comments.mjs", import.meta.url));
  const output = execFileSync(process.execPath, [script], {
    input: JSON.stringify([["synthetic.tsx", source]]),
  });
  assert.deepEqual(JSON.parse(output), [
    [
      [2, "// actual"],
      [3, "/* WHY: preserve evidence bytes */"],
      [4, "/** multiline\n * rationale */"],
    ],
  ]);
});
