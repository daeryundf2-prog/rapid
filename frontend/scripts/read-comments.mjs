import { readFileSync } from "node:fs";
import ts from "typescript";

function comments(path, source) {
  const file = ts.createSourceFile(path, source, ts.ScriptTarget.Latest, false);
  const scanner = ts.createScanner(ts.ScriptTarget.Latest, false, file.languageVariant, source);
  const result = [];
  function scanGap(end) {
    while (scanner.getTextPos() < end) {
      const kind = scanner.scan();
      if (kind === ts.SyntaxKind.SingleLineCommentTrivia || kind === ts.SyntaxKind.MultiLineCommentTrivia) {
        const { line } = file.getLineAndCharacterOfPosition(scanner.getTokenPos());
        result.push([line + 1, scanner.getTokenText()]);
      }
    }
  }
  function visit(node) {
    if (ts.isJSDoc(node)) return;
    const children = node.getChildren(file);
    if (children.length) {
      for (const child of children) visit(child);
    } else {
      scanGap(node.kind === ts.SyntaxKind.JsxText ? node.pos : node.getStart(file));
      scanner.setTextPos(node.end);
    }
  }
  visit(file);
  scanGap(source.length);
  return result;
}

const inputs = JSON.parse(readFileSync(0, "utf8"));
process.stdout.write(JSON.stringify(inputs.map(([path, source]) => comments(path, source))));
