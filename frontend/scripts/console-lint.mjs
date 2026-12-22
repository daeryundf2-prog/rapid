import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";

const here = fileURLToPath(new URL("../", import.meta.url));
const baseline = "frontend/scripts/console-lint-allowlist.json";
const liveRoles = new Set(["alert", "status", "log"]);
const pendingFlags = new Set(["isPending", "isLoading", "isFetching", "loading", "pending"]);
const printer = ts.createPrinter({ removeComments: true });

function walk(node, visit) {
  visit(node);
  ts.forEachChild(node, (child) => walk(child, visit));
}

function any(node, predicate) {
  return !!(predicate(node) || ts.forEachChild(node, (child) => any(child, predicate)));
}

function name(node) {
  if (ts.isIdentifier(node) || ts.isStringLiteralLike(node)) return node.text;
  if (ts.isPropertyAccessExpression(node)) return node.name.text;
  if (ts.isElementAccessExpression(node)) return name(node.argumentExpression);
  return "";
}

function value(node) {
  if (node && ts.isJsxExpression(node)) return node.expression;
  return node;
}

function attribute(tag, key) {
  return tag.attributes.properties.find((p) => ts.isJsxAttribute(p) && p.name.getText() === key);
}

function owner(node) {
  for (let parent = node.parent; parent; parent = parent.parent) {
    if (ts.isFunctionLike(parent) && parent.name) return parent.name.getText();
    if (ts.isVariableDeclaration(parent) && parent.initializer && ts.isArrowFunction(parent.initializer)) {
      return parent.name.getText();
    }
  }
  return "<module>";
}

function isTag(node) {
  return ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node);
}

function controlled(tag) {
  if (
    !isTag(tag) ||
    !["input", "select", "textarea"].includes(tag.tagName.getText()) ||
    !attribute(tag, "onChange")
  )
    return undefined;
  const type = value(attribute(tag, "type")?.initializer);
  if (type && ["radio", "checkbox"].includes(name(type))) return undefined;
  return value(attribute(tag, "value")?.initializer);
}

function liveProperty(key, expression) {
  if (!expression) return false;
  if (key === "aria-live") return !(ts.isStringLiteralLike(expression) && expression.text === "off");
  return key === "role" && any(expression, (x) => ts.isStringLiteralLike(x) && liveRoles.has(x.text));
}

function localDeclarations(source) {
  let checker;
  return (identifier) => {
    if (!checker) {
      const options = { noLib: true, noResolve: true, types: [] };
      const host = ts.createCompilerHost(options);
      host.getSourceFile = (path) => (path === source.fileName ? source : undefined);
      checker = ts.createProgram([source.fileName], options, host).getTypeChecker();
    }
    return checker.getSymbolAtLocation(identifier)?.valueDeclaration;
  };
}

function liveProps(expr, declaration, seen = new Set()) {
  if (!expr || seen.has(expr)) return false;
  seen.add(expr);
  if (ts.isIdentifier(expr)) {
    const decl = declaration(expr);
    return decl && ts.isVariableDeclaration(decl) && liveProps(decl.initializer, declaration, seen);
  }
  if (ts.isParenthesizedExpression(expr) || ts.isAsExpression(expr) || ts.isSatisfiesExpression(expr))
    return liveProps(expr.expression, declaration, seen);
  if (ts.isConditionalExpression(expr))
    return liveProps(expr.whenTrue, declaration, seen) || liveProps(expr.whenFalse, declaration, seen);
  if (ts.isBinaryExpression(expr) && expr.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken)
    return liveProps(expr.right, declaration, seen);
  if (
    ts.isBinaryExpression(expr) &&
    [ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.BarBarToken].includes(expr.operatorToken.kind)
  )
    return liveProps(expr.left, declaration, seen) || liveProps(expr.right, declaration, seen);
  return (
    ts.isObjectLiteralExpression(expr) &&
    expr.properties.some((p) =>
      ts.isSpreadAssignment(p)
        ? liveProps(p.expression, declaration, seen)
        : ts.isPropertyAssignment(p) && liveProperty(name(p.name), p.initializer),
    )
  );
}

function booleanValue(node, bindings, declaration) {
  if (node?.kind === ts.SyntaxKind.TrueKeyword) return true;
  if (node?.kind === ts.SyntaxKind.FalseKeyword) return false;
  if (node && ts.isIdentifier(node)) return bindings.get(declaration(node))?.truth;
  return undefined;
}

function returnPaths(body, bindings, declaration) {
  const paths = [];
  function fallsThrough(node) {
    if (ts.isReturnStatement(node)) {
      paths.push(node.expression);
      return false;
    }
    if (ts.isBlock(node)) return node.statements.every(fallsThrough);
    if (ts.isIfStatement(node)) {
      const condition = booleanValue(node.expression, bindings, declaration);
      const thenContinues = condition !== false && fallsThrough(node.thenStatement);
      const elseContinues = condition !== true && (!node.elseStatement || fallsThrough(node.elseStatement));
      return thenContinues || elseContinues;
    }
    if (!ts.isFunctionLike(node)) ts.forEachChild(node, (child) => void fallsThrough(child));
    return true;
  }
  if (fallsThrough(body)) paths.push(undefined);
  return paths;
}

function renderedControls(display, declaration, guaranteed = false) {
  const active = new Set();
  function choices(paths, bindings) {
    const sets = paths.map((path) => visit(path, bindings));
    return sets.reduce((a, b) => (guaranteed ? a.intersection(b) : a.union(b)));
  }
  function visit(node, bindings) {
    if (!node) return new Set();
    if (ts.isIdentifier(node)) return bindings.get(declaration(node))?.fields ?? new Set();
    const field = controlled(node);
    if (field) return new Set([field.getText()]);
    if (ts.isConditionalExpression(node)) {
      const condition = booleanValue(node.condition, bindings, declaration);
      if (condition !== undefined) return visit(condition ? node.whenTrue : node.whenFalse, bindings);
      return choices([node.whenTrue, node.whenFalse], bindings);
    }
    if (ts.isBinaryExpression(node)) {
      const op = node.operatorToken.kind;
      if (op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.BarBarToken) {
        const left = booleanValue(node.left, bindings, declaration);
        if (left !== undefined) {
          return left === (op === ts.SyntaxKind.AmpersandAmpersandToken)
            ? visit(node.right, bindings)
            : new Set();
        }
        return choices([op === ts.SyntaxKind.BarBarToken ? node.left : undefined, node.right], bindings);
      }
    }
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression)) {
      const decl = declaration(node.expression);
      const fn = decl && ts.isVariableDeclaration(decl) ? decl.initializer : decl;
      if (fn && ts.isFunctionLike(fn) && fn.body && !active.has(fn)) {
        const args = new Map();
        for (const [i, param] of fn.parameters.entries()) {
          const argument = node.arguments[i];
          args.set(param, {
            truth: booleanValue(argument, bindings, declaration),
            fields: visit(argument, bindings),
          });
        }
        active.add(fn);
        const result = ts.isBlock(fn.body)
          ? choices(returnPaths(fn.body, args, declaration), args)
          : visit(fn.body, args);
        active.delete(fn);
        return result;
      }
    }
    if (ts.isReturnStatement(node) || ts.isParenthesizedExpression(node) || ts.isJsxExpression(node))
      return visit(node.expression, bindings);
    if (ts.isJsxElement(node) || ts.isJsxFragment(node)) {
      const fields = ts.isJsxElement(node) ? visit(node.openingElement, bindings) : new Set();
      return node.children.reduce((all, child) => all.union(visit(child, bindings)), fields);
    }
    const fields = new Set();
    if (!guaranteed && !isTag(node) && !ts.isJsxAttribute(node)) {
      ts.forEachChild(node, (child) => {
        for (const input of visit(child, bindings)) fields.add(input);
      });
    }
    return fields;
  }
  return visit(display, new Map());
}

function losesControl(guard, display, alternate, declaration) {
  if (!display) return false;
  const pending = any(
    guard,
    (x) =>
      (ts.isIdentifier(x) && pendingFlags.has(x.text)) ||
      (ts.isStringLiteralLike(x) && ["loading", "pending", "ok", "success"].includes(x.text)),
  );
  if (!pending) return false;
  const inputs = renderedControls(display, declaration);
  for (const field of renderedControls(alternate, declaration, true)) inputs.delete(field);
  if (!inputs.size) return false;
  let scope = guard.parent;
  while (scope && !ts.isFunctionLike(scope)) scope = scope.parent;
  if (!scope?.body) return false;
  return any(scope.body, (decl) => {
    if (!ts.isVariableDeclaration(decl) || !decl.initializer || !ts.isCallExpression(decl.initializer))
      return false;
    const hook = decl.initializer;
    if (!["useAsync", "useQuery", "useInfiniteQuery"].includes(name(hook.expression))) return false;
    const bindings = ts.isIdentifier(decl.name)
      ? [decl.name]
      : decl.name.elements.map((el) => el.name).filter(Boolean);
    return (
      bindings.some((binding) =>
        any(guard, (part) => ts.isIdentifier(part) && part.text === binding.getText()),
      ) &&
      hook.arguments.some((arg) =>
        any(
          arg,
          (part) =>
            (ts.isIdentifier(part) || ts.isPropertyAccessExpression(part)) && inputs.has(part.getText()),
        ),
      )
    );
  });
}

function returnBranch(statement) {
  const last = statement && ts.isBlock(statement) ? statement.statements.at(-1) : statement;
  return last && ts.isReturnStatement(last) ? last : undefined;
}

export function lintConsole(path, text) {
  const source = ts.createSourceFile(
    path,
    text,
    ts.ScriptTarget.Latest,
    true,
    path.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS,
  );
  const findings = [];
  const declaration = localDeclarations(source);
  const sharedAnnouncer = (node) => path === "src/a11y/primitives.tsx" && owner(node) === "LiveRegion";
  function report(rule, node) {
    const location = owner(node);
    const printed = printer.printNode(ts.EmitHint.Unspecified, node, source);
    const hash = createHash("sha256").update(printed).digest("hex").slice(0, 16);
    const id = [rule, path, location, hash].join("|");
    findings.push({
      id,
      rule,
      path,
      location,
      line: source.getLineAndCharacterOfPosition(node.getStart()).line + 1,
    });
  }
  walk(source, (node) => {
    if (isTag(node)) {
      if (
        !sharedAnnouncer(node) &&
        node.attributes.properties.some((p) =>
          ts.isJsxSpreadAttribute(p)
            ? liveProps(p.expression, declaration)
            : liveProperty(p.name.getText(), value(p.initializer)),
        )
      ) {
        report("shared-live-region", ts.isJsxOpeningElement(node) ? node.parent : node);
      }
      const key = value(attribute(node, "key")?.initializer);
      if (key) {
        const subtree = ts.isJsxOpeningElement(node) ? node.parent : node;
        if (
          any(subtree, (tag) => {
            const field = controlled(tag);
            return (
              field &&
              (any(
                key,
                (x) =>
                  (ts.isIdentifier(x) || ts.isPropertyAccessExpression(x)) && x.getText() === field.getText(),
              ) ||
                any(
                  key,
                  (x) =>
                    ts.isCallExpression(x) &&
                    ["Math.random", "Date.now", "crypto.randomUUID"].includes(x.expression.getText()),
                ))
            );
          })
        )
          report("stable-control-key", node);
      }
    }
    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      (ts.isPropertyAccessExpression(node.left) || ts.isElementAccessExpression(node.left))
    ) {
      const property = name(node.left);
      if (liveProperty(property === "ariaLive" ? "aria-live" : property, node.right))
        report("shared-live-region", node);
    }
    if (ts.isCallExpression(node)) {
      const method = name(node.expression);
      const [first, second] = node.arguments;
      if (
        ["cloneElement", "createElement"].includes(method) &&
        (ts.isIdentifier(node.expression) || node.expression.getText() === `React.${method}`) &&
        !sharedAnnouncer(node) &&
        liveProps(second, declaration)
      )
        report("shared-live-region", node);
      if (
        method === "setAttribute" &&
        first &&
        ts.isStringLiteralLike(first) &&
        liveProperty(first.text, second)
      )
        report("shared-live-region", node);
      if (["setTimeout", "setInterval"].includes(method) && first) {
        const handoff = (x) => /^(?:(?:re)?focus|restoreFocus|announce)(?:$|[A-Z])/.test(name(x));
        if (
          !second ||
          (ts.isNumericLiteral(second) && Number(second.text) === 0) ||
          handoff(first) ||
          any(first, (x) => ts.isCallExpression(x) && handoff(x.expression))
        ) {
          report("render-timer", node);
        }
      }
    }
    if (ts.isIfStatement(node) && ts.isBlock(node.parent)) {
      const branch = returnBranch(node.thenStatement);
      const other = returnBranch(
        node.elseStatement ??
          node.parent.statements.find((s) => s.pos >= node.end && ts.isReturnStatement(s)),
      );
      if (
        branch &&
        (losesControl(node.expression, branch, other, declaration) ||
          losesControl(node.expression, other, branch, declaration))
      )
        report("query-unmounts-control", node);
    }
    if (
      ts.isBinaryExpression(node) &&
      [ts.SyntaxKind.AmpersandAmpersandToken, ts.SyntaxKind.BarBarToken].includes(node.operatorToken.kind) &&
      losesControl(node.left, node.right, undefined, declaration)
    ) {
      report("query-unmounts-control", node);
    }
    if (
      ts.isConditionalExpression(node) &&
      (losesControl(node.condition, node.whenTrue, node.whenFalse, declaration) ||
        losesControl(node.condition, node.whenFalse, node.whenTrue, declaration))
    )
      report("query-unmounts-control", node);
  });
  return findings;
}

/** Rule, component and code hash of an exception id: unchanged when the code moves to another file. */
function withoutPath(id) {
  const [rule, , ...occurrence] = id.split("|");
  return [rule, ...occurrence].join("|");
}

export function checkAllowlist(findings, allowed, previous) {
  const messages = [];
  const remaining = new Set(Object.keys(allowed));
  const moved = Object.keys(previous ?? {})
    .filter((id) => !Object.hasOwn(allowed, id))
    .map(withoutPath);
  for (const key of remaining) {
    if (!allowed[key]?.trim()) messages.push(`Missing exception reason: ${key}`);
    if (!previous || Object.hasOwn(previous, key)) continue;
    const source = moved.indexOf(withoutPath(key));
    if (source < 0) messages.push(`New exception: ${key}`);
    else moved.splice(source, 1);
  }
  for (const f of findings) {
    if (!remaining.delete(f.id)) messages.push(`${f.path}:${f.line}: ${f.rule} (${f.location})`);
  }
  for (const id of remaining) messages.push(`Remove resolved exception: ${id}`);
  return messages;
}

function previousAllowlist() {
  const ref = process.env.GARDEN_BASE ?? "HEAD";
  const git = (...args) => execFileSync("git", args, { cwd: here, encoding: "utf8" });
  const revision = git("rev-parse", "--verify", "--end-of-options", `${ref}^{commit}`).trim();
  if (!git("ls-tree", "--name-only", revision, "--", `:(top)${baseline}`).trim()) return null;
  return JSON.parse(git("show", `${revision}:${baseline}`));
}

export function collect() {
  const findings = [];
  for (const relative of readdirSync(join(here, "src"), { recursive: true }).sort()) {
    const path = `src/${relative.replaceAll("\\", "/")}`;
    if (/\.tsx?$/.test(path) && !/\.test\.tsx?$/.test(path)) {
      findings.push(...lintConsole(path, readFileSync(join(here, path), "utf8")));
    }
  }
  return findings;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const allowed = JSON.parse(readFileSync(new URL("./console-lint-allowlist.json", import.meta.url), "utf8"));
  const messages = checkAllowlist(collect(), allowed, previousAllowlist());
  for (const message of messages) console.error(message);
  if (messages.length) process.exitCode = 1;
  else console.log(`Console lint passed (${Object.keys(allowed).length} reviewed occurrences).`);
}
