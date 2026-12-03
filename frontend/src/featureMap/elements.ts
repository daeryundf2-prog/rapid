import ts from "typescript";

type Selector = { testId: string } | { role: string; name?: string; id?: string };
export interface ElementFeature {
  selector: Selector;
  label: string;
  kind: "dialog" | "action" | "panel";
  component: string;
  shortcut: string | null;
  command?: string;
}

const roles: Record<string, string> = {
  a: "link",
  button: "button",
  input: "textbox",
  select: "combobox",
  textarea: "textbox",
  summary: "button",
  nav: "navigation",
  section: "region",
  aside: "complementary",
  main: "main",
  table: "table",
  fieldset: "group",
  search: "search",
  Separator: "separator",
  Modal: "dialog",
  Popover: "dialog",
  ReasonButton: "button",
  MenuButton: "button",
  CommandButton: "button",
  CommitInput: "textbox",
};
const actions = new Set([
  "button",
  "textbox",
  "searchbox",
  "combobox",
  "link",
  "checkbox",
  "radio",
  "spinbutton",
  "slider",
  "tab",
  "option",
  "treeitem",
  "menuitem",
  "switch",
  "menuitemradio",
  "menuitemcheckbox",
]);

function attr(node: ts.JsxOpeningLikeElement, name: string) {
  return node.attributes.properties.find(
    (attr): attr is ts.JsxAttribute => ts.isJsxAttribute(attr) && attr.name.getText() === name,
  );
}

function prop(node: ts.JsxOpeningLikeElement, name: string) {
  return attr(node, name)?.initializer;
}

function value(node: ts.Node | undefined): string | undefined {
  if (!node) return undefined;
  if (ts.isStringLiteralLike(node)) return node.text;
  if (ts.isJsxExpression(node)) return value(node.expression);
  if (ts.isTemplateExpression(node)) {
    return (
      node.head.text +
      node.templateSpans
        .map(({ expression, literal }) => {
          const key = ts.isIdentifier(expression)
            ? expression.text
            : ts.isPropertyAccessExpression(expression)
              ? expression.name.text
              : "value";
          return `{${key && /^\w+$/.test(key) ? key : "value"}}${literal.text}`;
        })
        .join("")
    );
  }
  return undefined;
}

function literalText(node: ts.Node): string | undefined {
  if (ts.isJsxText(node)) return node.text.trim();
  if (ts.isJsxSelfClosingElement(node)) return node.tagName.getText() === "Icon" ? "" : undefined;
  if (ts.isJsxExpression(node)) return node.expression ? value(node.expression) : "";
  if (!ts.isJsxElement(node)) return undefined;
  if (value(prop(node.openingElement, "aria-hidden")) === "true") return "";
  const children = node.children.map(literalText);
  return children.includes(undefined) ? undefined : children.filter(Boolean).join(" ").replace(/\s+/g, " ");
}

function componentOf(node: ts.Node): string {
  for (let p: ts.Node | undefined = node; p; p = p.parent) {
    if (ts.isFunctionDeclaration(p) && p.name) return p.name.text;
  }
  return "Console";
}

function idPart(value: string): string {
  return value
    .replace(/([a-z])([A-Z])/g, "$1-$2")
    .toLowerCase()
    .replace(/[^\p{L}\p{N}]+/gu, "-")
    .replace(/^-|-$/g, "");
}

/** Inspect JSX attributes, never comments, tests or similarly named CSS rules. */
export function elements(file: string, code: string) {
  const source = ts.createSourceFile(file, code, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const features: ElementFeature[] = [];
  const missing: { id: string; position: number; prop: string }[] = [];
  const inferred = new Set<string>();
  const explicitIds = new Set<string>();
  function collectIds(node: ts.Node) {
    if (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) {
      const id = value(prop(node, "data-testid")) ?? value(prop(node, "testId"));
      if (id) explicitIds.add(id);
    }
    ts.forEachChild(node, collectIds);
  }
  collectIds(source);
  function inspect(node: ts.JsxOpeningLikeElement) {
    const tag = node.tagName.getText();
    const component = componentOf(node);
    const attribute = (name: string) => value(prop(node, name));
    const testId = attribute("data-testid") ?? attribute("testId");
    const type = attribute("type");
    const command = tag === "CommandButton" ? attribute("command") : undefined;
    // Password and date/time inputs have no implicit ARIA role.
    const needsInputHook =
      tag === "input" && ["password", "datetime-local", "date", "time"].includes(type ?? "");
    const role =
      attribute("role") ??
      (tag === "input" && type
        ? {
            search: "searchbox",
            checkbox: "checkbox",
            radio: "radio",
            number: "spinbutton",
            range: "slider",
          }[type]
        : undefined) ??
      (needsInputHook ? undefined : roles[tag]);
    const explicit =
      attribute("aria-label") ??
      (tag === "Modal"
        ? attribute("title")
        : ["Popover", "MenuButton", "CommandButton", "CommitInput"].includes(tag)
          ? attribute("label")
          : undefined);
    const title =
      explicit ??
      (!prop(node, "aria-labelledby") &&
      !prop(node, "aria-label") &&
      ["button", "a", "summary", "ReasonButton"].includes(tag) &&
      ts.isJsxElement(node.parent)
        ? literalText(node.parent)
        : undefined);
    const name =
      title && !title.includes("{") && !(tag === "CommandButton" && !prop(node, "iconOnly"))
        ? title
        : undefined;
    const action =
      needsInputHook ||
      tag === "Separator" ||
      Boolean(role && actions.has(role)) ||
      Boolean(testId && prop(node, "onMouseDown"));
    const dialog = role === "dialog" || role === "alertdialog";
    const panel = Boolean(role && (explicit || prop(node, "aria-labelledby")));
    const meaningful = testId || action || dialog || panel;

    if (!meaningful || (tag === "a" && !prop(node, "href")) || type === "hidden") return;
    if (testId || (role && name) || (dialog && explicit)) {
      const id = tag === "Separator" ? attribute("id") : undefined;
      features.push({
        selector: testId ? { testId } : { role: role as string, name: name ?? explicit, ...(id && { id }) },
        label: name ?? explicit ?? testId ?? component,
        kind: dialog ? "dialog" : action ? "action" : "panel",
        shortcut: attribute("aria-keyshortcuts") ?? null,
        component,
        command,
      });
      return;
    }
    // A forwarded id belongs to the call site. The same control can represent many data rows.
    if (prop(node, "data-testid") || prop(node, "testId")) return;
    if (node.attributes.properties.some(ts.isJsxSpreadAttribute)) return;
    if (
      (action || dialog || panel) &&
      (tag[0] === tag[0]?.toLowerCase() || ["CommandButton", "MenuButton", "ReasonButton"].includes(tag))
    ) {
      const hints = [
        "command",
        "aria-labelledby",
        "id",
        "name",
        "value",
        "checked",
        "onChange",
        "onClick",
        "aria-label",
        "className",
      ];
      const hint =
        hints
          .flatMap((key) => {
            const attr = prop(node, key);
            if (!attr) return [];
            const text = value(attr);
            if (text && !text.includes("{")) return [text];
            const expr = ts.isJsxExpression(attr) && attr.expression;
            if (!expr) return [];
            if (ts.isIdentifier(expr) || ts.isPropertyAccessExpression(expr)) return [expr.getText()];
            const call = expr.getText().match(/(?:=>\s*(?:\{\s*)?(?:void\s+)?)([\w.]+)\(/);
            return call?.[1] ? [call[1]] : [];
          })
          .find(Boolean) ?? tag;
      const base = [component, role ?? tag, hint].map(idPart).join(".");
      // Published hooks pinned at their call sites keep their meaning across insertions.
      // Two inferred controls cannot safely share a hint: require an explicit hook.
      let id = base;
      let suffix = 1;
      while (explicitIds.has(id)) id = `${base}-${++suffix}`;
      if (inferred.has(id)) throw new Error(`${file}: ambiguous selector ${id}; add an explicit test ID`);
      inferred.add(id);
      features.push({
        selector: { testId: id },
        label: explicit ?? hint,
        kind: dialog ? "dialog" : action ? "action" : "panel",
        component,
        command,
        shortcut: attribute("aria-keyshortcuts") ?? null,
      });
      missing.push({
        id,
        position: node.tagName.end,
        prop: ["CommandButton", "MenuButton"].includes(tag) ? "testId" : "data-testid",
      });
    }
  }
  function visit(node: ts.Node) {
    const element = ts.isJsxElement(node)
      ? node.openingElement
      : ts.isJsxSelfClosingElement(node)
        ? node
        : undefined;
    if (element) {
      const hidden = attr(element, "hidden");
      if (hidden && (!hidden.initializer || hidden.initializer.getText() === "{true}")) return;
      inspect(element);
    }
    ts.forEachChild(node, visit);
  }
  visit(source);
  return { features, missing };
}

/** Shared by the build and the map. Only ambiguous controls need an extra DOM attribute. */
export function withFeatureSelectors(file: string, code: string) {
  const { missing } = elements(file, code);
  if (!missing.length) return null;
  let output = code;
  for (const { position, prop, id } of missing.reverse()) {
    output = `${output.slice(0, position)} ${prop}="${id}"${output.slice(position)}`;
  }
  return output;
}
