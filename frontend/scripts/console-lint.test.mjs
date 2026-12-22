import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { checkAllowlist, lintConsole } from "./console-lint.mjs";

const rules = (code, path = "src/Example.tsx") => lintConsole(path, code).map((hit) => hit.rule);
const field = "<input value={query} onChange={edit} />";
const hook = "const result = useAsync(query, fetchEntries);";
const render = (body) => `function ArchiveSearch() { ${hook} ${body} }`;

test("a pending query cannot dismount the input that changes its key", () => {
  assert.deepEqual(rules(render(`if (result.status !== "ok") return <p/>; return ${field};`)), [
    "query-unmounts-control",
  ]);
  assert.deepEqual(rules(render(`return result.isPending ? <p/> : ${field};`)), ["query-unmounts-control"]);
  for (const body of [
    `return <main>{!result.isLoading && ${field}}</main>;`,
    `return result.isLoading || ${field};`,
    `if (!result.isLoading) return ${field}; return null;`,
    `if (!result.isLoading) { return ${field}; } else { return null; }`,
    `if (result.isLoading) return; return ${field};`,
  ])
    assert.deepEqual(rules(render(body)), ["query-unmounts-control"]);
  assert.deepEqual(rules(render(`return <main>${field}{result.isPending ? <p/> : <Rows/>}</main>;`)), []);
  assert.deepEqual(rules(render(`return <main>${field}{result.isPending && <p/>}</main>;`)), []);
  assert.deepEqual(rules(render(`if (other.isPending) return null; return ${field};`)), []);
  assert.deepEqual(rules(render(`if (result.isPending) return ${field}; return ${field};`)), []);
});

test("controlled edits keep their DOM key, including keyed ancestors", () => {
  assert.deepEqual(rules(`<section key={query}>${field}</section>`), ["stable-control-key"]);
  assert.deepEqual(rules("<textarea key={Date.now()} value={draft} onChange={edit}/>"), [
    "stable-control-key",
  ]);
  assert.deepEqual(rules(`<section key={row.id}>${field}</section>`), []);
  assert.deepEqual(rules('<label key={id}><input type="radio" value={id} onChange={pick}/></label>'), []);
});

test("the archive loading branch keeps the search field returned by its toolbar", () => {
  const path = "src/features/viewer/views/ArchiveView.tsx";
  const source = readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
  assert.deepEqual(rules(source, path), []);
  assert.deepEqual(rules(source.replace("{toolbar()}", "{null}"), path), ["query-unmounts-control"]);
});

test("query guards follow returned local helpers and respect shadowed declarations", () => {
  const toolbar = `function toolbar() { return ${field}; }`;
  assert.deepEqual(rules(render(`${toolbar} if (result.isPending) return null; return toolbar();`)), [
    "query-unmounts-control",
  ]);
  assert.deepEqual(
    rules(
      render(
        `${toolbar} if (result.isPending) { const toolbar = () => null; return toolbar(); } return toolbar();`,
      ),
    ),
    ["query-unmounts-control"],
  );
  assert.deepEqual(
    rules(
      render(
        `const toolbar = () => { const unused = ${field}; return null; }; if (result.isPending) return null; return toolbar();`,
      ),
    ),
    [],
  );
});

test("time-based UI handoffs require an event or a commit hook", () => {
  for (const code of [
    "window.setTimeout(() => ref.current?.focus(), 20)",
    'globalThis["setTimeout"](announce, ms)',
    "setInterval(() => announce(text), 40)",
    "setTimeout(update, 0)",
    "setTimeout(update)",
  ])
    assert.deepEqual(rules(code), ["render-timer"]);
  assert.deepEqual(rules("setTimeout(commitSearch, DEBOUNCE_MS); ref.current?.focus()"), []);
});

test("the shared announcer exclusively owns explicit and implicit live regions", () => {
  for (const code of [
    '<p aria-live={"polite"}/>',
    '<p role={error ? "alert" : "note"}/>',
    '<div {...{"aria-live": level}}/>',
    'node.setAttribute("role", "log")',
    'node.role = "alert"',
    'node.ariaLive = "polite"',
  ])
    assert.deepEqual(rules(code), ["shared-live-region"]);
  assert.deepEqual(
    rules(
      'function LiveRegion(){ return <div role="status" aria-live="polite"/> }',
      "src/a11y/primitives.tsx",
    ),
    [],
  );
  assert.deepEqual(rules('function Other(){ return <div role="status"/> }', "src/a11y/primitives.tsx"), [
    "shared-live-region",
  ]);
  assert.deepEqual(rules('announce(count); const x = <div aria-live="off" role="note"/>;'), []);
});

test("each reviewed occurrence needs its current code, a reason and a base entry", () => {
  const hit = lintConsole("src/View.tsx", '<div role="status">one</div>')[0];
  const allowed = { [hit.id]: "Existing inline status." };
  assert.deepEqual(checkAllowlist([hit], allowed, allowed), []);
  assert.equal(checkAllowlist([], allowed, allowed).length, 1);
  assert.equal(checkAllowlist([hit, hit], allowed, allowed).length, 1);
  assert.equal(checkAllowlist([hit], { [hit.id]: " " }, allowed).length, 1);
  assert.equal(checkAllowlist([hit], allowed, {}).length, 1);
  assert.equal(
    checkAllowlist(lintConsole("src/View.tsx", '<div role="status">two</div>'), allowed, allowed).length,
    2,
  );
});

test("a reviewed occurrence moved to another file is not a new exception, but a second copy is", () => {
  const code = 'function Pane(){return <div role="status">one</div>}';
  const at = (path, text = code) => lintConsole(path, text)[0];
  const allow = (...hits) => Object.fromEntries(hits.map((hit) => [hit.id, "Reviewed."]));
  const [old, split, copy] = [at("src/View.tsx"), at("src/view/Pane.tsx"), at("src/view/Copy.tsx")];
  assert.deepEqual(checkAllowlist([split], allow(split), allow(old)), []);
  assert.deepEqual(checkAllowlist([split, copy], allow(split, copy), allow(old)), [
    `New exception: ${copy.id}`,
  ]);
  assert.deepEqual(checkAllowlist([old, split], allow(old, split), allow(old)), [
    `New exception: ${split.id}`,
  ]);
  for (const text of [code.replace("one", "two"), code.replace("Pane", "Panel")]) {
    const changed = at("src/view/Pane.tsx", text);
    assert.deepEqual(checkAllowlist([changed], allow(changed), allow(old)), [`New exception: ${changed.id}`]);
  }
});

test("live-region props must reach a rendered element", () => {
  const job = 'export const job = { role: "status" };';
  assert.deepEqual(rules(job, "src/job.ts"), []);
  assert.deepEqual(rules(`${job} const view = <section data-job={job} />;`), []);
  assert.deepEqual(rules(`${job} const view = <section {...{ metadata: job }} />;`), []);
  assert.deepEqual(rules(`${job} const view = <section {...job} />;`), ["shared-live-region"]);
  assert.deepEqual(rules(`${job} const props = { ...job }; createElement("section", props);`), [
    "shared-live-region",
  ]);
  assert.deepEqual(rules(`${job} function View() { const job = {role:"note"}; return <p {...job}/>; }`), []);
});

test("cloned elements and JSX spread fallbacks receive live-region props", () => {
  const props = 'const live = {role: "status"};';
  for (const view of [
    "React.cloneElement(<p/>, live)",
    "cloneElement(children, live)",
    "<p {...(props ?? live)}/>",
    "<p {...(live || props)}/>",
  ])
    assert.deepEqual(rules(`${props} ${view}`), ["shared-live-region"], view);
  assert.deepEqual(rules(`${props} model.cloneElement(row, live);`), []);
  assert.deepEqual(rules(`${props} cloneElement(child, {metadata: live});`), []);
});

test("a helper only preserves the query input on paths that render it", () => {
  function check(toolbar, argument) {
    return rules(render(`${toolbar} if (result.isPending) return toolbar(${argument}); return ${field};`));
  }
  for (const toolbar of [
    `function toolbar(show) { return show ? ${field} : null; }`,
    `function toolbar(show) { if (show) return ${field}; }`,
    `const toolbar = (show) => <main>{show && ${field}}</main>;`,
  ]) {
    assert.deepEqual(check(toolbar, "false"), ["query-unmounts-control"]);
    assert.deepEqual(check(toolbar, "maybe"), ["query-unmounts-control"]);
    assert.deepEqual(check(toolbar, "true"), []);
  }
  const always = `function toolbar(show) { if (show) return ${field}; return <label>${field}</label>; }`;
  assert.deepEqual(check(always, "maybe"), []);
});

test("query controls passed through a helper remain visible to the guard check", () => {
  const wrapper = "const wrap = child => <section>{child}</section>;";
  const wrapped = `wrap(${field})`;
  assert.deepEqual(rules(render(`${wrapper} if (result.isPending) return null; return ${wrapped};`)), [
    "query-unmounts-control",
  ]);
  assert.deepEqual(rules(render(`${wrapper} if (result.isPending) return ${wrapped}; return ${field};`)), []);
});
