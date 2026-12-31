import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { parseUnifiedDiff, isTestPath, removedCodeLines } from "../src/diff.mjs";
import { classify } from "../src/classify.mjs";
import { decide } from "../src/pipeline.mjs";
import { commitsFromReferences, pullRequestsFromReferences } from "../src/locate.mjs";
import { sinkTokens } from "../src/siblings.mjs";
import { allRecipes } from "../src/recipes.mjs";
import { tokenize, functions as jsFunctions } from "../src/jslex.mjs";
import { buildIndex, buildGraph, reachable, findSinkSites, guardHolds, taintedNames } from "../src/dataflow.mjs";
import { buildPattern, classifyGuard, findVariants, findDuplicates } from "../src/variants.mjs";

const asDiff = (text) => ({ files: parseUnifiedDiff(text), stats: {} });

const DIFF = `diff --git a/index.js b/index.js
index d2afe5e..d9c3eb7 100644
--- a/index.js
+++ b/index.js
@@ -70,3 +70,3 @@ module.exports = function (args, opts) {
-            if (key === '__proto__') return;
+            if (isConstructorOrProto(o, key)) return;
diff --git a/test/proto.js b/test/proto.js
--- a/test/proto.js
+++ b/test/proto.js
@@ -42,2 +42,5 @@ test('proto pollution (constructor)', function (t) {
     t.equal(argv.y, undefined);
+test('proto pollution (constructor function)', function (t) {
+    var argv = parse(['--_.concat.constructor.prototype.y', '123']);
+});
`;

// ---- the 1.1 suite, kept where the behaviour is unchanged ----------------

test("unified diff parser separates source and test changes", () => {
  const files = parseUnifiedDiff(DIFF);
  assert.equal(files.length, 2);
  assert.equal(files[0].path, "index.js");
  assert.equal(files[0].added[0].text.trim(), "if (isConstructorOrProto(o, key)) return;");
  assert.equal(files[0].removed[0].line, 70);
  assert.ok(isTestPath("test/proto.js"));
  assert.ok(isTestPath("pkg/tests/test_form.py"));
  assert.ok(!isTestPath("src/werkzeug/http.py"));
});

test("removed code lines skip comments and test files", () => {
  const lines = removedCodeLines(asDiff(DIFF));
  assert.equal(lines.length, 1);
  assert.equal(lines[0].path, "index.js");
});

test("classifier maps CWE-1321 and detects an allowlist-style fix", () => {
  const c = classify({ cwes: ["CWE-1321"], diff: asDiff(DIFF), description: "" });
  assert.equal(c.vulnClass, "prototype-pollution");
  assert.match(c.fixStyle, /allowlist/);
});

test("classifier flags a patch that touches no source file", () => {
  const c = classify({ cwes: ["CWE-79"], diff: asDiff(DIFF.split("index.js").join("test/only.js")), description: "" });
  assert.equal(c.fixStyle, "no-source-change");
});

test("verdict is fixed only when the probe stops triggering", () => {
  const v = decide([{ id: "a", vuln: { triggered: true }, fixed: { triggered: false } }]);
  assert.equal(v.verdict, "fixed");
});

test("verdict is bypassable when the fix still triggers", () => {
  const v = decide([
    { id: "a", vuln: { triggered: true }, fixed: { triggered: true } },
    { id: "b", vuln: { triggered: true }, fixed: { triggered: false } },
  ]);
  assert.equal(v.verdict, "bypassable");
  assert.match(v.reason, /1 of 2/);
});

test("verdict is cannot_test when nothing reproduces", () => {
  const v = decide([{ id: "a", vuln: { triggered: false }, fixed: { triggered: false } }]);
  assert.equal(v.verdict, "cannot_test");
});

test("verdict is cannot_test when a probe errors out", () => {
  const v = decide([{ id: "a", vuln: { triggered: false, error: true }, fixed: { triggered: false } }]);
  assert.equal(v.verdict, "cannot_test");
  assert.match(v.reason, /failed to produce a verdict/);
});

test("commit references are matched to the repository and deduplicated", () => {
  const refs = [
    { url: "https://github.com/chalk/ansi-regex/commit/8d1d7cdb586269882c4bdc1b7325d0c58c8f76f9" },
    { url: "https://github.com/chalk/ansi-regex/commit/8d1d7cdb586269882c4bdc1b7325d0c58c8f76f9" },
    { url: "https://github.com/other/repo/commit/deadbeef" },
    { url: "https://github.com/psf/requests/pull/6402" },
  ];
  const commits = commitsFromReferences(refs, "chalk/ansi-regex");
  assert.equal(commits.length, 1);
  assert.equal(commits[0].sha, "8d1d7cdb586269882c4bdc1b7325d0c58c8f76f9");
  const pulls = pullRequestsFromReferences(refs, "psf/requests");
  assert.equal(pulls[0].number, 6402);
});

test("sink tokens come from the removed lines only", () => {
  const tokens = sinkTokens([{ text: "if (key === '__proto__') return;" }]);
  assert.deepEqual(tokens, ["__proto__"]);
});

test("every recipe is well formed and its probes exist", () => {
  const recipes = allRecipes();
  assert.ok(recipes.length >= 10, "expected at least ten CVE recipes");
  for (const r of recipes) {
    assert.match(r.cve, /^CVE-\d{4}-\d{4,}$/);
    assert.match(r.repo, /^[^/]+\/[^/]+$/);
    assert.ok(["js", "python"].includes(r.lang), `${r.cve} has an unsupported language`);
    if (r.entry) assert.equal(typeof r.entry, "string");
    for (const p of r.probes || []) {
      const file = path.join("probes", p.file);
      assert.ok(fs.existsSync(file), `${r.cve}: probe file ${p.file} is missing`);
      assert.ok(p.id && p.note, `${r.cve}: probe needs an id and a note`);
    }
  }
});

// ---- the lexer and function scanner --------------------------------------

test("the lexer keeps braces inside strings, comments and regexes out of the code", () => {
  const src = [
    "function a() {",
    "  var s = 'not } a brace';",
    "  var t = `template ${1 + 1} } too`;",
    "  var re = /[}{]/g;",
    "  // a comment with }",
    "  /* and } */",
    "  return s + t;",
    "}",
  ].join("\n");
  const fns = jsFunctions(src);
  assert.equal(fns.length, 1);
  assert.equal(fns[0].name, "a");
  assert.equal(fns[0].line, 1);
  assert.equal(fns[0].end, 8);
  assert.equal(fns[0].params.length, 0);
});

test("the scanner finds nested functions, methods and arrow functions with parameters", () => {
  const src = [
    "var mod = (function () {",
    "  function outer(a, b) {",
    "    function inner(c) { return c; }",
    "    return inner(a);",
    "  }",
    "  var obj = {",
    "    method(x, y) { return x; },",
    "    arrow: (p, q) => { return p; }",
    "  };",
    "  return outer;",
    "}());",
  ].join("\n");
  const fns = jsFunctions(src);
  const names = fns.map((f) => f.name);
  assert.ok(names.includes("outer"));
  assert.ok(names.includes("inner"));
  assert.ok(names.includes("method"));
  assert.ok(names.includes("arrow"));
  const inner = fns.find((f) => f.name === "inner");
  assert.deepEqual(inner.params, ["c"]);
  const method = fns.find((f) => f.name === "method");
  assert.deepEqual(method.params, ["x", "y"]);
});

test("keywords followed by a parenthesis are not functions", () => {
  const fns = jsFunctions("function f(a) {\n  if (a) { return 1; }\n  for (var i = 0; i < 2; i++) { }\n  return 0;\n}");
  assert.deepEqual(fns.map((f) => f.name), ["f"]);
});

// ---- guard classification ------------------------------------------------

test("guards are classified by shape", () => {
  assert.equal(classifyGuard("key === '__proto__' || key === 'constructor'").kind, "literal-set");
  assert.equal(classifyGuard("isConstructorOrProto(o, key)").kind, "helper-call");
  assert.equal(classifyGuard("_space_re.search(key) is not None").kind, "regex-test");
  assert.equal(classifyGuard("not scheme.startswith('https') and username").kind, "prefix-check");
  assert.equal(classifyGuard("isinstance(value, Undefined)").kind, "type-check");
  assert.equal(classifyGuard("len(key) > 64").kind, "length-check");
  const g = classifyGuard("key === '__proto__' || key === 'constructor' || key === 'prototype'");
  assert.deepEqual(g.literals.sort(), ["__proto__", "constructor", "prototype"]);
  assert.equal(g.var, "key");
});

// ---- a fixture tree: a fix, a sibling and a stale copy -------------------

function makeTree() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "athar-fixture-"));
  fs.mkdirSync(path.join(root, "lib"), { recursive: true });
  fs.mkdirSync(path.join(root, "dist"), { recursive: true });
  const patched = [
    "module.exports = function setPath(object, path, value) {",
    "  var keys = path.split('.');",
    "  var nested = object;",
    "  for (var i = 0; i < keys.length - 1; i++) {",
    "    var key = keys[i];",
    "    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {",
    "      return object;",
    "    }",
    "    if (nested[key] === undefined) nested[key] = {};",
    "    nested = nested[key];",
    "  }",
    "  var last = keys[keys.length - 1];",
    "  nested[last] = value;",
    "  return object;",
    "};",
  ].join("\n");
  const copy = [
    "module.exports = function setPath(object, path, value) {",
    "  var keys = path.split('.');",
    "  var nested = object;",
    "  for (var i = 0; i < keys.length - 1; i++) {",
    "    var key = keys[i];",
    "    if (nested[key] === undefined) nested[key] = {};",
    "    nested = nested[key];",
    "  }",
    "  var last = keys[keys.length - 1];",
    "  nested[last] = value;",
    "  return object;",
    "};",
  ].join("\n");
  const sibling = [
    "'use strict';",
    "// writes a caller-supplied key into a caller-supplied object",
    "function mergeKey(target, key, value) {",
    "  target[key] = value;",
    "  return target;",
    "}",
    "module.exports = { mergeKey: mergeKey };",
  ].join("\n");
  fs.writeFileSync(path.join(root, "index.js"), patched);
  fs.writeFileSync(path.join(root, "dist", "index.js"), copy);
  fs.writeFileSync(path.join(root, "lib", "merge.js"), sibling);
  fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "fixture", main: "index.js" }));
  return { root, patched, copy, sibling };
}

// The fix's diff: the guard inserted above line 8 of the patched file.
function fixDiff(patched) {
  const lines = patched.split("\n");
  const guardAt = lines.findIndex((l) => l.includes("key === '__proto__'")) + 1;
  const before = guardAt - 1;
  const body = [
    `@@ -${before},3 +${before},6 @@ module.exports = function setPath(object, path, value) {`,
    "     var key = keys[i];",
    `+    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {`,
    "+      return object;",
    "+    }",
    "     if (nested[key] === undefined) nested[key] = {};",
  ].join("\n");
  return {
    files: parseUnifiedDiff(`diff --git a/index.js b/index.js\n--- a/index.js\n+++ b/index.js\n${body}\n`),
    stats: {},
  };
}

test("the pattern comes from the guard and the operation it protects", () => {
  const { root, patched } = makeTree();
  const diff = fixDiff(patched);
  const index = buildIndex({ treeDir: root, lang: "js" });
  const pattern = buildPattern({ diff, index });
  assert.equal(pattern.guard.kind, "literal-set");
  assert.equal(pattern.guard.var, "key");
  assert.deepEqual(pattern.guard.literals.sort(), ["__proto__", "constructor", "prototype"]);
  assert.equal(pattern.sink.kind, "computed-write");
  assert.equal(pattern.sink.key, "key");
  assert.equal(pattern.patched_functions[0].name, "setPath");
});

test("a guard earlier in the function covers the write below it", () => {
  const { root, patched } = makeTree();
  const index = buildIndex({ treeDir: root, lang: "js" });
  const pattern = buildPattern({ diff: fixDiff(patched), index });
  const fn = index.functions.find((f) => f.name === "setPath" && f.file === "index.js");
  const write = fn.subWrites.find((w) => w.key === "key");
  const held = guardHolds(fn, pattern, write.line);
  assert.equal(held.held, true);
  const copyFn = index.functions.find((f) => f.name === "setPath" && f.file === "dist/index.js");
  const copyWrite = copyFn.subWrites.find((w) => w.key === "key");
  assert.equal(guardHolds(copyFn, pattern, copyWrite.line).held, false);
});

test("the variant pass finds the sibling and the stale copy, and clears the fixed site", () => {
  const { root, patched } = makeTree();
  const v = findVariants({ treeDir: root, diff: fixDiff(patched), lang: "js" });
  const files = v.candidates.map((c) => `${c.kind}:${c.file}:${c.line}`);
  assert.ok(files.some((f) => f.startsWith("sibling:lib/merge.js")), `expected the sibling, got ${files.join(" ")}`);
  assert.ok(files.some((f) => f.startsWith("duplicate:dist/index.js")), `expected the stale copy, got ${files.join(" ")}`);
  assert.ok(!v.candidates.some((c) => c.file === "index.js"), "the guarded site must not be reported");
  assert.equal(v.pattern.recognised, true);
});

test("taint follows parameters through local assignments", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "athar-taint-"));
  fs.writeFileSync(
    path.join(root, "index.js"),
    [
      "module.exports = function parse(input, opts) {",
      "  var name = input.name;",
      "  var target = {};",
      "  target[name] = 1;",
      "  return target;",
      "};",
    ].join("\n")
  );
  const index = buildIndex({ treeDir: root, lang: "js" });
  const fn = index.functions.find((f) => f.name === "parse");
  const tainted = taintedNames(fn);
  assert.ok(tainted.has("input"));
  assert.ok(tainted.has("name"));
  assert.ok(!tainted.has("target"));
});

test("reachability starts at the package entry point and follows calls", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "athar-reach-"));
  fs.mkdirSync(path.join(root, "lib"));
  fs.writeFileSync(
    path.join(root, "index.js"),
    ["var helper = require('./lib/helper');", "module.exports = function run(x) { return helper(x); };", "function unused() { return 1; }"].join("\n")
  );
  fs.writeFileSync(path.join(root, "lib", "helper.js"), "module.exports = function helper(y) { return y; };\n");
  fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ main: "index.js" }));
  const index = buildIndex({ treeDir: root, lang: "js" });
  const graph = buildGraph(index);
  const reach = reachable(index, graph);
  const reached = [...reach.values()].flat().map((f) => f.name);
  assert.ok(reached.includes("run"), "the export should be a seed");
  assert.ok(reached.includes("helper"), "the callee should be reached from run");
  assert.ok(!reached.includes("unused"), "an unreachable function must not be marked reachable");
});

test("import aliases decide whether a name refers to the safe or the unsafe object", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "athar-alias-"));
  fs.mkdirSync(path.join(root, "internal"));
  fs.writeFileSync(
    path.join(root, "internal", "re.js"),
    ["exports.re = [];", "exports.safeRe = [];", "exports.t = { A: 0 };", "exports.re[0] = new RegExp('x');", "exports.safeRe[0] = new RegExp('x');"].join("\n")
  );
  fs.writeFileSync(
    path.join(root, "index.js"),
    ["const { safeRe: re, t } = require('./internal/re');", "module.exports = function check(s) { return re[t.A].test(s); };"].join("\n")
  );
  fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ main: "index.js" }));
  const index = buildIndex({ treeDir: root, lang: "js" });
  assert.equal(index.aliases["index.js"].re.export, "safeRe");
  const graph = buildGraph(index);
  const reach = reachable(index, graph);
  const pattern = { guard: { kind: "none" }, sink: { kind: "regex-use", unsafe_object: "re", safe_object: "safeRe", module_file: "internal/re.js" } };
  const sites = findSinkSites(index, graph, pattern, reach);
  assert.equal(sites.sites.length, 0, "the aliased name is the safe object, so nothing should be flagged");
});

test("duplicate detection finds a near-copy and leaves an unrelated function alone", () => {
  const { root, patched } = makeTree();
  const index = buildIndex({ treeDir: root, lang: "js" });
  const pattern = buildPattern({ diff: fixDiff(patched), index });
  const dups = findDuplicates({ index, pattern });
  assert.ok(dups.some((d) => d.file === "dist/index.js" && d.function === "setPath"));
  assert.ok(!dups.some((d) => d.file === "lib/merge.js"), "an unrelated function is not a copy");
});

test("a Python tree is indexed through its AST", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "athar-py-"));
  fs.writeFileSync(
    path.join(root, "mod.py"),
    [
      "def build(headers, scheme):",
      "    if not scheme.startswith('https'):",
      "        headers['Proxy-Authorization'] = 'x'",
      "    return headers",
      "",
    ].join("\n")
  );
  const index = buildIndex({ treeDir: root, lang: "python" });
  const fn = index.functions.find((f) => f.name === "build");
  assert.deepEqual(fn.params, ["headers", "scheme"]);
  assert.equal(fn.subWrites[0].key, "Proxy-Authorization");
  assert.equal(fn.subWrites[0].keyIsLiteral, true);
  assert.match(fn.ifs[0].test, /startswith/);
});
