import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { parseUnifiedDiff, isTestPath, removedCodeLines } from "../src/diff.mjs";
import { classify } from "../src/classify.mjs";
import { decide } from "../src/pipeline.mjs";
import { commitsFromReferences, pullRequestsFromReferences } from "../src/locate.mjs";
import { sinkTokens } from "../src/siblings.mjs";
import { allRecipes } from "../src/recipes.mjs";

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
  const v = decide([
    { id: "a", vuln: { triggered: true }, fixed: { triggered: false } },
  ]);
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
    for (const p of r.probes || []) {
      const file = path.join("probes", p.file);
      assert.ok(fs.existsSync(file), `${r.cve}: probe file ${p.file} is missing`);
      assert.ok(p.id && p.note, `${r.cve}: probe needs an id and a note`);
    }
  }
});
