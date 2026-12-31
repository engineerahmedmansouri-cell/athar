// A narrow data-flow pass over a checked-out tree.
//
// It answers one question, for one shape of bug: can a value that enters through
// the package's public API reach the sink the fix guarded, without passing the
// guard? That is what separates a variant candidate worth reading from a line that
// merely looks similar.
//
// What it actually does:
//   1. indexes every function with parameters, calls, subscript writes, early-exit
//      conditions and f-strings (JavaScript through src/jslex.mjs, Python through
//      tools/pyast.py, which is a real AST walk);
//   2. resolves module imports, so a local name is tied to the export it came from
//      (including `const { safeRe: re } = require(...)`, an alias that makes a bare
//      `re` safe);
//   3. builds a call graph inside each module and across modules;
//   4. marks the functions reachable from the package entry point;
//   5. marks which parameters are tainted (a parameter, or a local assigned from
//      one) at each sink site;
//   6. checks whether a guard equivalent to the fix's guard sits earlier in the
//      same function.
//
// What it does not do: no field-sensitivity (an object is tainted as a whole), no
// aliasing beyond module imports and direct assignments, no path sensitivity beyond
// "the guard appears earlier in the same function", no interprocedural taint beyond
// one call edge for parameter marking, and no Python attribute tracking beyond
// `self`. A result of "not tainted" means this pass did not see the value flow; it
// is not proof that the value cannot arrive.

import fs from "node:fs";
import path from "node:path";
import { run } from "./util.mjs";
import { isTestPath } from "./diff.mjs";
import { functions as jsFunctions } from "./jslex.mjs";

const SKIP_DIRS = new Set(["node_modules", ".git", "coverage", "vendor", "__pycache__", ".venv", "venv", "site-packages", ".tox", "docs", "doc", "examples", "benchmarks", "perf"]);

const DOC_EXT = /\.(md|rst|txt|json|ya?ml|toml|lock|map|min\.js|d\.ts)$/i;

export function walkTree(root, { maxFiles = 5000, maxBytes = 1_500_000, lang = "js" } = {}) {
  const out = [];
  const want = lang === "python" ? /\.py$/ : /\.(c|m)?js$/;
  const stack = [root];
  while (stack.length && out.length < maxFiles) {
    const dir = stack.pop();
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const e of entries) {
      if (out.length >= maxFiles) break;
      if (e.name.startsWith(".")) continue;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name)) continue;
        stack.push(full);
      } else if (e.isFile()) {
        const rel = path.relative(root, full).split(path.sep).join("/");
        if (!want.test(rel) || isTestPath(rel) || DOC_EXT.test(rel)) continue;
        let st;
        try { st = fs.statSync(full); } catch { continue; }
        if (st.size > maxBytes) continue;
        out.push(rel);
      }
    }
  }
  return out.sort();
}

// ---- JavaScript indexing -------------------------------------------------

const CALL_RE = /([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\.([A-Za-z_$][\w$]*)\s*\(([^()]*)/g;
const BARE_CALL_RE = /(^|[^\w$.])([A-Za-z_$][\w$]*)\s*\(([^()]*)/g;
const SUB_WRITE_RE = /([A-Za-z_$][\w$.]*)\[([^\]]+)\]\s*(?:=(?!=)|\+=|-=|\+\+|--)/g;
const IF_RE = /^\s*(?:\}\s*)?(?:else\s+)?if\s*\(([^)]*(?:\([^)]*\)[^)]*)*)\)\s*\{?/;

function jsStatements(fn) {
  const calls = [];
  const subWrites = [];
  const ifs = [];
  const assigns = [];
  for (const { n, text } of fn.lines) {
    for (const m of text.matchAll(CALL_RE)) {
      calls.push({ recv: m[1], name: m[2], args: splitArgs(m[3]), line: n });
    }
    for (const m of text.matchAll(BARE_CALL_RE)) {
      calls.push({ recv: null, name: m[2], args: splitArgs(m[3]), line: n });
    }
    for (const m of text.matchAll(SUB_WRITE_RE)) {
      const key = m[2].trim();
      const literal = /^['"`]/.test(key);
      const rhs = text.slice(text.indexOf("=", m.index) + 1);
      subWrites.push({
        base: m[1],
        key: literal ? key.replace(/^['"`]|['"`]$/g, "") : key,
        keyIsLiteral: literal,
        valueNames: identifiersOf(rhs),
        line: n,
        text: text.trim(),
      });
    }
    const im = IF_RE.exec(text);
    if (im) {
      const body = text.slice(im[0].length);
      ifs.push({
        line: n,
        test: im[1],
        names: identifiersOf(im[1]),
        literals: literalsOf(im[1]),
        calls: calls.filter((c) => c.line === n),
        exits: /\b(return|throw|continue|break)\b/.test(body) || exitsNextLines(fn, n),
      });
    }
    const am = /^\s*(?:var|let|const)?\s*([A-Za-z_$][\w$]*)\s*=\s*([^=].*)$/.exec(text);
    if (am) assigns.push({ target: am[1], from: identifiersOf(am[2]), line: n });
  }
  // the declaration line carries the function's own name and parameters, which is not
  // a call; any other call on that same line still counts
  const own = calls.filter((c) => c.line === fn.line && c.recv === null && c.name === fn.name);
  const callsOut = calls.filter((c) => !own.includes(c));
  return { calls: callsOut, subWrites, ifs, assigns };
}

function exitsNextLines(fn, line) {
  const idx = fn.lines.findIndex((l) => l.n === line);
  if (idx < 0) return false;
  for (let i = idx + 1; i < Math.min(idx + 3, fn.lines.length); i++) {
    if (/^\s*(return|throw|continue|break)\b/.test(fn.lines[i].text)) return true;
    if (/^\s*[^\s}]/.test(fn.lines[i].text)) return false;
  }
  return false;
}

function splitArgs(s) {
  const out = [];
  let depth = 0;
  let cur = "";
  for (const ch of s) {
    if ("([{".includes(ch)) depth++;
    if (")]}".includes(ch)) depth--;
    if (ch === "," && depth === 0) { out.push(cur.trim()); cur = ""; continue; }
    cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

function isSignature(fn, line) {
  const l = (fn.lines || []).find((x) => x.n === line);
  if (!l) return false;
  return /^\s*(export\s+)?(async\s+)?function\s+[A-Za-z_$][\w$]*\s*\(|^\s*(static\s+)?(async\s+)?[A-Za-z_$][\w$]*\s*\([^)]*\)\s*\{/.test(l.text);
}

export function identifiersOf(text) {
  return [...new Set((String(text).match(/[A-Za-z_$][\w$]*/g) || []))];
}

export function literalsOf(text) {
  const out = [];
  for (const m of String(text).matchAll(/(['"`])((?:\\.|(?!\1).)*)\1/g)) out.push(m[2]);
  return out;
}

// ---- imports and exports -------------------------------------------------

const REQ_RE = /(?:const|let|var)\s+([A-Za-z_$][\w$]*|\{[^}]*\})\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)/g;
const IMPORT_RE = /import\s+([^;]+?)\s+from\s+['"]([^'"]+)['"]/g;
const EXPORT_DEFAULT_RE = /export\s+default\s+([A-Za-z_$][\w$]*)/g;
const EXPORT_FN_RE = /export\s+(?:async\s+)?function\s+([A-Za-z_$][\w$]*)/g;
const EXPORT_DECL_RE = /export\s+(?:const|let|var|class)\s+([A-Za-z_$][\w$]*)/g;
const EXPORT_NAMED_RE = /export\s*\{([^}]*)\}/g;
const MODULE_EXPORTS_RE = /module\.exports\s*=\s*([A-Za-z_$][\w$]*|\{[^}]*\})/g;
const EXPORTS_ASSIGN_RE = /(?:module\.)?exports\.([A-Za-z_$][\w$]*)\s*=/g;

export function parseJsModule(file, src) {
  const imports = [];
  for (const m of src.matchAll(REQ_RE)) {
    const local = m[1].trim();
    if (local.startsWith("{")) {
      for (const part of local.slice(1, -1).split(",")) {
        const [orig, alias] = part.split(":").map((s) => s.trim());
        if (orig) imports.push({ local: alias || orig, export: orig, spec: m[2] });
      }
    } else {
      imports.push({ local, export: null, spec: m[2] });
    }
  }
  for (const m of src.matchAll(IMPORT_RE)) {
    const clause = m[1].trim();
    const brace = /\{([^}]*)\}/.exec(clause);
    if (brace) {
      for (const part of brace[1].split(",")) {
        const [orig, alias] = part.split(":").map((s) => s.trim());
        if (orig) imports.push({ local: alias || orig, export: orig.replace(/^type\s+/, ""), spec: m[2] });
      }
    }
    const def = /^([A-Za-z_$][\w$]*)/.exec(clause);
    if (def && !clause.startsWith("{") && !clause.startsWith("*")) imports.push({ local: def[1], export: "default", spec: m[2] });
    const ns = /\*\s+as\s+([A-Za-z_$][\w$]*)/.exec(clause);
    if (ns) imports.push({ local: ns[1], export: null, spec: m[2] });
  }
  const exports = [];
  for (const m of src.matchAll(EXPORT_FN_RE)) exports.push({ name: m[1], local: m[1], line: lineAt(m.index) });
  for (const m of src.matchAll(EXPORT_DECL_RE)) exports.push({ name: m[1], local: m[1] });
  const lineAt = (i) => src.slice(0, i).split("\n").length;
  for (const m of src.matchAll(EXPORT_DEFAULT_RE)) exports.push({ name: "default", local: m[1], line: lineAt(m.index) });
  for (const m of src.matchAll(EXPORT_NAMED_RE)) {
    for (const part of m[1].split(",")) {
      const [local, alias] = part.split(/\s+as\s+/).map((s) => s.trim());
      if (local) exports.push({ name: (alias || local).trim(), local: local.trim() });
    }
  }
  for (const m of src.matchAll(MODULE_EXPORTS_RE)) {
    const v = m[1].trim();
    if (v.startsWith("{")) {
      for (const part of v.slice(1, -1).split(",")) {
        const [local, alias] = part.split(":").map((s) => s.trim());
        if (local) exports.push({ name: (alias || local).trim(), local: local.trim() });
      }
    } else {
      exports.push({ name: "default", local: v, line: lineAt(m.index) });
    }
  }
  for (const m of src.matchAll(EXPORTS_ASSIGN_RE)) exports.push({ name: m[1], local: m[1], line: lineAt(m.index) });
  return { imports, exports };
}

function resolvePySpec(fromFile, spec, files, level) {
  if (!spec) return null;
  const base = path.posix.dirname(fromFile);
  const dotted = spec.split(".");
  const cands = [];
  if (level > 0) {
    let dir = base;
    for (let i = 1; i < level; i++) dir = path.posix.dirname(dir);
    cands.push(path.posix.join(dir, ...dotted) + ".py", path.posix.join(dir, ...dotted, "__init__.py"));
  }
  for (let i = 0; i < dotted.length; i++) {
    cands.push(path.posix.join(...dotted.slice(i)) + ".py", path.posix.join(...dotted.slice(i), "__init__.py"));
  }
  for (const c of cands) if (files.has(c)) return c;
  return null;
}

function resolveSpec(fromFile, spec, files) {
  if (!spec || typeof spec !== "string" || !spec.startsWith(".")) return null;
  const dir = path.posix.dirname(fromFile);
  const base = path.posix.normalize(path.posix.join(dir, spec));
  const cands = [base, `${base}.js`, `${base}.cjs`, `${base}.mjs`, `${base}/index.js`, `${base}/index.cjs`];
  for (const c of cands) if (files.has(c)) return c;
  return null;
}

// ---- index ---------------------------------------------------------------

export function buildIndex({ treeDir, lang }) {
  const files = walkTree(treeDir, { lang });
  const fileSet = new Set(files);
  const index = { lang, treeDir, functions: [], modules: {}, files, entry: [] };

  if (lang === "python") {
    const script = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..", "tools", "pyast.py");
    const r = run("python3", [script, treeDir], { timeout: 180000 });
    if (r.code !== 0) return { ...index, error: (r.stderr || "python index failed").slice(0, 400) };
    let parsed;
    try { parsed = JSON.parse(r.stdout); } catch (e) { return { ...index, error: `python index returned invalid JSON: ${e.message}` }; }
    index.modules = parsed.modules || {};
    for (const fn of parsed.functions || []) {
      index.functions.push({
        id: `${fn.file}:${fn.line}:${fn.function}`,
        file: fn.file,
        name: fn.function,
        cls: fn.class,
        line: fn.line,
        end: fn.end,
        params: fn.params,
        calls: fn.calls.map((c) => ({ recv: c.recv || null, name: c.name, args: c.args || [], line: c.line })),
        subWrites: (fn.sub_writes || []).map((w) => ({
          base: w.base, basePath: w.base_path || w.base, key: w.key, keyIsLiteral: !!w.key_is_literal, line: w.line,
          valueNames: w.value_names || [],
          text: `${w.base}[${w.key_is_literal ? JSON.stringify(w.key) : w.key}] = ${(w.value_names || []).join(", ")}`,
        })),
        ifs: (fn.ifs || []).map((i) => ({
          line: i.line,
          test: i.test_text || (i.literals || []).join(" "),
          names: i.names || [],
          literals: i.literals || [],
          calls: i.calls || [],
          exits: !!i.exits,
        })),
        fstrings: (fn.fstrings || []).map((f) => ({ ...f, attrShape: !!f.attr_shape })),
        assigns: (fn.assigns || []).map((a) => ({ target: a.target, from: a.from, line: a.line })),
        body: "",
        lines: [],
      });
    }
    // attach source lines so guard/return checks work the same as for JavaScript
    const cache = new Map();
    for (const fn of index.functions) {
      if (!cache.has(fn.file)) {
        let text = "";
        try { text = fs.readFileSync(path.join(treeDir, fn.file), "utf8"); } catch { /* unreadable */ }
        cache.set(fn.file, text.split("\n"));
      }
      const lines = cache.get(fn.file);
      fn.lines = [];
      for (let n = fn.line; n <= Math.min(fn.end, lines.length); n++) fn.lines.push({ n, text: lines[n - 1] });
      fn.body = fn.lines.map((l) => l.text).join("\n");
    }
  } else {
    for (const rel of files) {
      let src;
      try { src = fs.readFileSync(path.join(treeDir, rel), "utf8"); } catch { continue; }
      const mod = parseJsModule(rel, src);
      index.modules[rel] = mod;
      const seen = new Map();
      for (const fn of jsFunctions(src)) {
        // one body can be found twice (function form and method form); keep the named one
        const key = `${fn.line}:${fn.end}`;
        const prev = seen.get(key);
        if (prev && (prev.name !== "<anonymous>" || fn.name === "<anonymous>")) continue;
        seen.set(key, fn);
        const st = jsStatements(fn);
        index.functions.push({
          id: `${rel}:${fn.line}:${fn.name}`,
          file: rel,
          name: fn.name,
          cls: null,
          line: fn.line,
          end: fn.end,
          params: fn.params,
          body: fn.body,
          lines: fn.lines,
          ...st,
        });
      }
    }
  }

  // a call recorded on a function's own signature line is the declaration, not a use
  const sigLines = new Map();
  for (const fn of index.functions) {
    if (!sigLines.has(fn.file)) sigLines.set(fn.file, new Set());
    sigLines.get(fn.file).add(fn.line);
  }
  for (const fn of index.functions) {
    const sig = sigLines.get(fn.file);
    if (!sig || !sig.size) continue;
    fn.calls = (fn.calls || []).filter((c) => !(c.line !== fn.line && sig.has(c.line) && c.recv === null && fn.file === fn.file && isSignature(fn, c.line)));
  }

  // entry points: package main, index.*, __init__.py
  if (lang === "python") {
    index.entry = files
      .filter((f) => !/^(setup|conftest|noxfile|tasks)\.py$/.test(f))
      .filter((f) => /(^|\/)__init__\.py$/.test(f) || /^[^/]+\.py$/.test(f))
      .slice(0, 12);
  } else {
    let main = null;
    try {
      const pkg = JSON.parse(fs.readFileSync(path.join(treeDir, "package.json"), "utf8"));
      main = typeof pkg.main === "string" ? pkg.main.replace(/^\.\//, "") : null;
    } catch { /* no package.json */ }
    const cands = [main, "index.js", "index.cjs", "index.mjs", "src/index.js", "lib/index.js"].filter(Boolean);
    index.entry = [...new Set(cands.filter((c) => fileSet.has(c)))];
  }

  // `module.exports = function name (...)` and `export default function (...)` capture the
  // keyword, not the name: tie that export to the function that starts on the same line.
  for (const [file, mod] of Object.entries(index.modules)) {
    for (const e of mod.exports || []) {
      if (e.local && e.local !== "function" && e.local !== "default") continue;
      const fn = index.functions.find((f) => f.file === file && f.line === e.line);
      if (fn) e.local = fn.name;
    }
  }

  // which functions are nested inside another function in the same file
  index.nestedIds = new Set();
  const byFile = new Map();
  for (const fn of index.functions) {
    if (!byFile.has(fn.file)) byFile.set(fn.file, []);
    byFile.get(fn.file).push(fn);
  }
  for (const [, fns] of byFile) {
    for (const fn of fns) {
      if (fns.some((o) => o.id !== fn.id && o.line <= fn.line && o.end >= fn.end && (o.end - o.line) > (fn.end - fn.line))) index.nestedIds.add(fn.id);
    }
  }

  // alias map: local name -> {file, export}
  index.aliases = {};
  for (const [file, mod] of Object.entries(index.modules)) {
    const map = {};
    for (const imp of mod.imports || []) {
      const target = lang === "python"
        ? resolvePySpec(file, imp.module, fileSet, imp.level || 0)
        : resolveSpec(file, imp.spec, fileSet);
      map[imp.local] = { file: target, export: imp.export || imp.name || null };
    }
    index.aliases[file] = map;
  }
  return index;
}

// ---- graph and reachability ---------------------------------------------

export function buildGraph(index) {
  const byFile = new Map();
  for (const fn of index.functions) {
    if (!byFile.has(fn.file)) byFile.set(fn.file, []);
    byFile.get(fn.file).push(fn);
  }
  const edges = new Map(index.functions.map((f) => [f.id, new Set()]));
  const resolve = (fromFn, name, recv) => {
    const sameFile = byFile.get(fromFn.file) || [];
    // a bare call to an imported binding: `var helper = require('./helper'); helper(x)`
    const bareAlias = index.aliases[fromFn.file]?.[name];
    if (!recv && bareAlias && bareAlias.file) {
      const mod = index.modules[bareAlias.file] || {};
      const local = (mod.exports || []).find((e) => e.name === (bareAlias.export || "default") || e.local === name);
      const fns = byFile.get(bareAlias.file) || [];
      const target =
        (local && fns.find((f) => f.name === local.local)) ||
        fns.find((f) => f.name === name) ||
        fns.find((f) => !index.nestedIds.has(f.id));
      if (target) return target;
    }
    if (recv) {
      const alias = index.aliases[fromFn.file]?.[recv];
      if (alias && alias.file) {
        const target = (byFile.get(alias.file) || []).find((f) => f.name === name);
        if (target) return target;
      }
      const method = sameFile.find((f) => f.name === name && f.cls && f.cls === fromFn.cls);
      if (method) return method;
    }
    const local = sameFile.find((f) => f.name === name && f.line <= fromFn.line && f.end >= fromFn.line && f.id !== fromFn.id);
    if (local) return local;
    return sameFile.find((f) => f.name === name) || null;
  };
  for (const fn of index.functions) {
    for (const call of fn.calls || []) {
      const target = resolve(fn, call.name, call.recv);
      if (target) edges.get(fn.id).add(target.id);
    }
  }
  return { edges, resolve };
}

export function reachable(index, graph) {
  const byId = new Map(index.functions.map((f) => [f.id, f]));
  const byFile = new Map();
  for (const fn of index.functions) {
    if (!byFile.has(fn.file)) byFile.set(fn.file, []);
    byFile.get(fn.file).push(fn);
  }
  const nested = (fn) =>
    (byFile.get(fn.file) || []).some((o) => o.id !== fn.id && o.line <= fn.line && o.end >= fn.end && (o.end - o.line) > (fn.end - fn.line));

  // Seeds: functions a caller can actually start from. An entry module's top-level
  // functions (or its named exports) are the public surface; a non-entry module
  // contributes the names it exports. Nested helpers are reached through calls only.
  const seeds = [];
  const entrySet = new Set(index.entry);
  const exportsOf = (file) => new Set(((index.modules[file] || {}).exports || []).map((e) => e.local).filter(Boolean));
  const namesIn = (file) => new Set(index.functions.filter((f) => f.file === file).map((f) => f.name));
  const entryExports = new Map();
  for (const file of entrySet) {
    const exported = exportsOf(file);
    const names = namesIn(file);
    const resolvable = [...exported].filter((n) => names.has(n));
    entryExports.set(file, resolvable.length ? new Set(resolvable) : null); // null = fall back to every top-level function
  }
  // names an entry module imports are part of its public surface too
  const importedInto = new Map();
  for (const file of entrySet) {
    for (const imp of (index.modules[file] || {}).imports || []) {
      const target = index.aliases[file]?.[imp.local]?.file;
      if (!target) continue;
      if (!importedInto.has(target)) importedInto.set(target, new Set());
      importedInto.get(target).add(imp.name || imp.local);
    }
  }
  for (const fn of index.functions) {
    if (nested(fn)) continue;
    if (entrySet.has(fn.file)) {
      const want = entryExports.get(fn.file);
      if (want === null || want.has(fn.name)) seeds.push(fn);
      continue;
    }
    if (exportsOf(fn.file).has(fn.name)) { seeds.push(fn); continue; }
    if (importedInto.get(fn.file)?.has(fn.name)) seeds.push(fn);
  }

  const seen = new Map();
  const queue = [];
  for (const fn of seeds) {
    if (seen.has(fn.id)) continue;
    seen.set(fn.id, [fn.id]);
    queue.push(fn.id);
  }
  while (queue.length) {
    const id = queue.shift();
    const p = seen.get(id);
    for (const next of graph.edges.get(id) || []) {
      if (seen.has(next)) continue;
      seen.set(next, [...p, next]);
      queue.push(next);
    }
  }
  const out = new Map();
  for (const [id, p] of seen) out.set(id, p.map((x) => byId.get(x)).filter(Boolean));
  return out;
}

// ---- taint inside one function ------------------------------------------

export function taintedNames(fn, { python = false } = {}) {
  const tainted = new Set(fn.params || []);
  if (python && fn.cls) tainted.add("self");
  let changed = true;
  while (changed) {
    changed = false;
    for (const a of fn.assigns || []) {
      if (tainted.has(a.target)) continue;
      if ((a.from || []).some((n) => tainted.has(n))) {
        tainted.add(a.target);
        changed = true;
      }
    }
  }
  return tainted;
}

// ---- guard matching ------------------------------------------------------

export function guardHolds(fn, pattern, sinkLine) {
  const g = pattern.guard;
  if (!g || g.kind === "none") return { held: false, how: null };
  const lines = fn.lines && fn.lines.length
    ? fn.lines.filter((l) => l.n < sinkLine)
    : [];
  const before = lines.map((l) => l.text);
  const anyLine = (re) => before.find((t) => re.test(t));

  if (g.kind === "literal-set") {
    const re = new RegExp(`\\b${escapeRe(g.var)}\\b\\s*(?:===|!==|==|!=)\\s*['"\`](${(g.literals || []).map(escapeRe).join("|")})['"\`]`);
    const hit = anyLine(re);
    if (hit) return { held: true, how: `literal comparison on ${g.var} before the sink` };
    const member = anyLine(new RegExp(`\\b${escapeRe(g.var)}\\b[^\\n]*(\\.includes\\(|\\.indexOf\\(|\\bin\\b)`));
    if (member && (g.literals || []).some((l) => member.includes(l))) return { held: true, how: `membership test on ${g.var}` };
    return { held: false, how: null };
  }
  if (g.kind === "helper-call") {
    for (const helper of g.helpers || []) {
      const hit = anyLine(new RegExp(`\\b${escapeRe(helper)}\\s*\\(`));
      if (hit) return { held: true, how: `helper ${helper}() called before the sink` };
    }
    return { held: false, how: null };
  }
  if (g.kind === "regex-test") {
    const vars = [g.var, ...(g.regexes || [])].filter(Boolean);
    for (const v of vars) {
      const hit = anyLine(new RegExp(`(\\.(search|match|test|fullmatch)\\s*\\([^)]*\\b${escapeRe(v)}\\b|\\b${escapeRe(v)}\\b[^\\n]*\\.(search|match|test)\\s*\\()`));
      if (hit) return { held: true, how: `regex check on ${v} before the sink` };
    }
    return { held: false, how: null };
  }
  if (g.kind === "prefix-check") {
    for (const p of g.prefixes || []) {
      const hit = anyLine(new RegExp(`(\\.startsWith|\\.startswith|\\.beginswith)\\s*\\(\\s*['"\`]${escapeRe(p)}`));
      if (hit) return { held: true, how: `prefix check for "${p}" before the sink` };
    }
    const varHit = anyLine(new RegExp(`\\b${escapeRe(g.var || "")}\\b[^\\n]*(startsWith|startswith|===|!==)`));
    if (varHit) return { held: true, how: `scheme comparison on ${g.var}` };
    return { held: false, how: null };
  }
  if (g.kind === "length-check") {
    const hit = anyLine(new RegExp(`(len\\(|length|\\.size)[^\\n]*\\b${escapeRe(g.var || "")}\\b|\\b${escapeRe(g.var || "")}\\b[^\\n]*(length|len\\()`));
    if (hit) return { held: true, how: `length check on ${g.var}` };
    return { held: false, how: null };
  }
  if (g.kind === "type-check") {
    const hit = anyLine(new RegExp(`(isinstance|typeof|instanceof)[^\\n]*\\b${escapeRe(g.var || "")}\\b|\\b${escapeRe(g.var || "")}\\b[^\\n]*(typeof|instanceof)`));
    if (hit) return { held: true, how: `type check on ${g.var}` };
    return { held: false, how: null };
  }
  if (g.kind === "safe-write") {
    const hit = anyLine(new RegExp(`(defineProperty|Object\\.defineProperty|setattr)\\s*\\(`));
    if (hit) return { held: true, how: "write goes through defineProperty/setattr" };
    return { held: false, how: null };
  }
  return { held: false, how: null };
}

const escapeRe = (s) => String(s || "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// ---- sink sites ----------------------------------------------------------

export function findSinkSites(index, graph, pattern, reach) {
  const sink = pattern.sink;
  if (!sink || sink.kind === "none") return { sites: [], notes: ["the fix has no sink shape this engine recognises"] };
  const sites = [];
  const notes = [];

  // Objects a function creates for itself cannot carry an injected key to the
  // caller, so a write into one is not a variant candidate.
  const localTargets = (fn) => {
    const out = new Set();
    for (const a of fn.assigns || []) {
      const line = (fn.lines || []).find((l) => l.n === a.line);
      if (line && /=\s*(\{\s*\}|\[\s*\]|Object\.create\(|new (Map|Set|WeakMap|WeakSet)|dict\(\)|set\(\))/.test(line.text)) out.add(a.target);
    }
    return out;
  };

  const push = (fn, site) => {
    const tainted = taintedNames(fn, { python: index.lang === "python" });
    const guard = guardHolds(fn, pattern, site.line);
    const path = reach.get(fn.id) || null;
    const locals = localTargets(fn);
    const localTarget = site.base ? locals.has(String(site.base).split(".")[0]) : false;
    if ((sink.kind === "computed-write" || sink.kind === "literal-key-write") && site.base) {
      const root = String(site.base).split(".")[0];
      const fromOutside = tainted.has(root);
      const returned = (fn.lines || []).some((l) => new RegExp(`return\\s+${escapeRe(root)}\\s*;?\\s*$`).test(l.text));
      if (!fromOutside && !returned) return;
      if (localTarget && !returned) return;
    }
    sites.push({
      file: fn.file,
      line: site.line,
      function: fn.name,
      class: fn.cls || null,
      kind: sink.kind,
      detail: site.text || `${site.base}[${site.key}]`,
      guarded: guard.held,
      guard_how: guard.how,
      tainted: site.keyIsLiteral
        ? (site.valueNames || site.args || []).some((n) => tainted.has(n)) || tainted.has("self")
        : site.key ? tainted.has(site.key) : site.args ? site.args.some((a) => tainted.has(a)) : false,
      target_tainted: site.base ? tainted.has(String(site.base).split(".")[0]) : null,
      local_target: localTarget,
      public: !index.nestedIds.has(fn.id),
      reachable: !!path,
      path: path ? path.map((f) => `${f.file}:${f.line}:${f.name}`) : [],
    });
  };

  for (const fn of index.functions) {
    if (sink.kind === "computed-write" || sink.kind === "literal-key-write") {
      for (const w of fn.subWrites || []) {
        if (sink.kind === "literal-key-write") {
          if (!w.keyIsLiteral) continue;
          const wantKey = typeof sink.keyLiteral === "string" ? sink.keyLiteral : sink.key;
          if (wantKey && w.key !== wantKey) continue;
        } else {
          if (w.keyIsLiteral) continue;
          if (sink.target && w.base !== sink.target && !w.base.endsWith(`.${sink.target}`)) {
            // a different object is still worth reporting, but only when it is a plain name
            if (!/^[A-Za-z_$][\w$]*$/.test(w.base)) continue;
          }
        }
        push(fn, { ...w });
      }
    } else if (sink.kind === "call-with-key") {
      for (const c of fn.calls || []) {
        if (c.name !== sink.call) continue;
        push(fn, { line: c.line, text: `${c.recv ? `${c.recv}.` : ""}${c.name}(${(c.args || []).join(", ")})`, args: c.args });
      }
    } else if (sink.kind === "fstring-attr") {
      for (const f of fn.fstrings || []) {
        if (f.attrShape === false && f.attr_shape === false) continue;
        if (sink.call && !(f.calls || []).some((c) => c.name === sink.call)) continue;
        if (sink.key && !(f.names || []).includes(sink.key)) continue;
        push(fn, { line: f.line, text: `f-string with ${(f.calls || []).map((c) => `${c.name}()`).join(", ")}`, key: sink.key || null });
      }
    } else if (sink.kind === "regex-use") {
      const unsafe = sink.unsafe_object;
      for (const { n, text } of fn.lines || []) {
        const m = new RegExp(`\\b([A-Za-z_$][\\w$]*)\\s*\\[`).exec(text);
        if (!m) continue;
        const local = m[1];
        const binding = index.aliases?.[fn.file]?.[local];
        const isUnsafe = binding
          ? binding.export === unsafe || (binding.file === sink.module_file && binding.export === unsafe)
          : local === unsafe && fn.file !== sink.module_file;
        if (!isUnsafe) continue;
        push(fn, { line: n, text: text.trim(), key: null, args: null });
      }
    }
  }
  if (sink.kind === "regex-use") {
    const users = [];
    for (const [file, map] of Object.entries(index.aliases || {})) {
      for (const [local, bind] of Object.entries(map)) {
        if (bind && bind.export === sink.unsafe_object) users.push(`${file} (as ${local})`);
      }
    }
    notes.push(
      users.length
        ? `${users.length} module(s) import the unsanitised "${sink.unsafe_object}": ${users.slice(0, 6).join(", ")}`
        : `no module imports the unsanitised "${sink.unsafe_object}"`
    );
  }
  if (!sites.length) notes.push("no site in the tree matches the sink shape");
  return { sites, notes };
}
