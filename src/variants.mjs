// Variant analysis: after a fix, look for the same sink in code the fix did not touch.
//
// Two engines:
//   builtin  - function-scoped sink/guard matching. Python goes through a real AST
//              (tools/pyast.py); JavaScript through a brace-matching scope scanner.
//   semgrep  - optional. When a semgrep binary is installed, a rule is generated from
//              the diff (sink metavariables, guard exclusions) and run over the tree.
//
// A candidate means: this function reaches the same sink the fix had to guard, and
// none of the identifiers the fix introduced are present in it. It is a place to
// read, not a proof.
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { run } from "./util.mjs";
import { isTestPath } from "./diff.mjs";

const NOISE = new Set([
  "if", "for", "while", "return", "function", "var", "let", "const", "new", "typeof",
  "catch", "switch", "require", "module", "exports", "self", "this", "super", "print",
  "len", "str", "int", "dict", "list", "set", "isinstance", "range", "None", "True", "False",
  "and", "or", "not", "in", "is", "def", "class", "import", "from", "as", "with", "try",
  "except", "raise", "assert", "lambda", "yield", "await", "async", "else", "elif",
]);

const IDENT = /[A-Za-z_$][\w$]*/g;

// Method and function names too common to be evidence of anything. Without this,
// a fix in one filter makes every function that calls join() a "variant".
const COMMON = new Set([
  "join", "format", "get", "set", "add", "append", "extend", "insert", "pop", "remove",
  "update", "keys", "values", "items", "split", "replace", "replaceAll", "strip", "trim",
  "lower", "upper", "encode", "decode", "startswith", "endswith", "find", "index",
  "read", "write", "open", "close", "flush", "load", "loads", "dumps", "dump", "copy",
  "sort", "sorted", "filter", "map", "reduce", "forEach", "concat", "slice", "splice",
  "push", "shift", "unshift", "toString", "valueOf", "hasOwnProperty", "stringify",
  "parse", "test", "match", "search", "exec", "apply", "call", "bind", "then", "catch",
  "render", "compile", "generate", "resolve", "normalize", "validate", "check", "run",
]);

function identifiers(text) {
  return new Set((text.match(IDENT) || []).filter((t) => !NOISE.has(t) && t.length > 2));
}

// A line with no code punctuation and no call is prose (docstring, comment, changelog)
// and must not contribute sink or guard names.
const isProse = (t) => /^\s*(#|\/\/|\*|"""|\'\'\'|<!--)/.test(t) || !/[=(){}[\];]/.test(t);

export function buildPattern(diff) {
  const removed = diff.files
    .filter((f) => !isTestPath(f.path) && !f.binary)
    .flatMap((f) => f.removed.map((l) => l.text))
    .filter((t) => !isProse(t));
  const added = diff.files
    .filter((f) => !isTestPath(f.path) && !f.binary)
    .flatMap((f) => f.added.map((l) => l.text))
    .filter((t) => !isProse(t));

  const removedText = removed.join("\n");
  const addedText = added.join("\n");

  const sinks = new Set();
  for (const m of removedText.matchAll(/([A-Za-z_$][\w$]*)\s*\(/g)) if (!NOISE.has(m[1])) sinks.add(m[1]);
  for (const m of removedText.matchAll(/\.([A-Za-z_$][\w$]*)/g)) if (!NOISE.has(m[1])) sinks.add(m[1]);
  for (const literal of ["__proto__", "constructor.prototype", "prototype"]) {
    if (removedText.includes(literal)) sinks.add(literal);
  }
  // Identifiers present on both sides of the patch are the API the fix kept using,
  // which is usually the sink the guard now protects. The frequency filter below
  // throws out the ones that are too common to mean anything.
  const addedNow = identifiers(addedText);
  for (const id of identifiers(removedText)) if (addedNow.has(id)) sinks.add(id);

  const addedIds = identifiers(addedText);
  const removedIds = identifiers(removedText);
  const guards = [...addedIds].filter((id) => !removedIds.has(id)).slice(0, 12);
  for (const m of addedText.matchAll(/([A-Za-z_$][\w$]*)\s*\(/g)) {
    if (!NOISE.has(m[1]) && !guards.includes(m[1])) guards.push(m[1]);
  }

  return {
    sinks: [...sinks].slice(0, 10),
    guards: [...new Set(guards)].slice(0, 14),
    patched_files: diff.files.map((f) => f.path),
  };
}

export function pythonIndex(treeDir) {
  const script = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..", "tools", "pyast.py");
  const r = run("python3", [script, treeDir], { timeout: 120000 });
  if (r.code !== 0) return { error: (r.stderr || "python index failed").slice(0, 300), functions: [] };
  try {
    return { error: null, functions: JSON.parse(r.stdout) };
  } catch (e) {
    return { error: `python index returned invalid JSON: ${e.message}`, functions: [] };
  }
}

// Function-scope scanner for JavaScript: finds function bodies by brace depth.
export function jsFunctions(treeDir, maxFiles = 3000, maxBytes = 400_000) {
  const out = [];
  const files = [];
  walk(treeDir, files, maxFiles);
  for (const file of files) {
    const rel = path.relative(treeDir, file).split(path.sep).join("/");
    if (!/\.(c|m)?js$/.test(rel) || isTestPath(rel)) continue;
    let text;
    try {
      const st = fs.statSync(file);
      if (st.size > maxBytes) continue;
      text = fs.readFileSync(file, "utf8");
    } catch { continue; }
    const lines = text.split("\n");
    let depth = 0;
    let current = null;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const opens = (line.match(/{/g) || []).length;
      const closes = (line.match(/}/g) || []).length;
      if (!current) {
        const m = /(?:function\s+([A-Za-z_$][\w$]*)|([A-Za-z_$][\w$]*)\s*[:=]\s*(?:async\s*)?(?:function|\())|(?:^\s*(?:static\s+)?([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*{)/.exec(line);
        if (m && opens > closes) {
          current = { file: rel, function: m[1] || m[2] || m[3] || "<anonymous>", line: i + 1, start: depth, body: [] };
        }
      }
      if (current) {
        current.body.push(line);
        depth += opens - closes;
        if (depth <= current.start) {
          out.push({ ...current, body: current.body.join("\n") });
          current = null;
        }
      } else {
        depth += opens - closes;
      }
    }
    if (current) out.push({ ...current, body: current.body.join("\n") });
  }
  return out;
}

export function findVariants({ treeDir, diff, lang, limit = 12 }) {
  const pattern = buildPattern(diff);
  const patched = new Set(pattern.patched_files);
  const candidates = [];
  let engineError = null;

  const fns = lang === "python" ? pythonIndex(treeDir).functions : jsFunctions(treeDir);
  if (lang === "python") engineError = pythonIndex(treeDir).error;

  // Frequency filter: a sink that appears in a large share of the project's
  // functions cannot distinguish anything, so it is not used as evidence.
  const freq = new Map();
  for (const fn of fns) {
    const hay = lang === "python" ? [...fn.calls, ...fn.attrs, ...fn.names].join(" ") : fn.body;
    for (const s of pattern.sinks) if (hay.includes(s)) freq.set(s, (freq.get(s) || 0) + 1);
  }
  const cap = Math.max(6, Math.floor(fns.length * 0.02));
  const dropped = pattern.sinks.filter((s) => COMMON.has(s) || (freq.get(s) || 0) > cap);
  pattern.sinks = pattern.sinks.filter((s) => !dropped.includes(s));
  pattern.dropped_sinks = dropped;
  pattern.functions_scanned = fns.length;

  if (lang === "python") {
    for (const fn of fns) {
      if (isTestPath(fn.file)) continue;
      const pool = new Set([...fn.calls, ...fn.attrs, ...fn.names]);
      const hit = pattern.sinks.find((s) => pool.has(s));
      if (!hit) continue;
      if (pattern.guards.some((g) => pool.has(g))) continue;
      candidates.push({
        engine: "ast",
        file: fn.file,
        line: fn.line,
        function: fn.function,
        sink: hit,
        missing_guard: true,
        in_patched_file: patched.has(fn.file),
      });
    }
  } else {
    for (const fn of fns) {
      const hit = pattern.sinks.find((s) => fn.body.includes(s));
      if (!hit) continue;
      if (pattern.guards.some((g) => fn.body.includes(g))) continue;
      candidates.push({
        engine: "scope-scan",
        file: fn.file,
        line: fn.line,
        function: fn.function,
        sink: hit,
        missing_guard: true,
        in_patched_file: patched.has(fn.file),
      });
    }
  }

  const ranked = candidates
    .sort((a, b) => Number(b.in_patched_file) - Number(a.in_patched_file) || a.file.localeCompare(b.file))
    .slice(0, limit);
  return { pattern, candidates: ranked, total: candidates.length, engine_error: engineError };
}

// Optional Semgrep pass. Generates a rule from the diff's sinks and guards and runs it
// over the checked-out tree. Returns null when no semgrep binary is available.
export function semgrepVariants({ treeDir, diff, lang, timeoutMs = 90000 }) {
  const bin = findSemgrep();
  if (!bin) return { available: false };
  const pattern = buildPattern(diff);
  if (!pattern.sinks.length) return { available: true, ran: false, reason: "no sink extracted from the diff" };
  const ruleFile = path.join(treeDir, ".athar-semgrep.yml");
  const languages = lang === "python" ? "[python]" : "[javascript]";
  const sinkRegex = pattern.sinks
    .filter((s) => /^[A-Za-z_$][\w$]*$/.test(s))
    .map((s) => s.replace(/[$]/g, "\\$"))
    .join("|");
  if (!sinkRegex) return { available: true, ran: false, reason: "no plain identifier sinks to build a rule from" };
  const yaml = `rules:
  - id: athar-variant
    languages: ${languages}
    severity: WARNING
    message: athar variant candidate - sink from a fixed CVE still present
    patterns:
      - pattern: $OBJ.$SINK(...)
      - metavariable-regex:
          metavariable: $SINK
          regex: ^(${sinkRegex})$
`;
  fs.writeFileSync(ruleFile, yaml);
  const r = spawnSync(bin.cmd, [...bin.args, "--json", "--quiet", "--config", ruleFile, treeDir], {
    encoding: "utf8",
    timeout: timeoutMs,
    maxBuffer: 64 * 1024 * 1024,
  });
  try { fs.unlinkSync(ruleFile); } catch { /* ignore */ }
  if (r.status !== 0 && !r.stdout) {
    return { available: true, ran: false, reason: `semgrep exited ${r.status}: ${(r.stderr || "").slice(0, 300)}` };
  }
  let parsed = null;
  try { parsed = JSON.parse(r.stdout); } catch { return { available: true, ran: false, reason: "semgrep produced no parsable JSON" }; }
  const findings = (parsed.results || []).map((f) => ({
    engine: "semgrep",
    file: path.relative(treeDir, f.path).split(path.sep).join("/"),
    line: f.start ? f.start.line : null,
    function: null,
    sink: (f.extra && f.extra.metavars && f.extra.metavars.$SINK && f.extra.metavars.$SINK.abstract_content) || null,
  }));
  return { available: true, ran: true, findings, rule: yaml };
}

export function findSemgrep() {
  const candidates = [
    { cmd: "semgrep", args: [] },
    { cmd: path.join(process.env.HOME || "/root", ".local", "bin", "semgrep"), args: [] },
    { cmd: "python3", args: ["-m", "semgrep"] },
  ];
  for (const c of candidates) {
    const r = spawnSync(c.cmd, [...c.args, "--version"], { encoding: "utf8", timeout: 20000 });
    if (r.status === 0) return c;
  }
  return null;
}

function walk(root, out, maxFiles) {
  const stack = [root];
  while (stack.length && out.length < maxFiles) {
    const dir = stack.pop();
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const e of entries) {
      if (out.length >= maxFiles) return;
      if (e.name.startsWith(".") && e.name !== ".github") continue;
      if (["node_modules", "dist", "build", "coverage", "vendor"].includes(e.name)) continue;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) stack.push(full);
      else if (e.isFile()) out.push(full);
    }
  }
}
