// Variant analysis: after a fix, look for the same flaw in code the fix did not touch.
//
// The unit of analysis is the *fix*, not a list of tokens. From the patch this
// module extracts two things:
//
//   guard  what the fix now requires to be true before the dangerous operation runs
//          (a literal comparison, a helper call, a regex test, a prefix check, a
//          length or type check, or a safer write primitive)
//   sink   the operation the guard protects (a computed write, a write to a
//          literal key, a call that receives the guarded value, an f-string that
//          interpolates it, or a use of an unsanitised regex object)
//
// A candidate is then a *sink site* in the fixed tree where the equivalent guard is
// absent. Two kinds are reported separately:
//
//   sibling    another function performs the same operation without the guard
//   duplicate  another function is a near-copy of the patched function and lacks
//              the guard (this is what catches a fix that landed in one build
//              artifact and not the other)
//
// Reachability and taint come from src/dataflow.mjs, which is what turns "looks
// similar" into "a value from the public API can reach this sink".
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { identifiersOf, literalsOf, buildIndex, buildGraph, reachable, findSinkSites, guardHolds as guardHoldsImpl } from "./dataflow.mjs";
import { isTestPath } from "./diff.mjs";

const DOC_FILE = /\.(md|rst|txt|json|ya?ml|toml|lock)$/i;
const BUILTIN = new Set([
  "if", "for", "while", "return", "function", "var", "let", "const", "new", "typeof",
  "catch", "switch", "require", "module", "exports", "self", "this", "super", "print",
  "len", "str", "int", "dict", "list", "set", "isinstance", "range", "None", "True", "False",
  "and", "or", "not", "in", "is", "def", "class", "import", "from", "as", "with", "try",
  "except", "raise", "assert", "lambda", "yield", "await", "async", "else", "elif", "throw",
]);

const sourceFiles = (diff) =>
  diff.files.filter((f) => !isTestPath(f.path) && !f.binary && !DOC_FILE.test(f.path));

const lineOf = (text, n) => ({ line: n, text });

function addedLines(diff) {
  return sourceFiles(diff).flatMap((f) => f.added.map((l) => ({ file: f.path, ...lineOf(l.text, l.line) })));
}

function removedLines(diff) {
  return sourceFiles(diff).flatMap((f) => f.removed.map((l) => ({ file: f.path, ...lineOf(l.text, l.line) })));
}

// ---- guard extraction ----------------------------------------------------

const IF_JS = /^\s*(?:\}\s*)?(?:else\s+)?if\s*\((.+)\)\s*(.*)$/;
const IF_PY = /^\s*(?:el)?if\s+(.+?)\s*:\s*$/;

// Both languages' conditional syntax: `if (test) {` and `if test:`.
function ifTest(text) {
  const js = IF_JS.exec(text);
  if (js) return js[1];
  const py = IF_PY.exec(text);
  if (py) return py[1];
  return null;
}

export function classifyGuard(test, addedText) {
  const ids = identifiersOf(test).filter((t) => !BUILTIN.has(t));
  const literals = literalsOf(test);

  const regexCall = /([A-Za-z_$][\w$]*)\s*\.\s*(search|match|test|fullmatch)\s*\(([^)]*)\)/.exec(test);
  if (regexCall) {
    const arg = identifiersOf(regexCall[3])[0];
    return { kind: "regex-test", var: arg || null, regexes: [regexCall[1]], literals, ids };
  }
  const prefix = /([A-Za-z_$][\w$]*)\s*\.\s*(startswith|startsWith|beginswith)\s*\(\s*(['"`])([^'"`]*)/.exec(test);
  if (prefix) {
    return { kind: "prefix-check", var: prefix[1], prefixes: [prefix[4], ...literals], literals, ids };
  }
  if (/\b(isinstance|typeof|instanceof)\b/.test(test)) {
    return { kind: "type-check", var: ids[0] || null, literals, ids };
  }
  if (/\b(len|length)\b/.test(test)) {
    return { kind: "length-check", var: ids[0] || null, literals, ids };
  }
  if (/(===|!==|==|!=)/.test(test) && literals.length) {
    return { kind: "literal-set", var: ids[0] || null, literals, ids };
  }
  // a guard that calls something this patch introduced
  const call = /([A-Za-z_$][\w$]*)\s*\(/.exec(test);
  if (call) {
    return { kind: "helper-call", var: ids[ids.length - 1] || ids[0] || null, helpers: [call[1]], literals, ids };
  }
  return { kind: "none", var: ids[0] || null, literals, ids };
}

// ---- pattern -------------------------------------------------------------

export function buildPattern({ diff, index, vulnIndex = null, vulnClass = null }) {
  const added = addedLines(diff);
  const removed = removedLines(diff);
  const patchedFiles = sourceFiles(diff).map((f) => f.path);
  const addedText = added.map((l) => l.text).join("\n");

  // functions that received an added line
  const patchedFunctions = [];
  if (index) {
    for (const a of added) {
      // the innermost function that contains the added line, not the IIFE around it
      const owners = index.functions
        .filter((fn) => fn.file === a.file && a.line >= fn.line && a.line <= fn.end)
        .sort((x, y) => (x.end - x.line) - (y.end - y.line));
      const fn = owners[0];
      if (!fn) continue;
      const key = `${fn.file}:${fn.line}:${fn.name}`;
      if (!patchedFunctions.some((p) => p.id === key)) {
        patchedFunctions.push({ id: key, file: fn.file, name: fn.name, line: fn.line, end: fn.end });
      }
    }
  }

  // The guard: among the added conditionals, the one that most looks like a guard on
  // the dangerous value - a specific test (regex, prefix, literal, helper) beats a
  // generic type check, an exit in the branch helps, and so does testing a variable
  // the patch also touches.
  const SPECIFIC = new Set(["regex-test", "prefix-check", "literal-set", "helper-call"]);
  let guard = { kind: "none", var: null, literals: [], ids: [], helpers: [], regexes: [], prefixes: [] };
  const guardLines = [];
  const scored = [];
  for (const a of added) {
    const test = ifTest(a.text);
    if (!test) continue;
    const g = classifyGuard(test, addedText);
    if (g.kind === "none") continue;
    guardLines.push(a);
    let score = SPECIFIC.has(g.kind) ? 3 : 1;
    const next = (index ? index.functions : []).length ? null : null;
    void next;
    if (/\b(return|throw|raise|continue|break)\b/.test(a.text)) score += 1;
    if (a.text.trim().endsWith(":") && /\braise\b/.test(a.text)) score += 1;
    scored.push({ score, g, a });
  }
  // a raise/return on the following added line means the guard exits
  for (const s of scored) {
    const idx = added.findIndex((x) => x.file === s.a.file && x.line === s.a.line);
    const follow = added[idx + 1];
    if (follow && follow.file === s.a.file && /^\s*(raise|throw|return|continue|break)\b/.test(follow.text)) s.score += 1;
  }
  scored.sort((x, y) => y.score - x.score || x.a.line - y.a.line);
  if (scored.length) {
    const best = scored[0];
    guard = { ...best.g, file: best.a.file, line: best.a.line, text: best.a.text.trim() };
    for (const s of scored.slice(1)) {
      guard.helpers = [...new Set([...(guard.helpers || []), ...(s.g.helpers || [])])];
      guard.literals = [...new Set([...(guard.literals || []), ...(s.g.literals || [])])];
    }
  }

  // a fix that replaces a write with a safer primitive (defineProperty / setattr)
  let safeWrite = null;
  const removedWrites = removed.filter((r) => /^\s*[A-Za-z_$][\w$.]*\[[^\]]+\]\s*=(?!=)/.test(r.text));
  if (/(Object\s*\.\s*)?defineProperty\s*\(|setattr\s*\(/.test(addedText) && removedWrites.length) {
    const first = added.find((a) => /(Object\s*\.\s*)?defineProperty\s*\(|setattr\s*\(/.test(a.text));
    safeWrite = { kind: "safe-write", file: first.file, line: first.line, text: first.text.trim() };
    guard = { ...safeWrite, var: null, literals: [], ids: [], helpers: [], regexes: [], prefixes: [] };
  }

  // a fix that stores a sanitised copy next to the original value
  let substitution = null;
  const addedRe = added.find((a) => /new\s+RegExp\s*\(|re\s*\.\s*compile\s*\(/.test(a.text));
  const removedRe = removed.find((a) => /new\s+RegExp\s*\(|re\s*\.\s*compile\s*\(/.test(a.text));
  if (addedRe && removedRe) {
    const aName = /^\s*([A-Za-z_$][\w$]*)\s*\[/.exec(addedRe.text);
    const rName = /^\s*([A-Za-z_$][\w$]*)\s*\[/.exec(removedRe.text);
    if (aName && rName && aName[1] !== rName[1]) {
      substitution = {
        kind: "value-substitution",
        safe_object: aName[1],
        unsafe_object: rName[1],
        module_file: addedRe.file,
        file: addedRe.file,
        line: addedRe.line,
      };
    }
  }

  // A sanitised twin: an added line stores a derived value under a new name beside the
  // original assignment that is still there. The unsafe object is the one the fix did
  // not replace at every use site.
  if (!substitution && index) {
    for (const a of added) {
      const m = /^\s*([A-Za-z_$][\w$]*)\s*\[[^\]]*\]\s*=\s*(?:new\s+RegExp|re\s*\.\s*compile)\s*\(/.exec(a.text);
      if (!m) continue;
      const owner = index.functions.find((fn) => fn.file === a.file && a.line >= fn.line && a.line <= fn.end);
      if (!owner) continue;
      for (const l of owner.lines || []) {
        const o = /^\s*([A-Za-z_$][\w$]*)\s*\[[^\]]*\]\s*=\s*(?:new\s+RegExp|re\s*\.\s*compile)\s*\(/.exec(l.text);
        if (!o || o[1] === m[1]) continue;
        substitution = {
          kind: "value-substitution",
          safe_object: m[1],
          unsafe_object: o[1],
          module_file: a.file,
          file: a.file,
          line: l.n,
        };
        break;
      }
      if (substitution) break;
    }
  }

  // the sink: score every candidate line in the patched function against the guard
  const addedCallNames = new Set(
    added.flatMap((a) => [...a.text.matchAll(/([A-Za-z_$][\w$]*)\s*\(/g)].map((m) => m[1]))
  );
  const sink = findSink({ index, patchedFunctions, guard, removed, vulnClass, vulnIndex, guardLinesGlobal: guardLines, addedCallNames });

  let finalSink = sink;
  if (finalSink.kind === "none" && substitution) {
    finalSink = {
      kind: "regex-use",
      unsafe_object: substitution.unsafe_object,
      safe_object: substitution.safe_object,
      module_file: substitution.module_file,
      line: substitution.line,
      text: `${substitution.unsafe_object}[...] still exported beside ${substitution.safe_object}[...]`,
    };
  }

  return {
    guard,
    sink: finalSink,
    substitution,
    patched_files: patchedFiles,
    patched_functions: patchedFunctions,
    guard_lines: guardLines.map((g) => `${g.file}:${g.line}`),
    added_files: [...new Set(added.map((a) => a.file))],
    recognised: finalSink.kind !== "none" || guard.kind !== "none",
  };
}

function findSink({ index, patchedFunctions, guard, removed, vulnClass, vulnIndex, guardLinesGlobal = [], addedCallNames = new Set() }) {
  if (!index) return { kind: "none" };
  const fns = index.functions.filter((f) => patchedFunctions.some((p) => p.id === f.id));
  const guardIds = new Set(guard.ids || []);
  const candidates = [];

  const guardLines = new Set((guardLinesGlobal || []).map((g) => `${g.file}:${g.line}`));
  const WRITER = /^(assign|set|put|define|write|add|store|save|insert|update|merge|extend|fill)/i;
  for (const fn of fns) {
    for (const w of fn.subWrites || []) {
      if (guardLines.has(`${fn.file}:${w.line}`)) continue;
      let score = 0;
      if (!w.keyIsLiteral && guard.var && w.key === guard.var) score = 10;
      else if (w.keyIsLiteral && guardIds.size && identifiersOf(w.text).some((i) => guardIds.has(i))) score = 7;
      if (score) candidates.push({ score, kind: w.keyIsLiteral ? "literal-key-write" : "computed-write", file: fn.file, line: w.line, target: w.base, key: w.key, keyLiteral: w.keyIsLiteral, text: w.text, fn });
    }
    for (const c of fn.calls || []) {
      if (!guard.var) continue;
      if (guardLines.has(`${fn.file}:${c.line}`)) continue;
      if (!(c.args || []).includes(guard.var)) continue;
      if (!WRITER.test(c.name) && !addedCallNames.has(c.name)) continue;
      candidates.push({ score: 8, kind: "call-with-key", file: fn.file, line: c.line, call: c.name, target: c.args[0], key: guard.var, text: `${c.recv ? `${c.recv}.` : ""}${c.name}(${(c.args || []).join(", ")})`, fn });
    }
    for (const f of fn.fstrings || []) {
      if (!guard.var) continue;
      if (guardLines.has(`${fn.file}:${f.line}`)) continue;
      if (!(f.names || []).includes(guard.var)) continue;
      const call = (f.calls || []).map((c) => c.name)[0] || null;
      candidates.push({ score: 8, kind: "fstring-attr", file: fn.file, line: f.line, call, key: guard.var, text: `f-string interpolating ${guard.var}`, fn });
    }
  }

  // a write the fix deleted and replaced: take its shape from the vulnerable side
  if (!candidates.length) {
    for (const r of removed) {
      const m = /^\s*([A-Za-z_$][\w$.]*)\[([^\]]+)\]\s*=(?!=)/.exec(r.text);
      if (!m) continue;
      const key = m[2].trim();
      const literal = /^['"`]/.test(key);
      candidates.push({
        score: 5,
        kind: literal ? "literal-key-write" : "computed-write",
        file: r.file,
        line: r.line,
        target: m[1],
        key: literal ? key.replace(/^['"`]|['"`]$/g, "") : key,
        keyLiteral: literal,
        text: r.text.trim(),
        fn: null,
        from_removed: true,
      });
      break;
    }
  }

  // last resort for a fix whose whole point is a regex: the unsafe object it stopped using
  if (!candidates.length && vulnIndex) {
    const unsafe = (vulnIndex.functions || []).find(() => false);
    void unsafe;
  }

  if (!candidates.length) return { kind: "none" };
  candidates.sort((a, b) => b.score - a.score || a.line - b.line);
  const best = candidates[0];
  const { score, fn, ...rest } = best;
  return { ...rest, score };
}

// ---- duplicate detection -------------------------------------------------

const stripComments = (text) =>
  text.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/(^|\s)\/\/[^\n]*/g, " ").replace(/^\s*#.*$/gm, " ");

function shingles(text, k = 3) {
  const toks = (stripComments(text).match(/[A-Za-z_$][\w$]*|[^\s\w]/g) || []).filter(Boolean);
  const out = new Set();
  for (let i = 0; i + k <= toks.length; i++) out.add(toks.slice(i, i + k).join(" "));
  return { set: out, size: toks.length };
}

function jaccard(a, b) {
  let inter = 0;
  const [small, big] = a.set.size <= b.set.size ? [a, b] : [b, a];
  for (const s of small.set) if (big.set.has(s)) inter++;
  return inter / (a.set.size + b.set.size - inter || 1);
}

export function findDuplicates({ index, pattern, threshold = 0.8 }) {
  const out = [];
  const patchedIds = new Set(pattern.patched_functions.map((p) => p.id));
  const patched = index.functions.filter((f) => patchedIds.has(f.id) && f.body);
  if (!patched.length) return out;
  const pool = index.functions
    .filter((f) => f.body && f.body.length > 120 && !patchedIds.has(f.id) && f.end - f.line < 4000)
    .map((f) => ({ fn: f, sh: shingles(f.body) }));
  for (const src of patched) {
    if (src.end - src.line > 4000) continue;
    const a = shingles(src.body);
    for (const { fn: cand, sh: b } of pool) {
      if (cand.file === src.file && Math.abs(cand.line - src.line) < 3) continue;
      if (Math.abs(a.size - b.size) > Math.max(20, a.size * 0.35)) continue;
      const sim = jaccard(a, b);
      if (sim < threshold) continue;
      out.push({
        kind: "duplicate",
        file: cand.file,
        line: cand.line,
        function: cand.name,
        of: `${src.file}:${src.line}:${src.name}`,
        similarity: Math.round(sim * 1000) / 1000,
        id: cand.id,
      });
    }
  }
  return out.sort((x, y) => y.similarity - x.similarity);
}

// ---- the pass ------------------------------------------------------------

export function findVariants({ treeDir, diff, lang, vulnClass = null, limit = 20, index = null }) {
  const idx = index || buildIndex({ treeDir, lang });
  if (idx.error) return { pattern: null, candidates: [], total: 0, notes: [idx.error], engines: [] };
  const pattern = buildPattern({ diff, index: idx, vulnClass });
  const graph = buildGraph(idx);
  const reach = reachable(idx, graph);

  const notes = [];
  const seenNotes = new Set();
  const candidates = [];
  let sites = { sites: [], notes: [] };
  if (pattern.sink.kind !== "none") {
    sites = findSinkSites(idx, graph, pattern, reach);
    for (const s of sites.sites) {
      const isPatchedFunction = pattern.patched_functions.some((p) => p.file === s.file && s.line >= p.line && s.line <= p.end);
      if (s.guarded) {
        const note = isPatchedFunction ? `${s.file}:${s.line} is the fixed site, guarded (${s.guard_how})` : null;
        if (note && !seenNotes.has(note)) { seenNotes.add(note); notes.push(note); }
        continue;
      }
      candidates.push({ ...s, kind: "sibling" });
    }
  }

  const dups = findDuplicates({ index: idx, pattern });
  for (const d of dups) {
    const fn = idx.functions.find((f) => f.id === d.id);
    const guard = fn ? guardHoldsFor(fn, pattern) : { held: false, how: null };
    if (guard.held) {
      const note = `${d.file}:${d.line} ${d.function}() is a near-copy of the patched function but carries the guard (${guard.how})`;
      if (!seenNotes.has(note)) { seenNotes.add(note); notes.push(note); }
      continue;
    }
    candidates.push({
      kind: "duplicate",
      file: d.file,
      line: d.line,
      function: d.function,
      class: fn?.cls || null,
      similarity: d.similarity,
      of: d.of,
      detail: `near-copy of ${d.of} (${Math.round(d.similarity * 100)}% similar), guard absent`,
      guarded: false,
      tainted: fn ? fn.params.length > 0 : false,
      reachable: !!reach.get(d.id),
      public: !idx.nestedIds.has(d.id),
      path: (reach.get(d.id) || []).map((f) => `${f.file}:${f.line}:${f.name}`),
      id: d.id,
    });
  }

  // a function already reported as a stale copy does not also need its inner writes listed
  const dupFns = new Set(candidates.filter((c) => c.kind === "duplicate").map((c) => `${c.file}:${c.function}`));
  const withoutDupSites = candidates.filter((c) => c.kind === "duplicate" || !dupFns.has(`${c.file}:${c.function}`));

  // one row per site: the same body can be reached by more than one path
  const bySite = new Map();
  for (const c of withoutDupSites) {
    const key = `${c.file}:${c.line}`;
    const prev = bySite.get(key);
    if (!prev || (c.kind === "duplicate" && prev.kind !== "duplicate")) bySite.set(key, c);
  }
  const unique = [...bySite.values()];

  // rank: duplicates with a public path first, then reachable siblings, then the rest
  const ranked = unique
    .map((c) => ({ ...c, rank: (c.kind === "duplicate" ? 4 : 0) + (c.reachable || c.public ? 2 : 0) + (c.tainted ? 1 : 0) }))
    .sort((a, b) => b.rank - a.rank || a.file.localeCompare(b.file) || a.line - b.line)
    .slice(0, limit);

  return {
    pattern,
    candidates: ranked,
    total: unique.length,
    notes: [...notes, ...sites.notes].slice(0, 12),
    engines: [lang === "python" ? "python-ast" : "js-token"],
    reachability: { entries: idx.entry, functions: idx.functions.length, reachable: reach.size },
  };
}

function guardHoldsFor(fn, pattern) {
  return guardHoldsImpl(fn, pattern, Number.MAX_SAFE_INTEGER);
}

// ---- optional Semgrep engine --------------------------------------------

export function semgrepVariants({ treeDir, diff, pattern, lang, timeoutMs = 90000 }) {
  const bin = findSemgrep();
  if (!bin) return { available: false };
  if (!pattern?.sink || pattern.sink.kind === "none") return { available: true, ran: false, reason: "no sink extracted from the diff" };
  const ruleFile = path.join(treeDir, ".athar-semgrep.yml");
  const languages = lang === "python" ? "[python]" : "[javascript]";
  const sinkRegex = pattern.sink.call || pattern.sink.key;
  if (!sinkRegex || !/^[A-Za-z_$][\w$]*$/.test(sinkRegex)) {
    return { available: true, ran: false, reason: "the sink has no plain identifier to build a rule from" };
  }
  const yaml = `rules:
  - id: athar-variant
    languages: ${languages}
    severity: WARNING
    message: athar variant candidate - sink from a fixed CVE still present
    patterns:
      - pattern: $OBJ.${sinkRegex}(...)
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
