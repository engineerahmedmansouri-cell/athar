import fs from "node:fs";
import path from "node:path";
import { removedCodeLines, isTestPath } from "./diff.mjs";

const SKIP_DIRS = new Set([".git", "node_modules", "vendor", "dist", "build", "coverage", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache"]);

const SINKS = [
  "__proto__",
  "constructor.prototype",
  "prototype",
  "new RegExp",
  "RegExp(",
  "re.compile",
  "eval(",
  "exec(",
  "spawn(",
  "subprocess",
  "os.system",
  "pickle.loads",
  "yaml.load",
  "innerHTML",
  "render_template_string",
  "template(",
  "xmlattr",
  "parse_cookie",
  "open(",
  "readFileSync",
  "resolve(",
];

export function sinkTokens(removedLines) {
  const text = removedLines.map((l) => l.text).join("\n");
  return SINKS.filter((s) => text.includes(s));
}

export function siblingScan({ treeDir, diff, maxFiles = 4000, maxBytes = 400_000, limit = 12 }) {
  const removed = removedCodeLines(diff);
  const tokens = sinkTokens(removed);
  const patched = new Set(diff.files.map((f) => f.path));
  const candidates = [];
  if (!tokens.length) return { tokens, candidates, scanned_files: 0, note: "no recognisable sink in the removed lines" };

  const files = [];
  walk(treeDir, treeDir, files, maxFiles);
  let scanned = 0;
  for (const file of files) {
    const rel = path.relative(treeDir, file).split(path.sep).join("/");
    if (isTestPath(rel)) continue;
    let st;
    try { st = fs.statSync(file); } catch { continue; }
    if (!st.isFile() || st.size > maxBytes) continue;
    let text;
    try { text = fs.readFileSync(file, "utf8"); } catch { continue; }
    if (text.includes("\u0000")) continue;
    scanned++;
    const lines = text.split("\n");
    for (const token of tokens) {
      for (let i = 0; i < lines.length; i++) {
        if (!lines[i].includes(token)) continue;
        candidates.push({
          token,
          file: rel,
          line: i + 1,
          in_patched_file: patched.has(rel),
          snippet: lines[i].trim().slice(0, 160),
        });
      }
    }
  }
  const ranked = candidates
    .sort((a, b) => Number(a.in_patched_file) - Number(b.in_patched_file) || a.file.localeCompare(b.file))
    .slice(0, limit);
  return { tokens, candidates: ranked, total_hits: candidates.length, scanned_files: scanned };
}

function walk(root, dir, out, maxFiles) {
  if (out.length >= maxFiles) return;
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    if (out.length >= maxFiles) return;
    if (e.name.startsWith(".") && e.name !== ".github") continue;
    const full = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (SKIP_DIRS.has(e.name)) continue;
      walk(root, full, out, maxFiles);
    } else if (e.isFile()) {
      out.push(full);
    }
  }
}
