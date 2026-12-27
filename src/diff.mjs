import { run } from "./util.mjs";

const TEST_PATH_RE =
  /(^|\/)(tests?|specs?|__tests__|testdata|testing)\/|(^|\/)test_[^/]+\.py$|_test\.py$|(^|\/)tests?\.py$|\.(test|spec)\.[cm]?[jt]sx?$/i;

export const isTestPath = (p) => TEST_PATH_RE.test(p);

export function parseCommit(repoDir, sha) {
  const meta = run("git", ["-C", repoDir, "show", "-s", "--format=%H%x1f%an%x1f%aI%x1f%s", sha]);
  if (meta.code !== 0) throw new Error(`cannot read commit ${sha}`);
  const [hash, author, date, subject] = meta.stdout.trim().split("\x1f");
  const patch = run("git", ["-C", repoDir, "show", "--format=", "--no-color", "--unified=3", sha], { timeout: 180000 });
  if (patch.code !== 0) throw new Error(`cannot read patch for ${sha}`);
  const files = parseUnifiedDiff(patch.stdout);
  const added = files.reduce((n, f) => n + f.added.length, 0);
  const removed = files.reduce((n, f) => n + f.removed.length, 0);
  return {
    sha: hash,
    author,
    date,
    subject,
    files,
    stats: {
      files: files.length,
      added,
      removed,
      test_files: files.filter((f) => isTestPath(f.path)).map((f) => f.path),
      source_files: files.filter((f) => !isTestPath(f.path)).map((f) => f.path),
    },
  };
}

export function parseUnifiedDiff(text) {
  const files = [];
  let cur = null;
  let hunk = null;
  let oldLine = 0;
  let newLine = 0;
  const lines = String(text).split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.startsWith("diff --git ")) {
      const m = /^diff --git a\/(.*?) b\/(.*)$/.exec(line);
      cur = { path: m ? m[2] : line.slice(11), oldPath: m ? m[1] : null, added: [], removed: [], hunks: [], binary: false };
      files.push(cur);
      hunk = null;
      continue;
    }
    if (!cur) continue;
    if (line.startsWith("new file mode")) { cur.new_file = true; continue; }
    if (line.startsWith("deleted file mode")) { cur.deleted_file = true; continue; }
    if (line.startsWith("Binary files")) { cur.binary = true; continue; }
    if (line.startsWith("--- ")) { cur.oldPath = line.slice(4).replace(/^a\//, ""); continue; }
    if (line.startsWith("+++ ")) { cur.path = line.slice(4).replace(/^b\//, ""); continue; }
    if (line.startsWith("@@")) {
      const m = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$/.exec(line);
      hunk = { header: line, oldStart: m ? Number(m[1]) : 0, newStart: m ? Number(m[3]) : 0, context: m ? m[5].trim() : "" };
      cur.hunks.push(hunk);
      oldLine = hunk.oldStart;
      newLine = hunk.newStart;
      continue;
    }
    if (!hunk) continue;
    if (line.startsWith("+")) {
      cur.added.push({ line: newLine, text: line.slice(1), hunk: hunk.header });
      newLine++;
    } else if (line.startsWith("-")) {
      cur.removed.push({ line: oldLine, text: line.slice(1), hunk: hunk.header });
      oldLine++;
    } else if (line.startsWith(" ")) {
      oldLine++;
      newLine++;
    }
  }
  return files.filter((f) => f.path);
}

export function removedCodeLines(diff) {
  return diff.files
    .filter((f) => !isTestPath(f.path) && !f.binary)
    .flatMap((f) => f.removed.map((l) => ({ path: f.path, ...l })))
    .filter((l) => l.text.trim() && !/^\s*(#|\/\/|\*|""")/.test(l.text));
}

export function addedCodeLines(diff) {
  return diff.files
    .filter((f) => !isTestPath(f.path) && !f.binary)
    .flatMap((f) => f.added.map((l) => ({ path: f.path, ...l })))
    .filter((l) => l.text.trim());
}
