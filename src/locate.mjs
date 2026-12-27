import { run } from "./util.mjs";

const GH_COMMIT = /^https?:\/\/(?:www\.)?github\.com\/([^/\s]+)\/([^/\s]+)\/commit\/([0-9a-fA-F]{7,40})/i;
const GH_PULL = /^https?:\/\/(?:www\.)?github\.com\/([^/\s]+)\/([^/\s]+)\/pull\/(\d+)/i;
const GITLAB_COMMIT = /^https?:\/\/(?:www\.)?gitlab\.com\/(.+?)\/-\/commit\/([0-9a-fA-F]{7,40})/i;

export function commitsFromReferences(references, repoSlug) {
  const want = repoSlug.toLowerCase();
  const hits = [];
  for (const ref of references || []) {
    const m = GH_COMMIT.exec(ref.url);
    if (m && `${m[1]}/${m[2]}`.toLowerCase() === want) {
      hits.push({ sha: m[3], source: "nvd-reference", url: ref.url });
      continue;
    }
    const g = GITLAB_COMMIT.exec(ref.url);
    if (g && g[1].toLowerCase().endsWith(want)) {
      hits.push({ sha: g[2], source: "nvd-reference", url: ref.url });
    }
  }
  return dedupe(hits);
}

export function pullRequestsFromReferences(references, repoSlug) {
  const want = repoSlug.toLowerCase();
  const out = [];
  for (const ref of references || []) {
    const m = GH_PULL.exec(ref.url);
    if (m && `${m[1]}/${m[2]}`.toLowerCase() === want) out.push({ number: Number(m[3]), url: ref.url });
  }
  return out;
}

export function grepLog(repoDir, cveId) {
  const r = run("git", ["-C", repoDir, "log", "--all", "--oneline", "-i", `--grep=${cveId}`], { timeout: 180000 });
  if (r.code !== 0) return [];
  return r.stdout
    .split("\n")
    .filter(Boolean)
    .map((line) => {
      const [sha, ...rest] = line.split(/\s+/);
      return { sha, source: "git-log-grep", subject: rest.join(" ") };
    });
}

function dedupe(list) {
  const seen = new Set();
  const out = [];
  for (const item of list) {
    const key = item.sha.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(item);
  }
  return out;
}
