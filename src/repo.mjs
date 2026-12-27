import path from "node:path";
import fs from "node:fs";
import { run, mustRun, ensureDir, slug } from "./util.mjs";

export const repoUrl = (repoSlug) => `https://github.com/${repoSlug}.git`;

export function ensureRepo(repoSlug, cacheRoot, log = () => {}) {
  const dir = path.join(cacheRoot, "repos", slug(repoSlug));
  if (fs.existsSync(path.join(dir, ".git"))) return dir;
  ensureDir(path.dirname(dir));
  const url = repoUrl(repoSlug);
  log(`git: cloning ${repoSlug} (blobless)`);
  let r = run("git", ["clone", "--filter=blob:none", "--no-checkout", "--quiet", url, dir], { timeout: 600000 });
  if (r.code !== 0) {
    fs.rmSync(dir, { recursive: true, force: true });
    log(`git: blobless clone failed, retrying full clone of ${repoSlug}`);
    mustRun("git", ["clone", "--no-checkout", "--quiet", url, dir], { timeout: 900000 });
  }
  return dir;
}

export function resolveRev(repoDir, rev) {
  const r = run("git", ["-C", repoDir, "rev-parse", "--verify", "--quiet", `${rev}^{commit}`]);
  return r.code === 0 ? r.stdout.trim() : null;
}

export function worktreeFor(repoDir, rev, workRoot, { refresh = false } = {}) {
  const sha = resolveRev(repoDir, rev);
  if (!sha) throw new Error(`cannot resolve revision "${rev}" in ${repoDir}`);
  const dir = path.join(workRoot, path.basename(repoDir), sha.slice(0, 12));
  if (!refresh && fs.existsSync(path.join(dir, ".git"))) return { dir, sha };
  if (fs.existsSync(dir)) fs.rmSync(dir, { recursive: true, force: true });
  ensureDir(path.dirname(dir));
  const r = run("git", ["-C", repoDir, "worktree", "add", "--detach", "--force", dir, sha], { timeout: 600000 });
  if (r.code !== 0) throw new Error(`git worktree add ${sha.slice(0, 12)} failed: ${(r.stderr || r.stdout).slice(0, 800)}`);
  return { dir, sha };
}

export function commitInfo(repoDir, sha) {
  const fmt = "%H%x1f%an%x1f%ae%x1f%aI%x1f%s";
  const r = run("git", ["-C", repoDir, "show", "-s", `--format=${fmt}`, sha]);
  if (r.code !== 0) return null;
  const [hash, author, email, date, subject] = r.stdout.trim().split("\x1f");
  const parents = run("git", ["-C", repoDir, "rev-list", "--parents", "-n", "1", sha]).stdout.trim().split(/\s+/).slice(1);
  return { sha: hash, author, email, date, subject, parents };
}

export function tagsAt(repoDir, sha) {
  const r = run("git", ["-C", repoDir, "tag", "--points-at", sha]);
  return r.code === 0 ? r.stdout.split("\n").filter(Boolean) : [];
}
