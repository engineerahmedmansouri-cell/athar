import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

export function run(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, {
    cwd: opts.cwd,
    env: { ...process.env, ...(opts.env || {}) },
    encoding: "utf8",
    timeout: opts.timeout ?? 300000,
    maxBuffer: 128 * 1024 * 1024,
  });
  return {
    code: r.status === null ? -1 : r.status,
    stdout: r.stdout || "",
    stderr: r.stderr || "",
    signal: r.signal || null,
    error: r.error ? String(r.error.message) : null,
  };
}

export function mustRun(cmd, args, opts = {}) {
  const r = run(cmd, args, opts);
  if (r.code !== 0) {
    const e = new Error(`${cmd} ${args.join(" ")} failed (${r.code}): ${(r.stderr || r.stdout).slice(0, 1500)}`);
    e.result = r;
    throw e;
  }
  return r;
}

export const ensureDir = (d) => fs.mkdirSync(d, { recursive: true });
export const readJson = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
export function writeJson(p, v) {
  ensureDir(path.dirname(p));
  fs.writeFileSync(p, JSON.stringify(v, null, 2) + "\n");
}
export const slug = (repo) => String(repo).toLowerCase().replace(/[^a-z0-9._-]+/g, "__");
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const nowIso = () => new Date().toISOString();
export const round = (n, d = 2) => Math.round(n * 10 ** d) / 10 ** d;
