import path from "node:path";
import fs from "node:fs";
import { spawnSync } from "node:child_process";
import { ensureDir } from "./util.mjs";

const PROBE_ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..", "probes");

export function probePath(file) {
  return path.isAbsolute(file) ? file : path.join(PROBE_ROOT, file);
}

export function runSetup({ treeDir, setup, log = () => {} }) {
  if (!setup) return { ok: true, skipped: true };
  const marker = path.join(treeDir, ".athar-setup.json");
  if (fs.existsSync(marker)) {
    try { return { ...JSON.parse(fs.readFileSync(marker, "utf8")), cached: true }; } catch { /* re-run */ }
  }
  const r = spawnSync("bash", ["-lc", setup], { cwd: treeDir, encoding: "utf8", timeout: 600000, maxBuffer: 64 * 1024 * 1024 });
  const res = { ok: r.status === 0, code: r.status, stdout: (r.stdout || "").slice(-2000), stderr: (r.stderr || "").slice(-2000), setup };
  ensureDir(path.dirname(marker));
  fs.writeFileSync(marker, JSON.stringify(res, null, 2));
  log(`setup in ${path.basename(treeDir)}: ${res.ok ? "ok" : "failed"}`);
  return res;
}

export function runProbe({ probe, lang, treeDir, timeoutMs = 20000, env = {} }) {
  const file = probePath(probe.file);
  const runner = lang === "python" ? "python3" : process.execPath;
  const started = Date.now();
  const r = spawnSync(runner, [file], {
    cwd: treeDir,
    env: { ...process.env, ATHAR_TARGET: treeDir, ATHAR_PROBE_ID: probe.id, ...env },
    encoding: "utf8",
    timeout: timeoutMs,
    maxBuffer: 32 * 1024 * 1024,
  });
  const duration = Date.now() - started;
  const out = (r.stdout || "").trim();
  const lastLine = out.split("\n").filter(Boolean).pop() || "";
  let parsed = null;
  try { parsed = JSON.parse(lastLine); } catch { /* not json */ }
  const timedOut = r.signal === "SIGTERM" || r.error?.code === "ETIMEDOUT";
  if (timedOut) {
    return { triggered: true, timed_out: true, detail: `probe exceeded the ${timeoutMs} ms budget (treated as a hang, i.e. resource exhaustion still reachable)`, duration_ms: duration };
  }
  if (parsed && typeof parsed.triggered === "boolean") {
    return { triggered: parsed.triggered, detail: parsed.detail || "", duration_ms: duration, metrics: parsed.metrics || null };
  }
  return {
    triggered: false,
    error: true,
    detail: `probe produced no verdict (exit ${r.status}): ${(r.stderr || out || "no output").trim().slice(0, 600)}`,
    duration_ms: duration,
  };
}
