// OSV (Open Source Vulnerabilities) client.
// Docs: https://google.github.io/osv.dev/api/ — six request types, no rate limit.
// A CVE id is accepted by /v1/vulns because OSV resolves aliases.
import fs from "node:fs";
import path from "node:path";
import { ensureDir, readJson, writeJson } from "./util.mjs";

const API = "https://api.osv.dev/v1";
const ECOSYSTEMS = { js: "npm", python: "PyPI" };

export const ecosystemFor = (lang) => ECOSYSTEMS[lang] || null;

export async function fetchOsvRecord(cveId, { cacheDir, offline = false, log = () => {} } = {}) {
  const cacheFile = path.join(cacheDir, "osv", `${cveId}.json`);
  if (fs.existsSync(cacheFile)) return normalize(readJson(cacheFile));
  if (offline) return null;
  log(`osv: ${cveId}`);
  const res = await fetch(`${API}/vulns/${encodeURIComponent(cveId)}`, { headers: { Accept: "application/json" } });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`OSV responded HTTP ${res.status}`);
  const json = await res.json();
  ensureDir(path.dirname(cacheFile));
  writeJson(cacheFile, json);
  return normalize(json);
}

export async function listPackageVulns(ecosystem, name, { cacheDir, offline = false, log = () => {} } = {}) {
  const key = `${ecosystem}__${name}`.replace(/[^a-zA-Z0-9._-]+/g, "_");
  const cacheFile = path.join(cacheDir, "osv-pkg", `${key}.json`);
  if (fs.existsSync(cacheFile)) return readJson(cacheFile);
  if (offline) return [];
  log(`osv: package ${ecosystem}/${name}`);
  const res = await fetch(`${API}/query`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ package: { name, ecosystem } }),
  });
  if (!res.ok) throw new Error(`OSV query responded HTTP ${res.status}`);
  const json = await res.json();
  const rows = (json.vulns || []).map((v) => ({
    id: v.id,
    cve: (v.aliases || []).find((a) => a.startsWith("CVE-")) || (v.id.startsWith("CVE-") ? v.id : null),
    summary: v.summary || "",
    fixed_versions: fixedVersions(v),
    commit_refs: commitRefs(v),
  }));
  ensureDir(path.dirname(cacheFile));
  writeJson(cacheFile, rows);
  return rows;
}

export function fixedVersions(osv) {
  const out = [];
  for (const aff of osv.affected || []) {
    for (const range of aff.ranges || []) {
      for (const ev of range.events || []) {
        if (ev.fixed) out.push(ev.fixed);
      }
    }
  }
  return [...new Set(out)];
}

const COMMIT_RE = /^https?:\/\/(?:www\.)?github\.com\/([^/\s]+)\/([^/\s]+)\/commit\/([0-9a-fA-F]{7,40})/i;

export function commitRefs(osv, repoSlug) {
  const out = [];
  for (const ref of osv.references || []) {
    const m = COMMIT_RE.exec(ref.url);
    if (!m) continue;
    if (repoSlug && `${m[1]}/${m[2]}`.toLowerCase() !== repoSlug.toLowerCase()) continue;
    out.push({ sha: m[3], url: ref.url, type: ref.type || "REFERENCE" });
  }
  return out;
}

export function normalize(json) {
  const cwe = (json.database_specific && json.database_specific.cwe_ids) || [];
  return {
    id: json.id,
    aliases: json.aliases || [],
    summary: json.summary || "",
    details: json.details || "",
    published: json.published || null,
    modified: json.modified || null,
    severity: json.severity || [],
    cwes: cwe,
    references: json.references || [],
    affected: (json.affected || []).map((a) => ({
      package: a.package ? `${a.package.ecosystem}/${a.package.name}` : null,
      ranges: a.ranges || [],
      versions: a.versions || [],
    })),
    fixed_versions: fixedVersions(json),
    commit_refs: commitRefs(json),
  };
}
