// GitHub Advisory Database client (global advisories, no auth for public reads).
// Docs: https://docs.github.com/en/rest/security-advisories/global-advisories
import fs from "node:fs";
import path from "node:path";
import { ensureDir, readJson, writeJson } from "./util.mjs";

const API = "https://api.github.com/advisories";
const ECOSYSTEMS = { js: "npm", python: "pip" };

export const ecosystemFor = (lang) => ECOSYSTEMS[lang] || null;

export async function listAdvisories(ecosystem, packageName, { cacheDir, offline = false, log = () => {} } = {}) {
  const key = `${ecosystem}__${packageName}`.replace(/[^a-zA-Z0-9._-]+/g, "_");
  const cacheFile = path.join(cacheDir, "ghsa", `${key}.json`);
  if (fs.existsSync(cacheFile)) return readJson(cacheFile);
  if (offline) return [];
  log(`ghsa: ${ecosystem}/${packageName}`);
  const url = `${API}?ecosystem=${encodeURIComponent(ecosystem)}&affects=${encodeURIComponent(packageName)}&per_page=100`;
  const res = await fetch(url, { headers: { Accept: "application/vnd.github+json", "User-Agent": "athar" } });
  if (!res.ok) throw new Error(`GitHub advisories responded HTTP ${res.status}`);
  const json = await res.json();
  const rows = (Array.isArray(json) ? json : []).map((a) => ({
    ghsa_id: a.ghsa_id,
    cve_id: a.cve_id || null,
    summary: a.summary || "",
    severity: a.severity || null,
    cwes: (a.cwes || []).map((c) => (typeof c === "string" ? c : c.cwe_id)).filter(Boolean),
    html_url: a.html_url,
    published_at: a.published_at || null,
    vulnerabilities: (a.vulnerabilities || []).map((v) => ({
      package: v.package ? v.package.name : null,
      vulnerable_range: v.vulnerable_version_range || null,
      patched: v.first_patched_version || null,
    })),
  }));
  ensureDir(path.dirname(cacheFile));
  writeJson(cacheFile, rows);
  return rows;
}
