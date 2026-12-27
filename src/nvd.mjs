import path from "node:path";
import fs from "node:fs";
import { ensureDir, readJson, writeJson, sleep } from "./util.mjs";

const API = "https://services.nvd.nist.gov/rest/json/cves/2.0";

export async function fetchCve(cveId, { cacheDir, offline = false, retries = 3, log = () => {} } = {}) {
  const cacheFile = path.join(cacheDir, "nvd", `${cveId}.json`);
  if (fs.existsSync(cacheFile)) {
    log(`nvd: ${cveId} (cached)`);
    return normalize(readJson(cacheFile));
  }
  if (offline) throw new Error(`no cached NVD record for ${cveId} and --offline was requested`);
  let lastErr;
  for (let attempt = 0; attempt < retries; attempt++) {
    try {
      log(`nvd: ${cveId} (request ${attempt + 1}/${retries})`);
      const res = await fetch(`${API}?cveId=${encodeURIComponent(cveId)}`, { headers: { Accept: "application/json" } });
      if (!res.ok) throw new Error(`NVD responded HTTP ${res.status}`);
      const json = await res.json();
      if (!json.vulnerabilities || !json.vulnerabilities.length) throw new Error(`NVD has no record for ${cveId}`);
      ensureDir(path.dirname(cacheFile));
      writeJson(cacheFile, json);
      return normalize(json);
    } catch (e) {
      lastErr = e;
      if (attempt < retries - 1) await sleep(6500);
    }
  }
  throw lastErr;
}

export async function searchCves(keyword, { cacheDir, offline = false, log = () => {} } = {}) {
  const key = keyword.replace(/[^a-zA-Z0-9._-]+/g, "_");
  const cacheFile = path.join(cacheDir, "nvd-search", `${key}.json`);
  if (fs.existsSync(cacheFile)) return readJson(cacheFile);
  if (offline) return [];
  log(`nvd: keyword search "${keyword}"`);
  const url = `${API}?keywordSearch=${encodeURIComponent(keyword)}&resultsPerPage=200`;
  const res = await fetch(url, { headers: { Accept: "application/json" } });
  if (!res.ok) throw new Error(`NVD search responded HTTP ${res.status}`);
  const json = await res.json();
  const rows = (json.vulnerabilities || []).map((v) => {
    const c = v.cve;
    return { id: c.id, description: (c.descriptions || []).find((d) => d.lang === "en")?.value || "", refs: (c.references || []).map((r) => r.url) };
  });
  ensureDir(path.dirname(cacheFile));
  writeJson(cacheFile, rows);
  return rows;
}

export function normalize(json) {
  const cve = json.vulnerabilities[0].cve;
  const description = (cve.descriptions || []).find((d) => d.lang === "en")?.value || "";
  const metrics = cve.metrics || {};
  let cvss = null;
  for (const key of ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]) {
    const arr = metrics[key];
    if (arr && arr.length) {
      const m = arr[0];
      const d = m.cvssData || {};
      cvss = {
        score: d.baseScore ?? null,
        severity: d.baseSeverity || m.baseSeverity || null,
        vector: d.vectorString || null,
        metric: key,
      };
      break;
    }
  }
  const cwes = [];
  for (const w of cve.weaknesses || []) {
    for (const d of w.description || []) {
      if (typeof d.value === "string" && d.value.startsWith("CWE-")) cwes.push(d.value);
    }
  }
  return {
    id: cve.id,
    published: cve.published || null,
    lastModified: cve.lastModified || null,
    description,
    cvss,
    cwes: [...new Set(cwes)],
    references: (cve.references || []).map((r) => ({ url: r.url, tags: r.tags || [] })),
  };
}
