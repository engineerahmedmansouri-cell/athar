// One command, one ranked answer: sweep a project's CVE history and return the
// fixes that are bypassable, incomplete, or duplicated in sibling code, each with
// a command that reproduces the claim.
import { sweep } from "./pipeline.mjs";
import { nowIso } from "./util.mjs";

const WEIGHT = { bypassable: 100, "incomplete-fix": 90, "sibling-variant": 60, "cannot-test": 5 };

export async function hunt({ repo, ctx, limit = 50 }) {
  const s = await sweep({ repo, ctx, cross: true, limit });
  const findings = [];

  for (const r of s.results) {
    if (r.verdict === "bypassable") {
      findings.push({
        kind: "bypassable",
        cve: r.cve,
        class: r.fix?.vuln_class,
        cvss: r.nvd?.cvss?.score ?? null,
        file: r.fix?.stats?.source_files?.[0] || null,
        detail: r.reason,
        proof: `node bin/athar.mjs check --cve ${r.cve}`,
      });
    }
    for (const v of r.variants?.candidates || []) {
      findings.push({
        kind: "sibling-variant",
        cve: r.cve,
        class: r.fix?.vuln_class,
        cvss: r.nvd?.cvss?.score ?? null,
        file: `${v.file}:${v.line}`,
        detail: `function ${v.function} reaches ${v.sink} and lacks the guard the fix added (${(r.variants.pattern.guards || []).slice(0, 3).join(", ") || "none extracted"})`,
        proof: `node bin/athar.mjs check --cve ${r.cve} --json | jq '.variants.candidates'`,
      });
    }
    if (r.verdict === "cannot_test") {
      findings.push({
        kind: "cannot-test",
        cve: r.cve,
        class: r.fix?.vuln_class,
        cvss: r.nvd?.cvss?.score ?? null,
        file: null,
        detail: r.reason,
        proof: `node bin/athar.mjs check --cve ${r.cve}`,
      });
    }
  }

  for (const res of s.residuals.filter((x) => x.triggered)) {
    findings.push({
      kind: "incomplete-fix",
      cve: res.applied_to_cve,
      class: s.results.find((r) => r.cve === res.applied_to_cve)?.fix?.vuln_class,
      cvss: s.results.find((r) => r.cve === res.applied_to_cve)?.nvd?.cvss?.score ?? null,
      file: null,
      detail: `the ${res.probe_from} payload still fires on the ${res.applied_to_cve} fix (${res.applied_to_fix}): ${res.detail}`,
      proof: `node bin/athar.mjs sweep --repo ${repo} --cves ${res.probe_from},${res.applied_to_cve}`,
    });
  }

  findings.sort((a, b) => (WEIGHT[b.kind] || 0) - (WEIGHT[a.kind] || 0) || (b.cvss || 0) - (a.cvss || 0));

  return {
    repo,
    generated_at: nowIso(),
    counts: {
      cves: s.results.length,
      bypassable: findings.filter((f) => f.kind === "bypassable").length,
      incomplete: findings.filter((f) => f.kind === "incomplete-fix").length,
      variants: findings.filter((f) => f.kind === "sibling-variant").length,
      cannot_test: findings.filter((f) => f.kind === "cannot-test").length,
    },
    findings,
    results: s.results,
    residuals: s.residuals,
  };
}
