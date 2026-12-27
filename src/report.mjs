const VERDICT_LABEL = {
  bypassable: "BYPASSABLE",
  fixed: "FIXED",
  cannot_test: "CANNOT TEST",
};

export function renderCheck(r) {
  const L = [];
  L.push(`# ${r.cve} — ${VERDICT_LABEL[r.verdict] || r.verdict}`);
  L.push("");
  L.push(`- Repository: \`${r.repo}\``);
  if (r.nvd?.cvss?.score) L.push(`- CVSS: ${r.nvd.cvss.score} (${r.nvd.cvss.severity || "?"}) ${r.nvd.cwes.join(", ")}`);
  if (r.fix) {
    L.push(`- Fix commit: \`${r.fix.short}\` (${r.fix.source}${r.fix.tags?.length ? `, tag ${r.fix.tags.join("/")}` : ""}) — ${r.fix.subject}`);
    L.push(`- Patch: ${r.fix.stats.files} file(s), +${r.fix.stats.added}/-${r.fix.stats.removed}, fix style \`${r.fix.fix_style}\``);
  }
  L.push(`- Verdict reason: ${r.reason}`);
  if (r.nvd?.description) {
    L.push("");
    L.push(`> ${r.nvd.description}`);
  }
  if (r.dynamic?.probes?.length) {
    L.push("");
    L.push(`## Dynamic check (${r.dynamic.vuln_commit?.slice(0, 12)} vs ${r.dynamic.fixed_commit?.slice(0, 12)})`);
    L.push("");
    L.push("| probe | pre-fix | fix commit | detail |");
    L.push("| --- | --- | --- | --- |");
    for (const p of r.dynamic.probes) {
      L.push(`| ${p.id} | ${p.vuln.triggered ? "triggers" : "clean"} | ${p.fixed.triggered ? "STILL TRIGGERS" : "clean"} | ${escapeCell(p.fixed.detail || p.vuln.detail || "")} |`);
    }
  }
  if (r.static?.candidates?.length) {
    L.push("");
    L.push(`## Sibling candidates (static, tokens: ${r.static.tokens.join(", ")})`);
    L.push("");
    for (const c of r.static.candidates) {
      L.push(`- \`${c.file}:${c.line}\` (${c.token})${c.in_patched_file ? " — inside the patched file" : ""}: \`${c.snippet}\``);
    }
    L.push("");
    L.push("These are candidate sites, not findings: the tool does not claim the same flaw lives there.");
  }
  return L.join("\n") + "\n";
}

export function renderSweep(s) {
  const L = [];
  L.push(`# Patch-residue report — ${s.repo}`);
  L.push("");
  L.push(`Generated ${s.generated_at}. ${s.counts.total} CVE(s): ${s.counts.bypassable} bypassable, ${s.counts.fixed} fixed, ${s.counts.cannot_test} cannot test. Cross-CVE residuals: ${s.counts.residuals}.`);
  L.push("");
  L.push("| CVE | CVSS | class | verdict | fix commit | probes | reason |");
  L.push("| --- | --- | --- | --- | --- | --- | --- |");
  for (const r of s.results) {
    const probes = r.dynamic?.probes?.length
      ? r.dynamic.probes.map((p) => `${p.id}:${p.vuln.triggered ? "vuln" : "-"}/${p.fixed.triggered ? "STILL" : "clean"}`).join("<br>")
      : "—";
    L.push(
      `| ${r.cve} | ${r.nvd?.cvss?.score ?? "?"} | ${r.fix?.vuln_class || "?"} | **${VERDICT_LABEL[r.verdict] || r.verdict}** | \`${r.fix?.short || "—"}\` | ${probes} | ${escapeCell(r.reason)} |`
    );
  }
  const hits = s.residuals.filter((x) => x.triggered);
  if (hits.length) {
    L.push("");
    L.push("## Cross-CVE residuals");
    L.push("");
    L.push("A probe for one CVE was replayed against the fix commit of another CVE of the same class in the same repository. A hit means the earlier fix does not stop the later payload.");
    L.push("");
    for (const h of hits) {
      L.push(`- \`${h.probe_from}\` probe \`${h.probe_id}\` still triggers on the fix for \`${h.applied_to_cve}\` (\`${h.applied_to_fix}\`) — ${h.detail}`);
    }
  }
  L.push("");
  L.push("Verdict semantics: `fixed` means the authored probe no longer triggers on the fix commit. It does not mean the project is secure. `cannot_test` means nothing was executed, not that the fix is absent.");
  return L.join("\n") + "\n";
}

const escapeCell = (s) => String(s || "").replace(/\|/g, "\\|").replace(/\n/g, " ").slice(0, 220);
