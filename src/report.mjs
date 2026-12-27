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
  if (r.variants?.candidates?.length) {
    L.push("");
    L.push(`## Variant candidates (${r.variants.engine}, sinks: ${r.variants.pattern.sinks.join(", ") || "none"}; guards: ${r.variants.pattern.guards.slice(0, 4).join(", ") || "none"})`);
    L.push("");
    for (const c of r.variants.candidates.slice(0, 8)) {
      L.push(`- \`${c.file}:${c.line}\` ${c.function}() reaches \`${c.sink}\`${c.in_patched_file ? " — inside the patched file" : ""}`);
    }
    if (r.variants.semgrep?.ran) L.push(`- semgrep: ${r.variants.semgrep.findings.length} additional hit(s)`);
    L.push("");
    L.push("Candidates, not findings: the fix's guard is absent from that function, which makes it worth reading.");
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

export function renderHunt(h) {
  const L = [];
  L.push(`# Hunt — ${h.repo}`);
  L.push("");
  L.push(`Generated ${h.generated_at}. ${h.counts.cves} CVE(s) swept: ${h.counts.bypassable} bypassable, ${h.counts.incomplete} incomplete fix(es), ${h.counts.variants} sibling variant candidate(s), ${h.counts.cannot_test} not testable.`);
  L.push("");
  if (!h.findings.length) {
    L.push("No findings: every CVE with a harness was confirmed fixed and no sibling variant candidate survived.");
    return L.join("\n") + "\n";
  }
  L.push("| # | kind | CVE | class | CVSS | where | why | proof |");
  L.push("| --- | --- | --- | --- | --- | --- | --- | --- |");
  h.findings.forEach((f, i) => {
    L.push(
      `| ${i + 1} | **${f.kind}** | ${f.cve} | ${f.class || "?"} | ${f.cvss ?? "?"} | ${f.file ? `\`${f.file}\`` : "—"} | ${escapeCell(f.detail)} | \`${f.proof}\` |`
    );
  });
  L.push("");
  L.push("Kinds: `bypassable` = a probe still fires on the fix commit. `incomplete-fix` = a later CVE's payload still fires on an earlier fix of the same class. `sibling-variant` = a function elsewhere reaches the same sink and carries none of the guards the fix introduced (a place to read, not a proof). `cannot-test` = nothing was executed.");
  return L.join("\n") + "\n";
}
