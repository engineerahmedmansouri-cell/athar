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
  if (r.variants) {
    const v = r.variants;
    const pat = v.pattern || {};
    L.push("");
    L.push("## Variant analysis");
    L.push("");
    const guard = pat.guard && pat.guard.kind !== "none"
      ? `${pat.guard.kind}${pat.guard.var ? ` on \`${pat.guard.var}\`` : ""}${pat.guard.literals?.length ? ` (${pat.guard.literals.join(", ")})` : ""}${pat.guard.helpers?.length ? ` via ${pat.guard.helpers.join(", ")}()` : ""}${pat.guard.prefixes?.length ? ` (${pat.guard.prefixes.join(", ")})` : ""}`
      : "none found in the patch";
    let sink = "none recognised in the patch";
    if (pat.sink && pat.sink.kind !== "none") {
      sink = pat.sink.kind;
      if (pat.sink.call) sink += " `" + pat.sink.call + "()`";
      if (pat.sink.key) sink += " on `" + pat.sink.key + "`";
      if (pat.sink.file) sink += " at `" + pat.sink.file + ":" + pat.sink.line + "`";
      if (pat.sink.from_removed) sink += " (the write the fix deleted)";
    }
    L.push(`- Engine: ${v.engine}. Guard: ${guard}. Sink: ${sink}.`);
    if (v.reachability) L.push(`- Indexed ${v.reachability.functions} function(s); entry point(s): ${v.reachability.entries.join(", ") || "none found"}; ${v.reachability.reachable} reachable from them.`);
    L.push("");
    if (v.candidates?.length) {
      L.push("| kind | where | what | evidence |");
      L.push("| --- | --- | --- | --- |");
      for (const c of v.candidates.slice(0, 10)) {
        const flags = [
          c.kind === "duplicate" ? `${Math.round((c.similarity || 0) * 100)}% copy of \`${c.of}\`` : `same ${c.kind} as the fix`,
          c.tainted ? "key comes from a parameter" : "key not traced to a parameter",
          c.public ? "public" : "not public",
          c.reachable ? "reachable from the entry point" : "no call path from the entry point",
          c.confirmed === true ? `**payload fires through this module** (probe \`${c.confirmed_by?.probe}\`; module scope, site not isolated)` : c.confirmed === false ? "payload did not fire with this module as entry" : "not run",
        ];
        L.push(`| ${c.kind} | \`${c.file}:${c.line}\` ${c.function}() | ${escapeCell(c.detail || "")} | ${flags.join("; ")} |`);
      }
      L.push("");
      L.push("A candidate is a place to read, not a proof. `confirmed` means the CVE's own payload fired when the probe was pointed at that module; it does not prove an attacker can reach it.");
    } else {
      L.push("No variant candidates: no site in the fixed tree performs the guarded operation without an equivalent guard.");
    }
    for (const n of (v.notes || []).slice(0, 6)) L.push(`- ${n}`);
    if (v.semgrep?.ran) L.push(`- semgrep: ${v.semgrep.findings.length} additional hit(s)`);
    else if (v.semgrep?.reason) L.push(`- semgrep: not run (${v.semgrep.reason})`);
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
  L.push(`Generated ${h.generated_at}. ${h.counts.cves} CVE(s) swept: ${h.counts.bypassable} bypassable, ${h.counts.incomplete} incomplete fix(es), ${h.counts.duplicates} duplicate fix(es), ${h.counts.variants} sibling variant candidate(s), ${h.counts.cannot_test} not testable.`);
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
  L.push("Kinds: `bypassable` = a probe still fires on the fix commit. `incomplete-fix` = a later CVE's payload still fires on an earlier fix of the same class. `duplicate-fix` = another copy of the patched function (typically another build artifact) still lacks the guard; `sibling-variant` = a function elsewhere performs the same guarded operation without an equivalent guard (a place to read, not a proof). `cannot-test` = nothing was executed.");
  return L.join("\n") + "\n";
}
