import path from "node:path";
import fs from "node:fs";
import { fetchCve, searchCves } from "./nvd.mjs";
import { fetchOsvRecord, listPackageVulns, ecosystemFor as osvEcosystem } from "./osv.mjs";
import { listAdvisories, ecosystemFor as ghsaEcosystem } from "./ghsa.mjs";
import { ensureRepo, resolveRev, worktreeFor, commitInfo, tagsAt } from "./repo.mjs";
import { commitsFromReferences, pullRequestsFromReferences, grepLog } from "./locate.mjs";
import { resolveFixCommit } from "./resolve.mjs";
import { parseCommit } from "./diff.mjs";
import { classify } from "./classify.mjs";
import { siblingScan } from "./siblings.mjs";
import { findVariants, semgrepVariants, findSemgrep } from "./variants.mjs";
import { buildIndex } from "./dataflow.mjs";
import { runProbe, runSetup } from "./probe.mjs";
import { findRecipe, recipesForRepo, allRecipes, repos } from "./recipes.mjs";
import { ensureDir, nowIso } from "./util.mjs";

export function makeContext(opts = {}) {
  const cacheRoot = path.resolve(opts.cache || ".athar");
  const ctx = {
    cacheRoot,
    workRoot: path.join(cacheRoot, "work"),
    probeTimeout: opts.timeout || 20000,
    offline: !!opts.offline,
    refresh: !!opts.refresh,
    quiet: !!opts.quiet,
    variants: opts.variants !== false,
    semgrep: !!opts.semgrep,
    log: opts.quiet ? () => {} : (msg) => process.stderr.write(`  ${msg}\n`),
  };
  ensureDir(ctx.workRoot);
  return ctx;
}

const langOf = (recipe, diff) => {
  if (recipe?.lang) return recipe.lang;
  const py = diff.files.filter((f) => f.path.endsWith(".py")).length;
  return py > diff.files.length / 2 ? "python" : "js";
};

export async function checkCve(cveId, { repo, ctx }) {
  const cve = String(cveId).toUpperCase();
  const recipe = findRecipe(cve);
  const repoSlug = repo || recipe?.repo;
  if (!repoSlug) throw new Error(`${cve}: no --repo given and no recipe knows which repository it belongs to`);

  const record = await fetchCve(cve, { cacheDir: ctx.cacheRoot, offline: ctx.offline, log: ctx.log });
  let osv = null;
  let osvError = null;
  try {
    osv = await fetchOsvRecord(cve, { cacheDir: ctx.cacheRoot, offline: ctx.offline, log: ctx.log });
  } catch (e) {
    osvError = e.message;
  }
  const repoDir = ensureRepo(repoSlug, ctx.cacheRoot, ctx.log);

  const resolution = resolveFixCommit({ cve, repoDir, repoSlug, osv, nvd: record, recipe });
  const pulls = pullRequestsFromReferences(record.references, repoSlug);

  const base = {
    cve,
    repo: repoSlug,
    generated_at: nowIso(),
    nvd: {
      description: record.description,
      cvss: record.cvss,
      cwes: record.cwes,
      published: record.published,
      reference_count: record.references.length,
      pull_requests: pulls,
    },
    osv: osv
      ? {
          id: osv.id,
          aliases: osv.aliases,
          summary: osv.summary,
          fixed_versions: osv.fixed_versions,
          commit_refs: osv.commit_refs.length,
          cwes: osv.cwes,
        }
      : { error: osvError || "no OSV record" },
    resolution: { source: resolution.source, sources: resolution.sources, candidates: resolution.candidates.map((c) => `${c.source}:${c.sha.slice(0, 12)}`) },
    fix: null,
    static: null,
    variants: null,
    dynamic: null,
    verdict: "cannot_test",
    reason: "",
  };

  if (!resolution.commit) {
    return {
      ...base,
      reason:
        "no fix commit could be located: OSV and NVD references contain no commit for this repository, and no commit message in the cloned history mentions the CVE. A maintainer fix may exist under a different repository or in a private branch.",
      locate: { osv_commits: osv ? osv.commit_refs.length : 0, nvd_commits: commitsFromReferences(record.references, repoSlug), git_log: grepLog(repoDir, cve).slice(0, 5) },
    };
  }

  const fixCommit = resolution.commit;
  const commit = commitInfo(repoDir, fixCommit);
  const diff = parseCommit(repoDir, fixCommit);
  const cls = classify({ cwes: record.cwes, diff, description: record.description });
  const fixedTree = worktreeFor(repoDir, fixCommit, ctx.workRoot, { refresh: ctx.refresh });
  const scan = siblingScan({ treeDir: fixedTree.dir, diff });
  const lang = langOf(recipe, diff);

  base.fix = {
    commit: fixCommit,
    short: fixCommit.slice(0, 12),
    source: resolution.source,
    sources: resolution.sources,
    agreement: resolution.agreement,
    subject: commit?.subject || null,
    author: commit?.author || null,
    date: commit?.date || null,
    tags: tagsAt(repoDir, fixCommit),
    stats: diff.stats,
    fix_style: cls.fixStyle,
    vuln_class: cls.vulnClass,
    signals: cls.signals,
    patch_evidence: cls.evidence,
    lang,
  };
  base.static = scan;

  if (ctx.variants) {
    const index = buildIndex({ treeDir: fixedTree.dir, lang });
    const v = findVariants({ treeDir: fixedTree.dir, diff, lang, vulnClass: cls.vulnClass, index });
    const semgrep = (ctx.semgrep && findSemgrep()) ? semgrepVariants({ treeDir: fixedTree.dir, diff, pattern: v.pattern, lang }) : { available: false };
    base.variants = {
      engine: v.engines.join("+"),
      pattern: v.pattern,
      total: v.total,
      candidates: v.candidates,
      notes: v.notes,
      reachability: v.reachability,
      engine_error: index.error || null,
      semgrep: semgrep.available ? { ran: semgrep.ran, reason: semgrep.reason || null, findings: semgrep.findings || [] } : { available: false },
    };
  }

  const vulnRev = recipe?.vuln_commit || (commit?.parents?.[0] ? commit.parents[0] : `${fixCommit}^`);
  const probes = recipe?.probes || [];
  const dynamic = { vuln_commit: null, fixed_commit: fixCommit, probes: [], status: "not_configured" };
  base.dynamic = dynamic;

  if (!probes.length) {
    base.verdict = "cannot_test";
    base.reason =
      "no dynamic harness exists for this CVE in this build. The fix commit, the changed code and the variant candidates are reported, but nothing was executed, so the fix is neither confirmed nor refuted.";
    return base;
  }

  const vulnTree = worktreeFor(repoDir, vulnRev, ctx.workRoot, { refresh: ctx.refresh });
  dynamic.vuln_commit = vulnTree.sha;
  dynamic.status = "ran";
  const setupVuln = runSetup({ treeDir: vulnTree.dir, setup: recipe.setup, log: ctx.log });
  const setupFixed = runSetup({ treeDir: fixedTree.dir, setup: recipe.setup, log: ctx.log });
  dynamic.setup = { vuln: setupVuln.ok, fixed: setupFixed.ok };
  if (!setupVuln.ok || !setupFixed.ok) {
    dynamic.status = "setup_failed";
    base.verdict = "cannot_test";
    base.reason = `the per-commit setup step failed, so the probes could not run: ${(setupVuln.stderr || setupFixed.stderr || "").slice(0, 400)}`;
    return base;
  }

  for (const probe of probes) {
    const v = runProbe({ probe, lang: recipe.lang, treeDir: vulnTree.dir, timeoutMs: ctx.probeTimeout });
    const f = runProbe({ probe, lang: recipe.lang, treeDir: fixedTree.dir, timeoutMs: ctx.probeTimeout });
    dynamic.probes.push({ id: probe.id, note: probe.note || "", vuln: v, fixed: f });
  }

  const verdict = decide(dynamic.probes);
  base.verdict = verdict.verdict;
  base.reason = verdict.reason;

  // A static candidate can be settled by running the CVE's own payload against the
  // candidate module: same probe, different entry file. Only JavaScript modules can
  // be swapped this way, and only when the recipe names the entry it normally uses.
  if (base.variants?.candidates?.length && recipe?.entry && lang === "js") {
    base.variants.confirmation = confirmCandidates({
      candidates: base.variants.candidates,
      probes: recipe.probes,
      entry: recipe.entry,
      treeDir: fixedTree.dir,
      timeoutMs: ctx.probeTimeout,
      log: ctx.log,
    });
  }
  return base;
}

export function confirmCandidates({ candidates, probes, entry, treeDir, timeoutMs = 20000, log = () => {} }) {
  const runs = [];
  const targets = candidates
    .filter((c) => /\.(c|m)?js$/.test(c.file) && c.file !== entry)
    .sort((a, b) => Number(b.kind === "duplicate") - Number(a.kind === "duplicate"))
    .slice(0, 5);
  // The probe is run once per candidate module. That proves the payload fires when
  // this module is what gets loaded; it does not prove the candidate function is the
  // one on the path, so the result is recorded as module scope.
  const byFile = new Map();
  for (const c of targets) {
    if (!byFile.has(c.file)) byFile.set(c.file, []);
    byFile.get(c.file).push(c);
  }
  for (const [file, group] of byFile) {
    let hit = null;
    for (const probe of probes) {
      const run = runProbe({ probe, lang: "js", treeDir, timeoutMs, env: { ATHAR_ENTRY: file } });
      if (run.triggered) { hit = { probe: probe.id, detail: run.detail, scope: "module" }; break; }
    }
    for (const c of group) {
      c.confirmed = !!hit;
      c.confirmed_by = hit;
    }
    runs.push({ file, lines: group.map((c) => c.line), confirmed: !!hit, probe: hit ? hit.probe : null, detail: hit ? hit.detail : null, scope: "module" });
    log(`candidate module ${file} ${hit ? `CONFIRMED by ${hit.probe} (module scope)` : "not reproduced"}`);
  }
  return { entry, tested: runs.length, confirmed: runs.filter((r) => r.confirmed).length, scope: "module", runs };
}

export function decide(probeRuns) {
  const errored = probeRuns.filter((p) => p.vuln.error || p.fixed.error);
  const reproduced = probeRuns.filter((p) => !p.vuln.error && p.vuln.triggered);
  if (!reproduced.length) {
    return {
      verdict: "cannot_test",
      reason: errored.length
        ? `probe(s) failed to produce a verdict on both sides: ${errored.map((p) => p.id).join(", ")}`
        : "the probe did not reproduce the vulnerability on the pre-fix commit, so this harness cannot say anything about the fix",
    };
  }
  const still = reproduced.filter((p) => !p.fixed.error && p.fixed.triggered);
  if (still.length) {
    return {
      verdict: "bypassable",
      reason: `${still.length} of ${reproduced.length} reproducing probe(s) still trigger on the fix commit: ${still.map((p) => p.id).join(", ")}`,
    };
  }
  return {
    verdict: "fixed",
    reason: `all ${reproduced.length} reproducing probe(s) stop triggering on the fix commit`,
  };
}

export async function sweep({ repo, cves, ctx, discover = false, limit = 50, cross = true }) {
  const repoSlug = repo;
  const list = [];
  if (cves?.length) {
    for (const c of cves) list.push(String(c).toUpperCase());
  } else {
    for (const r of recipesForRepo(repoSlug)) list.push(r.cve);
  }
  if (discover) {
    const found = await searchCves(repoSlug.split("/")[1], { cacheDir: ctx.cacheRoot, offline: ctx.offline, log: ctx.log });
    const want = repoSlug.toLowerCase();
    for (const row of found) {
      if (row.refs.some((u) => u.toLowerCase().includes(`github.com/${want}`)) && !list.includes(row.id)) list.push(row.id);
    }
  }
  const results = [];
  for (const cve of list.slice(0, limit)) {
    ctx.log(`checking ${cve}`);
    try {
      results.push(await checkCve(cve, { repo: repoSlug, ctx }));
    } catch (e) {
      results.push({ cve, repo: repoSlug, verdict: "cannot_test", reason: `error: ${e.message}`, error: true });
    }
  }

  const residuals = cross ? await crossProbes(results, ctx) : [];
  const ranked = results
    .map((r) => ({ ...r, rank: rankOf(r, residuals) }))
    .sort((a, b) => b.rank - a.rank || (b.nvd?.cvss?.score || 0) - (a.nvd?.cvss?.score || 0) || a.cve.localeCompare(b.cve));

  return {
    repo: repoSlug,
    generated_at: nowIso(),
    counts: {
      total: results.length,
      bypassable: results.filter((r) => r.verdict === "bypassable").length,
      fixed: results.filter((r) => r.verdict === "fixed").length,
      cannot_test: results.filter((r) => r.verdict === "cannot_test").length,
      residuals: residuals.filter((r) => r.triggered).length,
      variants: results.reduce((n, r) => n + (r.variants?.candidates?.length || 0), 0),
    },
    residuals,
    results: ranked,
  };
}

function rankOf(r, residuals) {
  if (r.verdict === "bypassable") return 3;
  if (residuals.some((x) => x.applied_to_cve === r.cve && x.triggered)) return 3;
  if (r.verdict === "fixed") return 2;
  return 1;
}

async function crossProbes(results, ctx) {
  const out = [];
  const withProbes = results.filter((r) => r.dynamic?.probes?.length && r.dynamic.vuln_commit);
  for (const target of results) {
    if (!target.fix?.commit || !target.dynamic?.vuln_commit) continue;
    for (const src of withProbes) {
      if (src.cve === target.cve) continue;
      if (src.fix?.vuln_class !== target.fix?.vuln_class) continue;
      const recipe = findRecipe(src.cve);
      if (!recipe) continue;
      let tree;
      try {
        const repoDir = ensureRepo(target.repo, ctx.cacheRoot, ctx.log);
        tree = worktreeFor(repoDir, target.fix.commit, ctx.workRoot);
      } catch {
        continue;
      }
      for (const probe of recipe.probes) {
        const run = runProbe({ probe, lang: recipe.lang, treeDir: tree.dir, timeoutMs: ctx.probeTimeout });
        out.push({
          probe_from: src.cve,
          probe_id: probe.id,
          applied_to_cve: target.cve,
          applied_to_fix: target.fix.short,
          triggered: !!run.triggered,
          detail: run.detail,
        });
      }
    }
  }
  return out;
}

export { allRecipes, repos };
