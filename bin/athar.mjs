#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { checkCve, sweep, makeContext } from "../src/pipeline.mjs";
import { hunt } from "../src/hunt.mjs";
import { allRecipes, repos, findRecipe } from "../src/recipes.mjs";
import { renderCheck, renderSweep, renderHunt } from "../src/report.mjs";
import { writeJson, ensureDir } from "../src/util.mjs";

const USAGE = `athar — CVE patch-residue engine

  athar check --cve CVE-YYYY-NNNN [--repo owner/name] [--json] [--out DIR]
  athar sweep --repo owner/name [--cves a,b,c] [--limit N] [--discover] [--no-cross] [--json] [--out DIR]
  athar sweep --all [--json] [--out DIR]
  athar hunt --repo owner/name [--json] [--out DIR]
  athar list [--json]
  athar selftest

Options
  --cache DIR    cache root for clones and NVD records (default .athar)
  --timeout MS   per-probe wall-clock budget (default 20000)
  --offline      never call the NVD API, use cached records only
  --refresh      rebuild cached worktrees
  --quiet        suppress progress output
`;

function parse(argv) {
  const opts = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) opts[key] = true;
      else { opts[key] = next; i++; }
    } else opts._.push(a);
  }
  return opts;
}

function saveOut(opts, name, text, json) {
  if (!opts.out) return;
  ensureDir(opts.out);
  const p = path.join(opts.out, name);
  fs.writeFileSync(p, text);
  process.stderr.write(`wrote ${p}\n`);
  if (json) {
    const jp = path.join(opts.out, name.replace(/\.[a-z]+$/, ".json"));
    writeJson(jp, json);
    process.stderr.write(`wrote ${jp}\n`);
  }
}

async function main() {
  const opts = parse(process.argv.slice(2));
  const cmd = opts._[0];
  const ctx = makeContext({ cache: opts.cache, timeout: Number(opts.timeout) || 20000, offline: !!opts.offline, refresh: !!opts.refresh, quiet: !!opts.quiet, semgrep: !!opts.semgrep, variants: opts.variants !== false });

  if (!cmd || opts.help) { process.stdout.write(USAGE); return; }

  if (cmd === "list") {
    const list = allRecipes().map((r) => ({ cve: r.cve, repo: r.repo, class: r.class || null, probes: (r.probes || []).length, fix_commit: r.fix_commit || null }));
    if (opts.json) return process.stdout.write(JSON.stringify(list, null, 2) + "\n");
    for (const r of list) process.stdout.write(`${r.cve.padEnd(18)} ${r.repo.padEnd(28)} ${String(r.class).padEnd(22)} probes=${r.probes}\n`);
    return;
  }

  if (cmd === "check") {
    const cve = opts.cve || opts._[1];
    if (!cve) throw new Error("check needs --cve CVE-YYYY-NNNN");
    const result = await checkCve(cve, { repo: opts.repo, ctx });
    if (opts.json) {
      const text = JSON.stringify(result, null, 2) + "\n";
      process.stdout.write(text);
      saveOut(opts, `${result.cve}.json`, text, null);
      return;
    }
    const md = renderCheck(result);
    process.stdout.write(md);
    saveOut(opts, `${result.cve}.md`, md, result);
    return;
  }

  if (cmd === "sweep") {
    if (opts.all) {
      const out = [];
      for (const repo of repos()) {
        process.stderr.write(`\n== ${repo}\n`);
        out.push(await sweep({ repo, ctx, discover: !!opts.discover, limit: Number(opts.limit) || 50, cross: !opts["no-cross"] }));
      }
      const md = out.map(renderSweep).join("\n\n");
      const json = { generated_at: new Date().toISOString(), repos: out };
      if (opts.json) process.stdout.write(JSON.stringify(json, null, 2) + "\n");
      else process.stdout.write(md);
      saveOut(opts, "sweep-all.md", md, json);
      return;
    }
    const repo = opts.repo;
    if (!repo) throw new Error("sweep needs --repo owner/name (or --all)");
    const result = await sweep({ repo, cves: opts.cves ? String(opts.cves).split(",") : null, ctx, discover: !!opts.discover, limit: Number(opts.limit) || 50, cross: !opts["no-cross"] });
    if (opts.json) {
      const text = JSON.stringify(result, null, 2) + "\n";
      process.stdout.write(text);
      saveOut(opts, `sweep-${repo.replace("/", "__")}.json`, text, null);
      return;
    }
    const md = renderSweep(result);
    process.stdout.write(md);
    saveOut(opts, `sweep-${repo.replace("/", "__")}.md`, md, result);
    return;
  }

  if (cmd === "hunt") {
    const repo = opts.repo;
    if (!repo) throw new Error("hunt needs --repo owner/name");
    const result = await hunt({ repo, ctx, limit: Number(opts.limit) || 50 });
    if (opts.json) {
      const text = JSON.stringify(result, null, 2) + "\n";
      process.stdout.write(text);
      saveOut(opts, `hunt-${repo.replace("/", "__")}.json`, text, null);
      return;
    }
    const md = renderHunt(result);
    process.stdout.write(md);
    saveOut(opts, `hunt-${repo.replace("/", "__")}.md`, md, result);
    return;
  }

  if (cmd === "selftest") {
    process.stdout.write("Run `npm test` for the unit suite, and `bash demo/run-demo.sh` for the live CVE benchmark.\n");
    return;
  }

  process.stderr.write(USAGE);
  process.exitCode = 2;
}

main().catch((e) => {
  process.stderr.write(`athar: ${e.message}\n`);
  process.exitCode = 1;
});
