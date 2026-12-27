// CVE -> fix commit resolution across four independent sources, in priority order:
//   recipe pin (verified by hand) > OSV commit reference > NVD commit reference
//   > commit-message search in the cloned history.
// Every source that answered is recorded, including disagreements, so the report
// never claims a single authoritative answer it does not have.
import { commitsFromReferences, grepLog } from "./locate.mjs";
import { commitRefs as osvCommitRefs } from "./osv.mjs";
import { resolveRev } from "./repo.mjs";

export function resolveFixCommit({ cve, repoDir, repoSlug, osv, nvd, recipe }) {
  const candidates = [];
  const seen = new Set();

  const add = (sha, source, url, extra = {}) => {
    if (!sha) return;
    const resolved = resolveRev(repoDir, sha);
    if (!resolved || seen.has(resolved)) return;
    seen.add(resolved);
    candidates.push({ sha: resolved, source, url: url || null, ...extra });
  };

  if (recipe?.fix_commit) add(recipe.fix_commit, "recipe-pin", null, { pinned: true });
  for (const ref of osv ? osvCommitRefs(osv, repoSlug) : []) add(ref.sha, "osv", ref.url);
  for (const ref of commitsFromReferences(nvd?.references || [], repoSlug)) add(ref.sha, "nvd", ref.url);
  for (const hit of grepLog(repoDir, cve).slice(0, 3)) add(hit.sha, "git-log-grep", null, { subject: hit.subject });

  const sources = [...new Set(candidates.map((c) => c.source))];
  const chosen = candidates[0] || null;
  return {
    commit: chosen ? chosen.sha : null,
    source: chosen ? chosen.source : null,
    candidates,
    sources,
    agreement: candidates.length > 1 ? candidates.map((c) => `${c.source}:${c.sha.slice(0, 12)}`) : [],
  };
}
