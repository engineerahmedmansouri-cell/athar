import fs from "node:fs";
import path from "node:path";

const RECIPE_ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..", "recipes");

let cache = null;

export function allRecipes() {
  if (cache) return cache;
  const files = fs.existsSync(RECIPE_ROOT) ? fs.readdirSync(RECIPE_ROOT).filter((f) => f.endsWith(".json")) : [];
  cache = files
    .map((f) => {
      const r = JSON.parse(fs.readFileSync(path.join(RECIPE_ROOT, f), "utf8"));
      return { ...r, _file: f };
    })
    .sort((a, b) => a.cve.localeCompare(b.cve));
  return cache;
}

export function findRecipe(cve) {
  return allRecipes().find((r) => r.cve.toLowerCase() === String(cve).toLowerCase()) || null;
}

export function recipesForRepo(repoSlug) {
  const want = String(repoSlug).toLowerCase();
  return allRecipes().filter((r) => r.repo.toLowerCase() === want);
}

export function repos() {
  return [...new Set(allRecipes().map((r) => r.repo))];
}
