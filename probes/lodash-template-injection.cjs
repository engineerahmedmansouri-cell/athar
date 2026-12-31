// CVE-2021-23337: the `variable` option of _.template is pasted into the generated
// function's parameter list. A default-value expression runs when the template runs.
// Triggered = code placed in that option executed.
const path = require("path");
const root = process.env.ATHAR_TARGET;
// ATHAR_ENTRY lets the variant engine point the same payload at a candidate module.
const entry = process.env.ATHAR_ENTRY || null;
void entry;
const _ = require(path.resolve(root, process.env.ATHAR_ENTRY || "lodash.js"));

globalThis.__atharTemplateRan = false;
let thrown = null;
try {
  const tpl = _.template("hello", { variable: 'x = (globalThis.__atharTemplateRan = true, "x")' });
  tpl();
} catch (e) {
  thrown = e.message;
}
const triggered = globalThis.__atharTemplateRan === true;
delete globalThis.__atharTemplateRan;

process.stdout.write(JSON.stringify({
  triggered,
  detail: triggered ? "code in the variable option executed" : `variable option rejected (${thrown || "no execution"})`,
}) + "\n");
