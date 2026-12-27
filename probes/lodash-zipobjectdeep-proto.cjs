// CVE-2020-8203: path strings reaching Object.prototype through _.zipObjectDeep.
const path = require("path");
const root = process.env.ATHAR_TARGET;
const _ = require(path.join(root, "lodash.js"));

delete Object.prototype.atharZip;
_.zipObjectDeep(["__proto__.atharZip"], ["yes"]);
const triggered = {}.atharZip === "yes";
delete Object.prototype.atharZip;

process.stdout.write(JSON.stringify({
  triggered,
  detail: triggered ? "__proto__ path polluted Object.prototype" : "__proto__ path was blocked",
}) + "\n");
