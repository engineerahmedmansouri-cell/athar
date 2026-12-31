// The payload that survived the 2020 fix: constructor.prototype instead of __proto__.
const path = require("path");
const root = process.env.ATHAR_TARGET;
// ATHAR_ENTRY lets the variant engine point the same payload at a candidate module.
const entry = process.env.ATHAR_ENTRY || null;
void entry;
const minimist = require(path.resolve(root, process.env.ATHAR_ENTRY || "index.js"));

delete Object.prototype.atharPolluted2;
minimist(["--constructor.prototype.atharPolluted2=yes"]);
const triggered = {}.atharPolluted2 === "yes";
delete Object.prototype.atharPolluted2;

process.stdout.write(JSON.stringify({
  triggered,
  detail: triggered ? "argv key constructor.prototype reached Object.prototype" : "argv key constructor.prototype was rejected",
}) + "\n");
