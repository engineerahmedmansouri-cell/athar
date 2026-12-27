// The payload that survived the 2020 fix: constructor.prototype instead of __proto__.
const path = require("path");
const root = process.env.ATHAR_TARGET;
const minimist = require(path.join(root, "index.js"));

delete Object.prototype.atharPolluted2;
minimist(["--constructor.prototype.atharPolluted2=yes"]);
const triggered = {}.atharPolluted2 === "yes";
delete Object.prototype.atharPolluted2;

process.stdout.write(JSON.stringify({
  triggered,
  detail: triggered ? "argv key constructor.prototype reached Object.prototype" : "argv key constructor.prototype was rejected",
}) + "\n");
