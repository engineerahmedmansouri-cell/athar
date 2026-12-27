#!/usr/bin/env bash
# Reproduces demo/sweep-all.md and demo/sweep-all.json from a clean cache.
# Needs network access to github.com, services.nvd.nist.gov and registry.npmjs.org.
set -euo pipefail
cd "$(dirname "$0")/.."
CACHE="${ATHAR_CACHE:-$(mktemp -d)}"
echo "cache: $CACHE"
node bin/athar.mjs sweep --all --cache "$CACHE" --out demo
echo "wrote demo/sweep-all.md and demo/sweep-all.json"
