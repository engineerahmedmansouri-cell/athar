# The ecosystem ATHAR sits in, and what was taken from it

A survey done before the second build pass, from each project's own docs and source.
The point of the list is not completeness; it is to name what each tool does that
ATHAR did not, and to decide what to absorb.

| Project | What it does | What ATHAR did not have | Absorbed? |
| --- | --- | --- | --- |
| **OSV** (`google.github.io/osv.dev/api`) | Vulnerability records per package and version, aliases (GHSA/CVE), affected ranges with explicit `fixed` events, commit references, batch queries, no rate limit | A machine-readable CVE↔package↔fixed-version mapping and a second, independent commit resolver | **Yes** — `src/osv.mjs` is the primary resolver now; NVD is the fallback |
| **GitHub Advisory Database** (`api.github.com/advisories`) | Global advisories with `vulnerable_version_range` and `first_patched_version`, per ecosystem | A way to enumerate a project's advisory history by package name instead of guessing CVE ids | **Yes** — `src/ghsa.mjs`, used for discovery |
| **NVD 2.0** | CVE record, CVSS, CWE, references | — (already used) | Kept as fallback and severity source |
| **Semgrep** (`semgrep.dev/docs/writing-rules`) | Pattern matching and data-flow rules over source, `pattern`/`pattern-not` composition, per-language parsers | Any real matching engine; token search was the weakest step | **Yes, optionally** — `src/variants.mjs` generates a rule from the diff (sink metavariable + guard exclusion) and runs it when a semgrep binary exists |
| **CodeQL variant analysis** | Queryable code graph; variant analysis asks where else the same query matches after a fix | Whole-program data flow, cross-function taint | **No** — a real CodeQL pass needs a per-language database build; documented as the next step |
| **Joern** | CPG (code property graph) for C/C++/Java/JS/Python; scriptable queries | Same as CodeQL, with a lighter install | **No** — noted; the `nday` write-up reports Joern missing virtual dispatch where CodeQL found entry points, so CodeQL would be the pick |
| **syzbot / syzkaller** | Fuzz → crash → bisect the introducing commit → track the fixing commit until it reaches every build; `#syz test` replays a patch against the bug's reproducer | The "does the fix commit actually close the bug" loop, and the idea that closure is a property of the fix *reaching* the build, not of the commit existing | **Concept yes** — that is ATHAR's differential verdict. Kernel fuzzing itself: no |
| **BinDiff** (zynamics) | Graph-theoretic function matching between two binaries to isolate a vendor fix | Anything about closed-source patches | **No** — out of scope for v1, and honest about it |
| **Diaphora** | Open-source binary diffing plugin (IDA), function matching + diffing | Same | **No** |
| **EXPLOITFORGE** (SANER 2027 paper) | 1,144 CVEs → 532 recoverable fix commits → developer tests from the fixing commits as triggers → era-matched containers → differential validation (148 confirmed, 6 contradicted) | Using the fix commit's *own added tests* as probes, and container-per-era builds | **Partly** — the differential validation idea is exactly ATHAR's `fixed`/`bypassable` split; deriving probes from the fix's tests is the next step |
| **`nday`** (patch-diffing pipeline write-up, Nov 2026) | Commit triage including silent fixes with no CVE, build both revisions, prove with a live exploit, then blast-radius/variant analysis on the patched code graph and a bypass pass | Silent-fix detection (commits with no advisory), and a variant pass that names the sibling sink | **Partly** — the variant pass is now built in (`src/variants.mjs`); silent-fix triage is not |
| **Difflicit** | Patch-diff workbench: `git diff` for source, `radiff2` for binaries, analysis stored as a git repo | A browsable analysis artifact per CVE | **No** — ATHAR writes markdown/JSON instead |
| **clearwing** | LLM-driven n-day exploit development: build vulnerable + patched, exploit must succeed on one and fail on the other | Automatic exploit synthesis | **No** — ATHAR's probes are hand-written and reviewable on purpose; a generated exploit that nobody can read is a liability in a security report |

## What this changed in ATHAR

1. **Resolver**: NVD-only became OSV → NVD → commit-message search, with every source and every disagreement recorded in the output (`resolution.sources`, `resolution.candidates`).
2. **Discovery**: `--discover` no longer depends on NVD keyword search alone; OSV package queries and GitHub advisories list a project's history by package name.
3. **Variant analysis**: token matching was replaced by a function-scoped engine (Python AST via `tools/pyast.py`, JavaScript scope scanner) that asks the sharper question: does this function reach the fix's sink *and* carry none of the guards the fix introduced? Semgrep is used when installed, with a rule generated from the diff.
4. **One output**: `athar hunt --repo owner/name` ranks bypassable fixes, incomplete fixes and sibling variants in one list, each with the command that reproduces it.

## What was deliberately not taken

- **CodeQL/Joern**: a database build per language and per commit is the honest cost; claiming variant analysis without it would be the stub the brief forbids.
- **Binary diffing**: needs IDA/Ghidra-grade disassembly; nothing in ATHAR's source-level pipeline would be reused.
- **LLM exploit generation**: the value of this tool is that every claim is reproducible from a command. Hand-written probes keep that property.

## Sources read

- OSV API reference — https://google.github.io/osv.dev/api/
- Semgrep rule writing — https://semgrep.dev/docs/writing-rules/overview
- syzbot documentation — https://github.com/google/syzkaller/blob/master/docs/syzbot.md
- BinDiff product page — https://www.zynamics.com/bindiff.html
- EXPLOITFORGE — https://tiagoalmeida.me/work/exploitforge
- `nday` patch-diffing pipeline — https://mykalseceng.github.io/posts/nday-patch-diffing-pipeline/
- Difflicit — https://github.com/ivxlabs/difflicit
