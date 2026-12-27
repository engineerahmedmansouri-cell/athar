# ATHAR — CVE patch-residue engine

ATHAR takes a public repository and a CVE, finds the commit that fixed it, pulls the change apart, and then **runs code** to answer one question: does the fix actually hold, or does the vulnerability still fire?

Most tools stop at "a patch exists". ATHAR re-runs the vulnerability against both sides of the patch and reports `fixed`, `bypassable` or `cannot test`. It also replays each probe against the other fixes of the same vulnerability class in the same repository, which is how incomplete fixes get caught.

```
$ athar check --cve CVE-2021-44906

# CVE-2021-44906 — FIXED

- Repository: `minimistjs/minimist`
- CVSS: 9.8 (CRITICAL) CWE-1321
- Fix commit: `c2b981977fa8` (recipe-pin) — isConstructorOrProto adapted from PR
- Patch: 1 file(s), +6/-2, fix style `allowlist+type-check`

## Dynamic check (bc8ecee43875 vs c2b981977fa8)
| probe | pre-fix | fix commit | detail |
| --- | --- | --- | --- |
| constructor-chain | triggers | clean | argv key _.constructor.constructor.prototype was rejected |
```

## What it does, stage by stage

1. **CVE record** — pulls the NVD 2.0 record: description, CVSS, CWE, references (cached on disk, so reruns do not hit the API).
2. **Fix commit** — takes the commit URL out of the NVD references, matches it to the repository, and falls back to a commit-message search in the cloned history when the reference list has no commit.
3. **Patch extraction** — parses the unified diff: files, hunks, added and removed lines, which changed files are tests, and how big the change is.
4. **Classification** — maps the CWE and the shape of the patch to a vulnerability class (prototype pollution, ReDoS, code injection, credential leak, XSS, …) and a fix style (allowlist, length limit, scheme check, regex tightening, buffer boundary, …).
5. **Dynamic check** — checks out the pre-fix commit and the fix commit as separate worktrees and runs the recipe's probes on both. A probe is a small program that performs the attack and reports whether it worked.
6. **Sibling candidates** — collects the dangerous tokens from the removed lines and scans the fixed tree for the same tokens elsewhere (other files, and the rest of the patched file). These are candidates for a partial fix, never verdicts.
7. **Cross-CVE replay** — in a sweep, every probe is replayed against the fix commits of the other CVEs of the same class in the same repository. A hit means an earlier fix does not stop a later payload.

## Verdicts

| verdict | meaning |
| --- | --- |
| `fixed` | the probe reproduced the vulnerability on the pre-fix commit and no longer triggers on the fix commit |
| `bypassable` | the probe reproduced on the pre-fix commit **and still triggers on the fix commit** |
| `cannot test` | nothing was executed: no fix commit, no probe for this CVE, the setup step failed, or the probe did not reproduce the bug even before the fix |

`fixed` means the authored probe no longer fires. It does not mean the project is secure, and it does not mean the patch is complete: it means this particular attack no longer works. `cannot test` never means "not vulnerable" and never means "no fix exists".

## Install

Node 18 or newer. Python 3 only for the Python recipes. No runtime dependencies.

```bash
git clone <this repo> athar && cd athar
npm test          # unit suite
node bin/athar.mjs list
```

## Use

```bash
# one CVE, full pipeline
node bin/athar.mjs check --cve CVE-2023-32681

# one repository, every CVE in the catalogue
node bin/athar.mjs sweep --repo minimistjs/minimist

# every repository in the catalogue, markdown + json written to ./demo
node bin/athar.mjs sweep --all --out demo

# JSON for machines
node bin/athar.mjs sweep --all --json > results.json
```

Options: `--cache DIR` (default `.athar`), `--timeout MS` per probe (default 20000), `--offline` (cached NVD records only), `--refresh` (rebuild worktrees), `--discover` (also ask NVD for CVEs that mention the repository), `--no-cross` (skip the cross-CVE replay).

## The demo

`bash demo/run-demo.sh` clones fresh copies of every repository into a temporary cache and writes `demo/sweep-all.md` and `demo/sweep-all.json`. It needs network access to GitHub, NVD and npm. The committed artifacts were produced by that script.

Current catalogue: 10 CVEs across 8 repositories, 9 of them with a runnable probe.

| CVE | project | class | verdict |
| --- | --- | --- | --- |
| CVE-2020-7598 | minimist | prototype pollution | fixed (its fix is bypassed by the CVE-2021-44906 payload — see the residual below) |
| CVE-2021-44906 | minimist | prototype pollution | fixed |
| CVE-2020-8203 | lodash | prototype pollution | fixed |
| CVE-2021-23337 | lodash | code injection | fixed |
| CVE-2021-3807 | ansi-regex | ReDoS | fixed |
| CVE-2022-25883 | semver | ReDoS | fixed |
| CVE-2022-46175 | json5 | prototype pollution | fixed |
| CVE-2023-32681 | requests | credential leak | fixed |
| CVE-2024-22195 | jinja | XSS | fixed |
| CVE-2024-23342 | python-ecdsa | timing side channel | cannot test (upstream declares side channels out of scope, so there is no fix commit to test) |

The cross-CVE replay produced one real finding on this catalogue:

> `CVE-2021-44906` probe `constructor-chain` still triggers on the fix for `CVE-2020-7598` (`38a4d1ca`) — argv key `_.constructor.constructor.prototype` reached `Function.prototype`.

That is the documented history of the library, rediscovered by the tool rather than copied from a report: the 2020 fix only blocked a literal `__proto__` segment, and the 2021 CVE is the payload that walked around it.


## Second pass: the ecosystem, and what was folded in

`SURVEY.md` records the survey behind this pass: OSV, the GitHub Advisory Database,
Semgrep, CodeQL variant analysis, Joern, syzbot/syzkaller, BinDiff, Diaphora,
EXPLOITFORGE, `nday`, Difflicit and clearwing, each read from its own documentation,
with what it does that ATHAR did not.

Three things were absorbed as working code:

- **Resolver** (`src/osv.mjs`, `src/resolve.mjs`). Fix commits now come from OSV first
  (aliases, affected ranges with explicit `fixed` events, commit references), then NVD,
  then a commit-message search in the clone. Every source that answered, and every
  disagreement between them, is recorded in `resolution.sources` and
  `resolution.candidates`. OSV also gives the fixed version per ecosystem, which NVD
  does not.
- **Advisory enumeration** (`src/ghsa.mjs`). A project's advisory history can be listed
  by package name with vulnerable and first-patched ranges, instead of guessing CVE ids.
- **Variant analysis** (`src/variants.mjs`, `tools/pyast.py`). Token matching was
  replaced by a function-scoped engine: Python functions are indexed through a real AST,
  JavaScript through a brace-matching scope scanner, and a candidate is a function that
  reaches a sink from the fix's diff and carries none of the identifiers the fix
  introduced. Sinks are frequency-filtered so that a method like `join` cannot turn a
  whole file into candidates. When a `semgrep` binary is installed, a rule is generated
  from the diff and run as a second engine; the report says which engines ran.

And one command aimed at the single output:

```bash
$ athar hunt --repo minimistjs/minimist

# Hunt — minimistjs/minimist
2 CVE(s) swept: 0 bypassable, 1 incomplete fix(es), 0 sibling variant candidate(s), 0 not testable.

| # | kind | CVE | class | CVSS | where | why | proof |
| 1 | incomplete-fix | CVE-2020-7598 | prototype-pollution | 5.6 | — | the CVE-2021-44906 payload still fires on the CVE-2020-7598 fix (38a4d1caead7) | `athar sweep --repo minimistjs/minimist --cves CVE-2021-44906,CVE-2020-7598` |
```

`hunt` ranks four kinds of finding: `bypassable` (a probe still fires on the fix commit),
`incomplete-fix` (a later CVE's payload still fires on an earlier fix of the same class),
`sibling-variant` (a function elsewhere reaches the same sink with none of the guards the
fix added) and `cannot-test` (nothing was executed). Every row carries the command that
reproduces it.

**Where the variant engine stands, plainly.** It is wired in, it runs on every check, and
its output is frequency-filtered so it stays quiet rather than noisy. On the ten-CVE
benchmark it currently reports zero candidates, because those fixes are one-line guard
insertions whose diffs carry little sink structure for a function-level matcher to work
with. CodeQL-grade data flow is what would make this step sharp, and a database build per
language per commit is the honest cost of it; that is the next step, not something this
version pretends to have.

## Adding a CVE

A recipe is one JSON file in `recipes/`:

```json
{
  "cve": "CVE-2021-44906",
  "repo": "minimistjs/minimist",
  "lang": "js",
  "class": "prototype-pollution",
  "fix_commit": "c2b9819",
  "setup": "npm install --omit=dev --no-audit --no-fund --ignore-scripts --silent",
  "probes": [
    { "id": "constructor-chain", "file": "minimist-constructor-chain.cjs", "note": "argv key must not reach Function.prototype" }
  ]
}
```

`setup` runs once per checked-out commit (cached). `vuln_commit` is optional and defaults to the first parent of the fix commit. A probe is a file in `probes/` that reads the checkout path from `ATHAR_TARGET`, performs the attack, and prints one JSON line: `{"triggered": true|false, "detail": "..."}`. Probes that hang past `--timeout` count as `triggered`, because a hang is exactly what a resource-exhaustion bug looks like.

## Honest limits

- **Dynamic testing is recipe-driven.** A CVE without a probe gets a static report and `cannot test`. The tool does not generate attacks for arbitrary code.
- **The probe is the attack.** If a probe is weak, `fixed` means little. Each probe is a few dozen readable lines precisely so it can be argued with.
- **Compiled projects are out of scope for v1.** Everything here runs from source in Node or Python; C/C++ projects need a build recipe per commit and are not covered.
- **Sibling candidates are not findings.** The token scan points at code worth reading; it does not prove the same flaw lives there.
- **Resolution order:** OSV first, then NVD, then a commit-message search in the clone. Without an API key, the public endpoint is rate limited (roughly 5 requests per 30 seconds); records are cached, so sweeps are cheap after the first run.
- **No claims about the fix being complete.** A `fixed` verdict covers the payloads in the probe, nothing else.

## Licence

MIT. Author: Ahmed Karam Abdel-Fadil Al Mansouri.
