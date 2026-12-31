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
6. **Variant analysis** — reads the guard out of the patch and the operation it protects, then looks for sites in the fixed tree that perform the same operation without an equivalent guard, and for near-copies of the patched function that never got the fix. A data-flow pass decides whether a value from the public API can reach each site. Candidates, never verdicts.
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

Current catalogue: 10 CVEs across 8 repositories, 9 of them with a runnable probe. A cold-cache
sweep of all ten takes 28 seconds on the machine this was measured on (the variant pass runs on
every CVE); `bash demo/run-demo.sh`, which also runs the hunt, takes 42.

| CVE | project | class | verdict | variant candidates |
| --- | --- | --- | --- | --- |
| CVE-2020-7598 | minimist | prototype pollution | fixed (its fix is bypassed by the CVE-2021-44906 payload — see the residual below) | 0 |
| CVE-2021-44906 | minimist | prototype pollution | fixed | 0 |
| CVE-2020-8203 | lodash | prototype pollution | fixed | 8 (1 duplicate, confirmed; 7 sibling sites around `assignValue`) |
| CVE-2021-23337 | lodash | code injection | fixed | 1 (duplicate, confirmed) |
| CVE-2021-3807 | ansi-regex | ReDoS | fixed | 0 |
| CVE-2022-25883 | semver | ReDoS | fixed | 0 |
| CVE-2022-46175 | json5 | prototype pollution | fixed | 0 |
| CVE-2023-32681 | requests | credential leak | fixed | 2 (sibling, static) |
| CVE-2024-22195 | jinja | XSS | fixed | 0 |
| CVE-2024-23342 | python-ecdsa | timing side channel | cannot test (upstream declares side channels out of scope, so there is no fix commit to test) | 0 |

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
- **Variant analysis** (`src/variants.mjs`, `src/dataflow.mjs`, `src/jslex.mjs`,
  `tools/pyast.py`). Token matching was replaced by an engine that reads the fix's
  guard and the operation it protects, then looks for the same operation elsewhere
  without the guard, and for near-copies of the patched function. Details and measured
  results are below.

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

### The variant engine

Version 1.1 mined identifiers out of the removed lines and matched them across the
tree. On one-line guard patches that produced nothing, and the README said so.

Version 1.2 reads the *fix* instead of a token list. Two things come out of a patch:

- **the guard** — what the fix now requires before the dangerous operation runs. The
  shapes it recognises are a literal comparison (`key === '__proto__'`), a helper call
  (`isConstructorOrProto(o, key)`), a regex test (`_space_re.search(key)`), a prefix or
  scheme check (`not scheme.startswith('https')`), a length or type check, and a safer
  write primitive (`Object.defineProperty`).
- **the sink** — the operation the guard protects: a computed write `obj[key] = value`,
  a write to a literal key (`headers["Proxy-Authorization"] = ...`), a call that
  receives the guarded value (`assignValue(nested, key, ...)`), an f-string that
  interpolates it, or a use of a regex object the fix stopped trusting.

Then two searches run over the fixed tree:

| kind | what it means |
| --- | --- |
| `duplicate` | another function is a near-copy (≥80% token-shingle similarity) of the patched function and does not carry the guard. This is how a fix that landed in one build artifact and not the other gets caught. |
| `sibling` | another function performs the same sink without an equivalent guard. A place to read. |

Each candidate carries the evidence that decides whether it is worth reading:
whether the guarded value comes from a parameter, whether the function is reachable
from the package entry point, whether it is a public member, and — for JavaScript
modules — whether the CVE's own payload fires when the probe is pointed at that
module (`confirmed`). That last flag is module-scoped: it proves the payload reaches
the flaw through that file, not that the named function is the one on the path.

**What it actually finds on the ten-CVE benchmark** (measured, not estimated; the
numbers come from `demo/sweep-all.json`, produced by `bash demo/run-demo.sh` from a
cold cache):

| CVE | candidate | kind | outcome |
| --- | --- | --- | --- |
| CVE-2020-8203 (lodash) | `dist/lodash.js:3965` `baseSet` | duplicate, 89% copy of the patched `baseSet` | **confirmed**: `_.zipObjectDeep(["__proto__.atharZip"], …)` pollutes `Object.prototype` through `dist/lodash.js` at the fix commit, while the fixed `lodash.js` is clean |
| CVE-2021-23337 (lodash) | `dist/lodash.js:14796` `template` | duplicate, 97% copy | **confirmed**: the payload fires with `dist/lodash.js` as the entry point |
| CVE-2023-32681 (requests) | `requests/adapters.py:430` `proxy_headers` | sibling | candidate: same `Proxy-Authorization` write, no scheme check. Static only — no claim that it leaks |
| CVE-2023-32681 (requests) | `requests/auth.py:103` `HTTPProxyAuth.__call__` | sibling | candidate, static only |

The lodash pair is the real thing: the fix commit patched `lodash.js` and left
`dist/lodash.js`, the other published build, unpatched. Nothing in the CVE record says
that; the engine found it by noticing that a near-identical function elsewhere in the
tree does not contain the guard.

The other seven CVEs report no candidates, and the report says why for each: the fixed
site is identified together with the guard that now protects it (minimist ×2, jinja), or
the patch has no guard-and-sink shape this engine recognises (ansi-regex tightens a regex
literal; semver introduces a sanitised twin; json5 replaces the write with
`Object.defineProperty`). Zero is the honest answer there, not a silent failure.

### The data-flow step

`src/dataflow.mjs` is the narrow, honest version of the step 1.1 only named. It is not
CodeQL and does not pretend to be. It answers one question: **can a value that enters
through the package's public API reach the sink, without passing the guard?**

What it does:

1. Indexes every function with parameters, calls (with argument names), subscript
   writes, early-exit conditions and f-strings. JavaScript goes through `src/jslex.mjs`,
   a real lexer, so braces inside strings, template literals, regex literals and
   comments no longer corrupt function boundaries (on `lodash.js` that is 689 named
   functions instead of 72). Python goes through `tools/pyast.py`, an AST walk.
2. Resolves module imports to files, so a local name is tied to the export it came from.
   This is what makes `const { safeRe: re } = require('../internal/re')` safe to call
   `re`: on semver's fix commit, four modules import the sanitised object under the
   name `re`, and the pass reports zero unsafe uses, where a grep for `re[` reports 14.
3. Builds a call graph and marks what is reachable from the package entry point
   (`package.json` `main`, `index.js`, `__init__.py`), and separately what is a public
   member of the package.
4. Marks which names inside a function are tainted from its parameters, and whether the
   guarded value at a sink is one of them.
5. Checks whether a guard equivalent to the fix's guard appears earlier in the same
   function.

What it does not do, precisely:

- no field sensitivity: an object is tainted as a whole, not per property;
- no aliasing beyond module imports and direct assignments;
- no path sensitivity beyond "a guard appears earlier in the same function", so a guard
  in one branch covers a sink in another;
- no interprocedural taint: a function's parameters are tainted by the call path that
  reaches it, not by tracing the caller's arguments;
- Python reachability is a membership test (a module-level function or a class method),
  not a call-path proof, because any attribute of a Python object can be called by a user;
- "not tainted" means this pass did not see the value flow. It is not proof that the
  value cannot arrive.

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

`entry` names the module the probes load by default; the variant engine overrides it with `ATHAR_ENTRY` when it re-runs a probe against a candidate module. `setup` runs once per checked-out commit (cached). `vuln_commit` is optional and defaults to the first parent of the fix commit. A probe is a file in `probes/` that reads the checkout path from `ATHAR_TARGET`, performs the attack, and prints one JSON line: `{"triggered": true|false, "detail": "..."}`. Probes that hang past `--timeout` count as `triggered`, because a hang is exactly what a resource-exhaustion bug looks like.

## Honest limits

- **Dynamic testing is recipe-driven.** A CVE without a probe gets a static report and `cannot test`. The tool does not generate attacks for arbitrary code.
- **The probe is the attack.** If a probe is weak, `fixed` means little. Each probe is a few dozen readable lines precisely so it can be argued with.
- **Compiled projects are out of scope for v1.** Everything here runs from source in Node or Python; C/C++ projects need a build recipe per commit and are not covered.
- **Variant candidates are not findings.** A `sibling` row points at code worth reading; it does not prove the same flaw lives there. A `duplicate` row proves the copy lacks the guard, and the `confirmed` flag proves the CVE's payload reaches the flaw through that module — not that the named function is on the path.
- **Resolution order:** OSV first, then NVD, then a commit-message search in the clone. Without an API key, the public endpoint is rate limited (roughly 5 requests per 30 seconds); records are cached, so sweeps are cheap after the first run.
- **No claims about the fix being complete.** A `fixed` verdict covers the payloads in the probe, nothing else.

## Licence

MIT. Author: Ahmed Karam Abdel-Fadil Al Mansouri.
