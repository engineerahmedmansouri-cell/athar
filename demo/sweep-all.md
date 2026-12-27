# Patch-residue report — minimistjs/minimist

Generated 2026-12-27T12:11:42.746Z. 2 CVE(s): 0 bypassable, 2 fixed, 0 cannot test. Cross-CVE residuals: 1.

| CVE | CVSS | class | verdict | fix commit | probes | reason |
| --- | --- | --- | --- | --- | --- | --- |
| CVE-2020-7598 | 5.6 | prototype-pollution | **FIXED** | `38a4d1caead7` | constructor-prototype:vuln/clean | all 1 reproducing probe(s) stop triggering on the fix commit |
| CVE-2021-44906 | 9.8 | prototype-pollution | **FIXED** | `c2b981977fa8` | constructor-chain:vuln/clean | all 1 reproducing probe(s) stop triggering on the fix commit |

## Cross-CVE residuals

A probe for one CVE was replayed against the fix commit of another CVE of the same class in the same repository. A hit means the earlier fix does not stop the later payload.

- `CVE-2021-44906` probe `constructor-chain` still triggers on the fix for `CVE-2020-7598` (`38a4d1caead7`) — argv key _.constructor.constructor.prototype reached Function.prototype

Verdict semantics: `fixed` means the authored probe no longer triggers on the fix commit. It does not mean the project is secure. `cannot_test` means nothing was executed, not that the fix is absent.


# Patch-residue report — lodash/lodash

Generated 2026-12-27T12:11:45.206Z. 2 CVE(s): 0 bypassable, 2 fixed, 0 cannot test. Cross-CVE residuals: 0.

| CVE | CVSS | class | verdict | fix commit | probes | reason |
| --- | --- | --- | --- | --- | --- | --- |
| CVE-2020-8203 | 7.4 | resource-exhaustion | **FIXED** | `c84fe82760fb` | zipobjectdeep-proto:vuln/clean | all 1 reproducing probe(s) stop triggering on the fix commit |
| CVE-2021-23337 | 7.2 | code-injection | **FIXED** | `3469357cff39` | template-variable-injection:vuln/clean | all 1 reproducing probe(s) stop triggering on the fix commit |

Verdict semantics: `fixed` means the authored probe no longer triggers on the fix commit. It does not mean the project is secure. `cannot_test` means nothing was executed, not that the fix is absent.


# Patch-residue report — chalk/ansi-regex

Generated 2026-12-27T12:11:51.161Z. 1 CVE(s): 0 bypassable, 1 fixed, 0 cannot test. Cross-CVE residuals: 0.

| CVE | CVSS | class | verdict | fix commit | probes | reason |
| --- | --- | --- | --- | --- | --- | --- |
| CVE-2021-3807 | 7.5 | redos | **FIXED** | `8d1d7cdb5862` | escape-sequence-redos:vuln/clean | all 1 reproducing probe(s) stop triggering on the fix commit |

Verdict semantics: `fixed` means the authored probe no longer triggers on the fix commit. It does not mean the project is secure. `cannot_test` means nothing was executed, not that the fix is absent.


# Patch-residue report — npm/node-semver

Generated 2026-12-27T12:12:04.822Z. 1 CVE(s): 0 bypassable, 1 fixed, 0 cannot test. Cross-CVE residuals: 0.

| CVE | CVSS | class | verdict | fix commit | probes | reason |
| --- | --- | --- | --- | --- | --- | --- |
| CVE-2022-25883 | 5.3 | redos | **FIXED** | `717534ee3536` | range-whitespace-redos:vuln/clean | all 1 reproducing probe(s) stop triggering on the fix commit |

Verdict semantics: `fixed` means the authored probe no longer triggers on the fix commit. It does not mean the project is secure. `cannot_test` means nothing was executed, not that the fix is absent.


# Patch-residue report — json5/json5

Generated 2026-12-27T12:12:05.890Z. 1 CVE(s): 0 bypassable, 1 fixed, 0 cannot test. Cross-CVE residuals: 0.

| CVE | CVSS | class | verdict | fix commit | probes | reason |
| --- | --- | --- | --- | --- | --- | --- |
| CVE-2022-46175 | 7.1 | prototype-pollution | **FIXED** | `7774c1097993` | parse-proto-own-key:vuln/clean | all 1 reproducing probe(s) stop triggering on the fix commit |

Verdict semantics: `fixed` means the authored probe no longer triggers on the fix commit. It does not mean the project is secure. `cannot_test` means nothing was executed, not that the fix is absent.


# Patch-residue report — psf/requests

Generated 2026-12-27T12:12:07.410Z. 1 CVE(s): 0 bypassable, 1 fixed, 0 cannot test. Cross-CVE residuals: 0.

| CVE | CVSS | class | verdict | fix commit | probes | reason |
| --- | --- | --- | --- | --- | --- | --- |
| CVE-2023-32681 | 6.1 | credential-leak | **FIXED** | `74ea7cf7a6a2` | proxy-auth-on-https:vuln/clean | all 1 reproducing probe(s) stop triggering on the fix commit |

Verdict semantics: `fixed` means the authored probe no longer triggers on the fix commit. It does not mean the project is secure. `cannot_test` means nothing was executed, not that the fix is absent.


# Patch-residue report — pallets/jinja

Generated 2026-12-27T12:12:08.823Z. 1 CVE(s): 0 bypassable, 1 fixed, 0 cannot test. Cross-CVE residuals: 0.

| CVE | CVSS | class | verdict | fix commit | probes | reason |
| --- | --- | --- | --- | --- | --- | --- |
| CVE-2024-22195 | 5.4 | xss | **FIXED** | `7dd3680e6eea` | xmlattr-space-key:vuln/clean | all 1 reproducing probe(s) stop triggering on the fix commit |

Verdict semantics: `fixed` means the authored probe no longer triggers on the fix commit. It does not mean the project is secure. `cannot_test` means nothing was executed, not that the fix is absent.


# Patch-residue report — tlsfuzzer/python-ecdsa

Generated 2026-12-27T12:12:09.359Z. 1 CVE(s): 0 bypassable, 0 fixed, 1 cannot test. Cross-CVE residuals: 0.

| CVE | CVSS | class | verdict | fix commit | probes | reason |
| --- | --- | --- | --- | --- | --- | --- |
| CVE-2024-23342 | 7.4 | ? | **CANNOT TEST** | `—` | — | no fix commit could be located: NVD references contain no commit for this repository, and no commit message in the cloned history mentions the CVE. A maintainer fix may exist under a different repository or in a private  |

Verdict semantics: `fixed` means the authored probe no longer triggers on the fix commit. It does not mean the project is secure. `cannot_test` means nothing was executed, not that the fix is absent.
