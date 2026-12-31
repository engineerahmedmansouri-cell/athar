# Hunt — minimistjs/minimist

Generated 2026-12-31T11:03:25.758Z. 2 CVE(s) swept: 0 bypassable, 1 incomplete fix(es), 0 duplicate fix(es), 0 sibling variant candidate(s), 0 not testable.

| # | kind | CVE | class | CVSS | where | why | proof |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | **incomplete-fix** | CVE-2020-7598 | prototype-pollution | 5.6 | — | the CVE-2021-44906 payload still fires on the CVE-2020-7598 fix (38a4d1caead7): argv key _.constructor.constructor.prototype reached Function.prototype | `node bin/athar.mjs sweep --repo minimistjs/minimist --cves CVE-2021-44906,CVE-2020-7598` |

Kinds: `bypassable` = a probe still fires on the fix commit. `incomplete-fix` = a later CVE's payload still fires on an earlier fix of the same class. `duplicate-fix` = another copy of the patched function (typically another build artifact) still lacks the guard; `sibling-variant` = a function elsewhere performs the same guarded operation without an equivalent guard (a place to read, not a proof). `cannot-test` = nothing was executed.
