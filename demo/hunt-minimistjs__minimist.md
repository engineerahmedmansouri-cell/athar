# Hunt — minimistjs/minimist

Generated 2026-12-27T13:25:07.622Z. 2 CVE(s) swept: 0 bypassable, 1 incomplete fix(es), 0 sibling variant candidate(s), 0 not testable.

| # | kind | CVE | class | CVSS | where | why | proof |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | **incomplete-fix** | CVE-2020-7598 | prototype-pollution | 5.6 | — | the CVE-2021-44906 payload still fires on the CVE-2020-7598 fix (38a4d1caead7): argv key _.constructor.constructor.prototype reached Function.prototype | `node bin/athar.mjs sweep --repo minimistjs/minimist --cves CVE-2021-44906,CVE-2020-7598` |

Kinds: `bypassable` = a probe still fires on the fix commit. `incomplete-fix` = a later CVE's payload still fires on an earlier fix of the same class. `sibling-variant` = a function elsewhere reaches the same sink and carries none of the guards the fix introduced (a place to read, not a proof). `cannot-test` = nothing was executed.
