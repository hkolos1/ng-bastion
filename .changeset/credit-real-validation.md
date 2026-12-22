---
'@ngbastion/rules': minor
---

Fewer false positives from validated values. URL rules (NGB002, NGB011, NGB012, NGB013, NGB026, NGB034, NGB054, NGB060, NGB061, NGB076) now credit exact allowlists (arrays, Sets, Maps, object keys, `indexOf`, `switch` and `===` chains) and evaluate project validators, type predicates, assertion helpers and helpers that return a validated URL, across files. A value limited to a constant list, including `LIST.includes(x) ? x : fallback`, is no longer reported by any source-to-sink rule that shares this check (NGB001-NGB005, NGB035, NGB037, NGB077 and other server rules). Checks must dominate the use, concern the same unmodified value and use a trusted allowlist. Validators that prove nothing, inverted checks, patterns with unescaped dots and origin prefixes without a trailing slash no longer suppress or hide findings.
