---
'@ngbastion/eslint-plugin': minor
'@ngbastion/core': minor
'@ngbastion/config': minor
'@ngbastion/plugin-api': minor
'@ngbastion/rules': patch
---

New package `@ngbastion/eslint-plugin`: NgBastion findings in ESLint 9 and 10, and therefore in VS Code and WebStorm. `configs.recommended` and `configs.strict` follow the NgBastion presets, each rule is an ESLint rule, and all rules share one cross-file analysis per TypeScript program. After an edit only the open file is analyzed, still tracing data through the whole program.

`@ngbastion/core` adds `scanProgram()` to analyze an existing `ts.Program` synchronously, `@ngbastion/config` adds `resolveConfigSync()` for presets, and rules can declare `wholeProgram` when they depend on index entries of other files. File lookups by rules are faster.
