# @ngbastion/core

## 0.4.0

### Minor Changes

- f8e7985: Follow data through component inputs, more RxJS operators and state stores.
  
  - `@Input()`, `input()` and `model()` are traced to the parent template bindings and `setInput()` calls. A component without a visible parent stays unresolved.
  - `scan`, `reduce`, `mergeScan`, `switchScan`, `withLatestFrom`, `combineLatestWith`, `mergeWith`, `concatWith`, `pairwise`, `toArray` and `bufferTime` are modeled. Tuple elements and object fields are followed separately.
  - NgRx selectors, reducers and action payloads, and `@ngrx/signals` stores are traced per state field.
  - The content of a file read through Node's `fs` no longer inherits the taint of its path.
- 4fdc384: New package `@ngbastion/eslint-plugin`: NgBastion findings in ESLint 9 and 10, and therefore in VS Code and WebStorm. `configs.recommended` and `configs.strict` follow the NgBastion presets, each rule is an ESLint rule, and all rules share one cross-file analysis per TypeScript program. After an edit only the open file is analyzed, still tracing data through the whole program.
  
  `@ngbastion/core` adds `scanProgram()` to analyze an existing `ts.Program` synchronously, `@ngbastion/config` adds `resolveConfigSync()` for presets, and rules can declare `wholeProgram` when they depend on index entries of other files. File lookups by rules are faster.
- ec5f4fd: Server rules now work in projects that have `@types/node` and `@types/express` installed. Type origins named the typings package (`@types/node`) instead of the module (`fs`, `express`), so NGB061, NGB069, NGB076, NGB077, NGB078 and other server rules silently found nothing there. Expect new findings in server code on upgrade.

### Patch Changes

- b2a1df6: Fix false positives found while validating NGB051–NGB100 on ten public projects: a verification result returned through a shorthand property counts as used (NGB090), server-sent event streams are not HTML responses (NGB069), and actions owned by the repository's own owner are reported with low severity and confidence instead of as third-party code (NGB093), and `HttpParams` / `URLSearchParams` objects used only as a request body are not URL parameters (NGB017).
- Updated dependencies [4fdc384]
  - @ngbastion/config@0.4.0
  - @ngbastion/plugin-api@0.4.0

## 0.3.0

### Patch Changes

- @ngbastion/config@0.3.0
  - @ngbastion/plugin-api@0.3.0

## 0.2.0

### Minor Changes

- c4ccb57: Add versioned semantic finding fingerprints, local baseline comparison and status-aware security gates.
- 3eff32d: Add a self-contained offline HTML security report, observed rule evaluation counts, shareable source redaction and an interactive findings explorer.
- a5ecd42: Add rules NGB021–NGB030 (disabled XSRF protection, client-controlled authorization in route guards, missing OAuth state validation, weakened OAuth/OIDC client configuration, authentication cookies set from JavaScript, untrusted HTTP request destinations / client-side path traversal, sensitive data in DOM attributes, on global objects and in navigation state, permissive referrer policy). `encodeURIComponent()` is no longer treated as an HTML sanitizer and `encodeURI()` as no sanitizer at all.
- 7cb7329: Add rules NGB041–NGB050 (unsafe inline state serialization, Host header injection in SSR, insecure session cookie attributes, public production source maps, missing subresource integrity, insecure randomness, static Web Crypto IVs, weak hash algorithms, insecure dependency sources, `document.domain` relaxation). The engine models SSR request headers and Express request values as sources, no longer taints `location.origin`, and memoizes callee/type resolution. Fixes NGB002 false positives on `hasOwnProperty()` and an NGB009 crash on `Object.prototype.toString.call()`.
- 0e2924a: Add rules NGB051–NGB060: mismatched Angular sanitization contexts, unsafe custom Angular sanitizers, runtime template compilation from dynamic input, untrusted base URLs, cross-request state in SSR module scope, pass-through Trusted Types policies, missing OIDC nonce, ID tokens sent as API bearer tokens, JWTs decoded without signature verification in server code and untrusted OAuth redirect URIs. The engine now treats Express `req.body`, `req.path` and `req.cookies` as untrusted, and the plugin API gains `findWorkspaceFiles()`.

### Patch Changes

- Updated dependencies [a5ecd42]
- Updated dependencies [2a03f59]
- Updated dependencies [7cb7329]
- Updated dependencies [0e2924a]
- Updated dependencies [ef02c2c]
- Updated dependencies [a59dcd4]
- Updated dependencies [cc13645]
- Updated dependencies [ce16391]
  - @ngbastion/config@0.2.0
  - @ngbastion/plugin-api@0.2.0

## 0.1.2

### Patch Changes

- 9715e74: `ngbastion --version`, `--help` and the `tool.version` in terminal, JSON and SARIF reports now show the
  installed package version (also `ENGINE_VERSION` in `@ngbastion/core`). 0.1.1 still reported 0.1.0.
- @ngbastion/config@0.1.2
  - @ngbastion/plugin-api@0.1.2

## 0.1.1

### Patch Changes

- @ngbastion/config@0.1.1
  - @ngbastion/plugin-api@0.1.1
