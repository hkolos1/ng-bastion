# @ngbastion/plugin-api

## 0.4.0

### Minor Changes

- 4fdc384: New package `@ngbastion/eslint-plugin`: NgBastion findings in ESLint 9 and 10, and therefore in VS Code and WebStorm. `configs.recommended` and `configs.strict` follow the NgBastion presets, each rule is an ESLint rule, and all rules share one cross-file analysis per TypeScript program. After an edit only the open file is analyzed, still tracing data through the whole program.
  
  `@ngbastion/core` adds `scanProgram()` to analyze an existing `ts.Program` synchronously, `@ngbastion/config` adds `resolveConfigSync()` for presets, and rules can declare `wholeProgram` when they depend on index entries of other files. File lookups by rules are faster.

## 0.3.0

No changes in this release.

## 0.2.0

### Minor Changes

- 7cb7329: Add rules NGB041–NGB050 (unsafe inline state serialization, Host header injection in SSR, insecure session cookie attributes, public production source maps, missing subresource integrity, insecure randomness, static Web Crypto IVs, weak hash algorithms, insecure dependency sources, `document.domain` relaxation). The engine models SSR request headers and Express request values as sources, no longer taints `location.origin`, and memoizes callee/type resolution. Fixes NGB002 false positives on `hasOwnProperty()` and an NGB009 crash on `Object.prototype.toString.call()`.
- 0e2924a: Add rules NGB051–NGB060: mismatched Angular sanitization contexts, unsafe custom Angular sanitizers, runtime template compilation from dynamic input, untrusted base URLs, cross-request state in SSR module scope, pass-through Trusted Types policies, missing OIDC nonce, ID tokens sent as API bearer tokens, JWTs decoded without signature verification in server code and untrusted OAuth redirect URIs. The engine now treats Express `req.body`, `req.path` and `req.cookies` as untrusted, and the plugin API gains `findWorkspaceFiles()`.

## 0.1.2

No changes in this release.

## 0.1.1

No changes in this release.
