# @ngbastion/rules

## 0.4.0

### Minor Changes

- dac8dc3: Fewer false positives from validated values. URL rules (NGB002, NGB011, NGB012, NGB013, NGB026, NGB034, NGB054, NGB060, NGB061, NGB076) now credit exact allowlists (arrays, Sets, Maps, object keys, `indexOf`, `switch` and `===` chains) and evaluate project validators, type predicates, assertion helpers and helpers that return a validated URL, across files. A value limited to a constant list, including `LIST.includes(x) ? x : fallback`, is no longer reported by any source-to-sink rule that shares this check (NGB001-NGB005, NGB035, NGB037, NGB077 and other server rules). Checks must dominate the use, concern the same unmodified value and use a trusted allowlist. Validators that prove nothing, inverted checks, patterns with unescaped dots and origin prefixes without a trailing slash no longer suppress or hide findings.
- ec5f4fd: Server rules now work in projects that have `@types/node` and `@types/express` installed. Type origins named the typings package (`@types/node`) instead of the module (`fs`, `express`), so NGB061, NGB069, NGB076, NGB077, NGB078 and other server rules silently found nothing there. Expect new findings in server code on upgrade.
- 8334f16: Add rules NGB131–NGB140 for Angular apps shipped with Electron, Capacitor or Cordova: weakened renderer isolation, disabled web security, unchecked `shell.openExternal()` URLs, generic IPC exposed to the page, permission and certificate handlers that accept everything, cleartext traffic, wildcard navigation, credentials in unencrypted mobile storage, and web view debugging in release builds. Electron main and preload scripts outside the Angular tsconfig are analyzed too.
- e7ad640: Add NGB101–NGB110 for XSS in the Angular and UI-library ecosystem: reusable trust-bypass pipes, weakened DOMPurify options, markdown rendered as trusted HTML, disabled rich-text sanitization, untrusted HTML in dialogs, tooltips, jQuery / D3, map popups, grid renderers and Blob documents, and static CSP nonces.
- 6f4bc50: Add rules NGB121–NGB130: permissive Firebase security rules, admin credentials in browser code, AI provider keys exposed in the browser, GraphQL injection, catastrophic regular expressions on untrusted input, disabled Angular SSR host allowlist, committed registry credentials, secrets in Docker builds, nginx alias path traversal, and missing clickjacking protection.
- 5ffd1b1: Add ten rules for the Node / Express code of Angular SSR servers and BFFs: XML external entities (NGB141), unsafe deserialization (NGB142), archive path traversal (NGB143), unsafe file uploads (NGB144), JWT lifetime not enforced (NGB145), mass assignment (NGB146), static file servers exposing project files (NGB147), disabled security headers (NGB148), disabled GraphQL server protections (NGB149) and untrusted reverse-proxy targets (NGB150).
- 6671082: Add ten rules for authentication, identity and client state (NGB111–NGB120): route guards that always allow, auth libraries that persist tokens in localStorage or attach them to any origin, the OAuth password grant and client secrets in browser code, sensitive NgRx / NGXS state in Web Storage, state devtools in production, auth library debug logging, WebAuthn ceremonies without a server challenge, and session replay without masking.

### Patch Changes

- 4fdc384: New package `@ngbastion/eslint-plugin`: NgBastion findings in ESLint 9 and 10, and therefore in VS Code and WebStorm. `configs.recommended` and `configs.strict` follow the NgBastion presets, each rule is an ESLint rule, and all rules share one cross-file analysis per TypeScript program. After an edit only the open file is analyzed, still tracing data through the whole program.
  
  `@ngbastion/core` adds `scanProgram()` to analyze an existing `ts.Program` synchronously, `@ngbastion/config` adds `resolveConfigSync()` for presets, and rules can declare `wholeProgram` when they depend on index entries of other files. File lookups by rules are faster.
- b2a1df6: Fix false positives found while validating NGB051–NGB100 on ten public projects: a verification result returned through a shorthand property counts as used (NGB090), server-sent event streams are not HTML responses (NGB069), and actions owned by the repository's own owner are reported with low severity and confidence instead of as third-party code (NGB093), and `HttpParams` / `URLSearchParams` objects used only as a request body are not URL parameters (NGB017).
- Updated dependencies [4fdc384]
  - @ngbastion/plugin-api@0.4.0

## 0.3.0

### Minor Changes

- 84ff6b2: Expose the reusable HTML document renderer and TypeScript literal check used by the website’s local snippet analysis.

### Patch Changes

- @ngbastion/plugin-api@0.3.0

## 0.2.0

### Minor Changes

- a5ecd42: Add rules NGB021–NGB030 (disabled XSRF protection, client-controlled authorization in route guards, missing OAuth state validation, weakened OAuth/OIDC client configuration, authentication cookies set from JavaScript, untrusted HTTP request destinations / client-side path traversal, sensitive data in DOM attributes, on global objects and in navigation state, permissive referrer policy). `encodeURIComponent()` is no longer treated as an HTML sanitizer and `encodeURI()` as no sanitizer at all.
- 2a03f59: Add rules NGB031–NGB040: sensitive data in CacheStorage, service worker caching of user-specific responses (`ngsw-config.json` and custom workers), `window.open()` without noopener, untrusted postMessage target origins, untrusted dynamic method dispatch, prototype pollution, regular expression injection, sensitive form submission targets, JSONP requests and plaintext network transport.
- 7cb7329: Add rules NGB041–NGB050 (unsafe inline state serialization, Host header injection in SSR, insecure session cookie attributes, public production source maps, missing subresource integrity, insecure randomness, static Web Crypto IVs, weak hash algorithms, insecure dependency sources, `document.domain` relaxation). The engine models SSR request headers and Express request values as sources, no longer taints `location.origin`, and memoizes callee/type resolution. Fixes NGB002 false positives on `hasOwnProperty()` and an NGB009 crash on `Object.prototype.toString.call()`.
- 0e2924a: Add rules NGB051–NGB060: mismatched Angular sanitization contexts, unsafe custom Angular sanitizers, runtime template compilation from dynamic input, untrusted base URLs, cross-request state in SSR module scope, pass-through Trusted Types policies, missing OIDC nonce, ID tokens sent as API bearer tokens, JWTs decoded without signature verification in server code and untrusted OAuth redirect URIs. The engine now treats Express `req.body`, `req.path` and `req.cookies` as untrusted, and the plugin API gains `findWorkspaceFiles()`.
- ef02c2c: Add rules NGB061–NGB070: server-side open redirect, permissive Permissions-Policy, DOM-clobberable global in a sensitive sink, untrusted CSS injection, broken or weak cipher, sensitive data copied to the clipboard, sensitive data sent to analytics, hardcoded cryptographic key, reflected XSS in server responses, timing-unsafe secret comparison.
- a59dcd4: Add rules NGB071–NGB080: service worker scope expansion, service worker attaches credentials to any origin, SQL injection in server code, service worker caches unvalidated responses, untrusted worker script, server-side request forgery, path traversal in server code, OS command injection, server-side template injection, noSQL injection in server code.
- cc13645: Add rules NGB081–NGB090: permissive CORS with credentials, spoofable client IP used for access control, cross-site WebSocket hijacking, session not regenerated after login, error details sent to clients, static password-hashing salt, insufficient password-hashing work factor, insufficient asymmetric key size, truncated authentication tag, signature verification result ignored.
- ce16391: Add rules NGB091–NGB100: untrusted code in a privileged workflow, excessive workflow token permissions, third-party action not pinned to a commit, untrusted expression in a workflow script, untrusted artifact in a privileged workflow, development server exposed to the network, package manager TLS verification disabled, TLS certificate validation disabled, untrusted module federation remote, untrusted import map.

### Patch Changes

- Updated dependencies [7cb7329]
- Updated dependencies [0e2924a]
  - @ngbastion/plugin-api@0.2.0

## 0.1.2

### Patch Changes

- @ngbastion/plugin-api@0.1.2

## 0.1.1

### Patch Changes

- b8ffb6f: Rule documentation, `--help` and SARIF/JSON report links now point to https://ngbastion.web.app
  (ngbastion.dev was never live).
- @ngbastion/plugin-api@0.1.1
