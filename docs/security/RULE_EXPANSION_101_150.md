# Rule expansion: NGB101–NGB150

Fifty rules in five batches: UI libraries around Angular (F), identity and client state (G), backend
services, AI SDKs and deployment configuration (H), desktop and mobile shells (I), and server / BFF code
(J). Every candidate was checked against NGB001–NGB100, against the current behaviour of the library it
concerns, and against what a local static analysis can observe.

| ID | Rule | Category | Decision |
|---|---|---|---|
| NGB101 | Reusable trust-bypass pipe or helper | angular-xss | kept; reports the pipe itself, traced values stay with NGB001 / NGB002 |
| NGB102 | Weakened DOMPurify configuration | angular-xss | kept; `ALLOWED_URI_REGEXP` is evaluated against `javascript:` |
| NGB103 | Markdown rendered as trusted raw HTML | angular-xss | narrowed: the output must reach a trust bypass or raw DOM sink, because `[innerHTML]` is sanitized |
| NGB104 | Rich-text editor sanitization disabled | angular-xss | kept |
| NGB105 | Untrusted HTML in UI components | angular-xss | narrowed: ngx-toastr `enableHtml` and Highcharts `useHTML` dropped because both libraries filter |
| NGB106 | Untrusted HTML in jQuery or D3 | angular-xss | kept |
| NGB107 | Untrusted HTML in map popups | angular-xss | kept |
| NGB108 | Grid cell renderer returns unescaped HTML | angular-xss | kept |
| NGB109 | Untrusted document in a same-origin Blob URL | angular-xss | kept; downloads, images and sandboxed frames excluded |
| NGB110 | Static CSP nonce | security-config | kept; placeholders excluded |
| NGB111 | Route guard that always allows navigation | navigation-auth | kept; guards with side effects are skipped |
| NGB112 | Auth library persists tokens in localStorage | sensitive-data | kept; NGB014 covers direct storage calls only |
| NGB113 | Auth library attaches tokens to any origin | navigation-auth | kept; NGB013 covers hand-written interceptors only |
| NGB114 | Password grant used from the browser | navigation-auth | kept |
| NGB115 | OAuth client secret used in browser code | navigation-auth | narrowed: needs a token request or library configuration; literals stay with NGB018 |
| NGB116 | Sensitive store state persisted in the browser | sensitive-data | kept |
| NGB117 | State devtools enabled in production | security-config | kept; documented production gates are accepted |
| NGB118 | Auth library logs tokens or personal data | sensitive-data | **replaced** router tracing: Angular strips it from production builds |
| NGB119 | WebAuthn ceremony without a server-verified challenge | navigation-auth | narrowed: `userVerification` dropped (valid for second factors), `prf` ceremonies excluded |
| NGB120 | Session replay or telemetry without masking | sensitive-data | kept |
| NGB121 | Permissive Firebase security rules | security-config | kept; public reads only for all documents or personal-data names |
| NGB122 | Admin credentials in browser code | sensitive-data | kept; decodes the role claim, adds to NGB018 |
| NGB123 | AI provider key exposed in the browser | sensitive-data | kept |
| NGB124 | GraphQL document built from untrusted input | navigation-auth | kept |
| NGB125 | Catastrophic regular expression on untrusted input | security-config | narrowed to provably exponential expressions |
| NGB126 | Angular SSR host allowlist disabled | ssr | kept; option names checked against `@angular/ssr` |
| NGB127 | Registry credential committed in package manager config | supply-chain | kept |
| NGB128 | Secret in Docker build arguments or environment | supply-chain | kept |
| NGB129 | nginx alias path traversal | security-config | narrowed to prefix locations |
| NGB130 | Missing clickjacking protection | security-config | kept |
| NGB131 | Electron renderer isolation weakened | security-config | kept |
| NGB132 | Electron web security disabled | security-config | kept |
| NGB133 | Untrusted URL opened with Electron shell.openExternal | navigation-auth | kept |
| NGB134 | Generic Electron IPC exposed to the page | security-config | widened to channel pass-through wrappers |
| NGB135 | Electron permission handler grants everything | security-config | kept |
| NGB136 | Electron certificate validation bypassed | security-config | kept; NGB098 covers Node TLS |
| NGB137 | Mobile app allows cleartext or mixed content | security-config | kept; includes the Android manifest |
| NGB138 | Mobile web view allows navigation to any site | security-config | kept |
| NGB139 | Credentials in unencrypted mobile storage | sensitive-data | kept; NGB014 covers Web Storage and IndexedDB |
| NGB140 | Web view debugging enabled in release builds | security-config | kept |
| NGB141 | XML external entity expansion enabled | ssr | narrowed to `libxmljs`; pure JavaScript parsers do not expand external entities |
| NGB142 | Unsafe deserialization | ssr | kept |
| NGB143 | Archive extraction path traversal | ssr | kept |
| NGB144 | Unsafe file upload handling | ssr | narrowed: `multer` strips folders unless `preservePath` is set |
| NGB145 | JWT lifetime not enforced | ssr | kept; NGB059 covers missing verification |
| NGB146 | Mass assignment from the request body | ssr | kept |
| NGB147 | Static file server exposes project files | ssr | kept |
| NGB148 | Security headers explicitly disabled | ssr | narrowed: silent when the header is visibly set elsewhere |
| NGB149 | GraphQL server protections disabled | ssr | widened to disabled CSRF prevention and stack traces |
| NGB150 | Untrusted reverse-proxy target | ssr | kept; NGB076 does not cover proxies |

## Defaults

`recommended` enables all of them as errors except these context-dependent or heuristic rules, which only
warn: NGB101, NGB103, NGB108, NGB111, NGB116, NGB117, NGB120, NGB128, NGB130, NGB135, NGB139, NGB140, NGB144, NGB146, NGB148, NGB149.

## Validation on public projects

Ten public Angular projects (twelve scan roots: web apps, an Nx monorepo, an Electron app, an Ionic app and
two Express / Node servers) were scanned without installing their dependencies, with every rule enabled and
`minConfidence: low`. No rule crashed. The findings of NGB051–NGB150 were reviewed by hand (NGB093 as a
group, by action owner). This was the first such review for NGB051–NGB100.

False positives found and fixed, each with a regression test:

- NGB017 reported form-encoded request bodies (`HttpParams`, `URLSearchParams`) as URL parameters.
- NGB069 treated server-sent event streams as HTML responses.
- NGB090 missed that a result returned as `{ verified }` is used.
- NGB093 reported actions of the repository's own owner as third-party code.
- NGB119 reported local key derivation with the `prf` extension.
- NGB144 reported file names whose extension comes from a server-side table.

- NGB142 treated the content of a file as attacker-controlled when only its path was.
- NGB017 reported every field of an object that also has a `password` field.
- URL rules reported destinations limited by an allowlist, a same-origin check or a project validator.

Missed findings that were fixed:

- Server rules found nothing when `@types/node` and `@types/express` were installed.
- Configuration rules ignored every file of a checkout below a folder named `tmp`, `dist` or `coverage`.

Ten projects do not establish a false-positive rate. They were scanned without `node_modules`, so results
with installed dependencies can differ.
