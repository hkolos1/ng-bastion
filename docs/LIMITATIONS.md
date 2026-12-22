# Known limitations

NgBastion reports what its bounded model can establish. This page lists what it cannot. Rule
pages (and `ngbastion explain <ID>`) repeat the rule-specific items below.

**No findings does not mean the application is secure.**

## Scope

- Static analysis only: the application is never built, served or executed. Runtime-only facts
  (deployed HTTP headers, CDN rules, server-side authorization, actual cache behaviour, browser
  extensions) are not observable. Where a rule depends on them it says "not assessed".
- Not a replacement for penetration testing, server-side security reviews or dependency (SCA)
  scanning. Vulnerabilities inside third-party packages are out of scope.

## Engine (data flow)

- **Bounded, not complete**: depth, call sites per parameter, file hops, visited nodes, paths per
  sink and total time are limited. Hitting a limit produces `analysis-incomplete` /
  `analysis-timeout`; other paths may exist.
- **Backward and demand-driven**: only sinks that rules ask about are traced.
- **Context-insensitive fallback**: a parameter without a binding context unions all call sites.
- **Containers**: a field is followed separately only while the object that holds it is visible
  (object literals, spreads, state, tuples; up to four levels). Otherwise it inherits the taint of the
  whole object. Arrays and `Object.assign` are element-insensitive.
- **Not followed**: values stored in Maps/Sets, closures captured by unrelated callbacks,
  NgRx ComponentStore, NGXS, Akita and Elf, `Reflect`/proxies, `eval`-built
  code, dynamic property names, decorators that transform values, Web Workers, iframes of other
  applications.
- **NgRx Store**: creating an action counts as dispatching it. Actions that are never created in visible
  code and slices without a visible reducer are unresolved. Entity adapters, meta-reducers, reducers not
  built with `createReducer`, raw action objects and selectors with props are reported as unsupported.
- **SignalStore**: entity features, `rxMethod`, third-party store features and updaters from libraries
  are reported as unsupported or unresolved.
- **File content**: data read through Node's `fs` is unresolved, even if an attacker chose the path or
  wrote the file earlier.
- **RxJS**: only the operators listed in the docs; others (`expand`, `window`, custom operators,
  `interval`/`timer` factories …) stop the trace with an `unsupported-construct` diagnostic.
  Selecting an element of `combineLatest`, `forkJoin` or `zip` lowers the confidence.
- **Component inputs**: only parents in the scanned project are followed. A component without a visible
  parent stays unresolved, and so do inputs set by the router (`withComponentInputBinding()`),
  `hostDirectives` or the `bindings` option of `createComponent()`. Inputs passed by `ngComponentOutlet`
  are not seen, so a component that also has a parent with constant bindings can look constant. A widely
  reused component can reach the path limit.
- **Signals**: `effect()` side effects are not modeled as writes.
- **Templates**: inline templates must be static strings; templates built at runtime are skipped
  with a diagnostic. Template expressions are evaluated for data flow but not type-checked.
  Location mapping for inline templates containing escape sequences can be off by a few columns.
- **Unmodeled library calls** propagate argument taint with reduced confidence — this can create
  false positives (a library that escapes its input) and the absence of a model can hide others.
- **Validation logic** in separate functions is not interpreted; only recognized sanitizers,
  configured `trustedSanitizers` and the guard patterns each rule documents are credited.
- **Without installed dependencies**, framework APIs are identified from import declarations. This
  is reliable for direct usage but misses types flowing through generic helpers or re-exported
  wrappers (an `unresolved-imports` diagnostic is emitted).

## Rule-specific limitations

### NGB001 — Unsafe HTML trust bypass

- Values coming from component `input()`s or `@Input()`s are reported as unresolved (the parent binding is not followed).
- Data flowing through unmodeled libraries is propagated with reduced confidence; data stored in Maps, global state libraries (NgRx, NGXS) or closures is not followed.
- Validation in a separate function (e.g. an allowlist check) is not recognized as sanitization unless configured in `trustedSanitizers`.

Possible false positives:

- HTTP responses from your own trusted CMS are reported (medium confidence). If the backend guarantees sanitized HTML, document an exception with a justification.
- Custom sanitizers are not trusted by default; register them in `trustedSanitizers` after review.

### NGB002 — Unsafe resource trust bypass

- Allowlist checks performed before the call (e.g. `if (ALLOWED.includes(url))`) are not yet credited; such findings keep their confidence. Use an exception with justification.
- `bypassSecurityTrustStyle()` is not covered (style injection has a much smaller impact in modern browsers).

Possible false positives:

- Embeds from a trusted provider whose ID comes from the URL (`https://www.youtube.com/embed/${id}`) are reported with reduced confidence; validate the ID format to be explicit.

### NGB003 — DOM injection sink

- An untyped receiver is only treated as an element when it is `….nativeElement`; other `any`-typed objects are skipped.
- jQuery/third-party DOM helpers (`$(el).html(v)`) are not modeled.

Possible false positives:

- Markup produced by a trusted rendering library from untrusted input (e.g. a Markdown renderer configured to escape HTML) is reported with reduced confidence because the library call is unmodeled.

### NGB004 — Dynamic code execution

- Indirect references (`const e = eval; e(x)`) are not followed.
- Execution through third-party template engines or `vm`-like libraries is not modeled.

Possible false positives:

- Expressions built only from developer-controlled configuration can still be reported when that configuration is loaded at runtime (HTTP / storage).

### NGB005 — Untrusted dynamic script loading

- Only script elements stored in a local variable or class field are tracked; elements passed through helper functions are not.
- Script tags injected via HTML strings are covered by NGB003, not this rule.

Possible false positives:

- Loader helpers that receive URLs only from your own configuration may be reported with low confidence when that configuration is loaded at runtime.

### NGB006 — Wildcard postMessage origin

- `Worker.postMessage` / `MessagePort.postMessage` are not reported (no target-origin parameter).
- Sensitivity is inferred from names and types; secrets in generically named variables (`value`, `payload`) are only detected when their data flow passes through a sensitive name.

Possible false positives:

- Broadcasting intentionally public, non-sensitive events (resize notifications, analytics pings) to an embedding page with `*` is reported only as low severity / low confidence.

### NGB007 — Missing origin validation

- Handlers registered through helper libraries or stored in variables before registration are not discovered.
- Checks performed in a different function than the read (other than a validator called in the guard condition, or a guard around the delegating call) are not recognized.
- An exact comparison against a value that is itself attacker-controlled is still treated as strict.

Possible false positives:

- Handlers that intentionally accept messages from any origin (public widget APIs) and only process inert data are reported with medium confidence; document an exception explaining why.

### NGB008 — Unverified message source

- Only peers referenced in the same class (or same file outside classes) as the handler are considered.
- The compared value is not verified to be the same peer window; any equality check on `event.source` is accepted.

Possible false positives:

- Handlers that only process messages from one origin that can host exactly one frame may not need a source check; suppress with a justification.

### NGB009 — Unvalidated message payload

- Only handlers on `window` are considered (not MessagePort/Worker/BroadcastChannel).
- Validation must be a guard on the flow (same function as the source or sink) or a call on the data path; validation stored in a flag variable is not recognized.
- The handler parameter must be typed `MessageEvent` or be inferred as one (e.g. inline `addEventListener` callbacks); `any`-typed events are not recognized as sources.

Possible false positives:

- Libraries that validate internally (e.g. a typed RPC layer) are not recognized unless the call appears as a validation guard.

### NGB010 — Overly permissive iframe

- Dynamic `[attr.sandbox]` / `[sandbox]` bindings cannot be assessed and produce an informational diagnostic instead of a finding.
- Whether the framed content is trusted is not known statically; only the shape of the configuration is assessed.
- Iframes created via `Renderer2.createElement` or third-party components are not covered.

Possible false positives:

- Trusted first-party content embedded from a dynamic but allowlisted URL is reported with low confidence when unsandboxed.

### NGB011 — Untrusted redirect

- Only guards inside the function containing the sink are considered; validation performed by a caller of a redirect helper is not seen.
- Validation inside a project function used as a guard (`if (isSafeUrl(u))`) is not analyzed; the finding is kept with low confidence.
- `u.startsWith("/") && !u.startsWith("//")` is accepted as a relative-path check; browsers also treat `/\evil.example` as protocol-relative, so also reject backslashes.

Possible false positives:

- Destinations already validated by a server-side allowlist before reaching the client.
- Weak checks such as `url.includes("example.com")` lower the confidence but are still reported because they are bypassable (`https://evil.example/?example.com`).

### NGB012 — Unsafe navigation scheme

- Only validation inside the function containing the sink is considered.
- Calls to project validation functions in a guard are not analyzed; such findings are kept with low confidence.
- Template bindings are not reported because Angular sanitizes them.

Possible false positives:

- Constant `javascript:void(0)` links are not reported; only dynamic values or dynamic `javascript:` construction are.

### NGB013 — Credential forwarding risk

- Checks performed outside the interceptor (e.g. a separate HttpClient instance via `HttpBackend`) are not seen; such interceptors may still be reported.
- Header names built dynamically are not evaluated.
- CSRF/XSRF token headers are intentionally not reported.

Possible false positives:

- Applications that only ever call a single backend may still be reported; adding an explicit destination check documents that assumption and protects future third-party calls.

### NGB014 — Insecure token storage

- Name-based evidence: credentials stored under neutral names (`localStorage.setItem("a", x)` with an untyped `x`) are not detected.
- Storage wrappers from libraries (ngx-webstorage, localForage, idb) are not modeled.
- Cookies set from JavaScript are not covered by this rule.

Possible false positives:

- Short-lived, audience-restricted tokens may be an accepted trade-off; document it with an exception and an expiry date.

### NGB015 — Sensitive payment data persistence

- Card data stored under neutral names with untyped values is not detected.
- Card data inside forms serialized wholesale (`JSON.stringify(this.form.value)`) is reported only when the form type or flow reveals card fields.
- Server-side storage and logging are out of scope.

Possible false positives:

- A field named `pan` that is not a card number (e.g. a camera pan setting) can be reported; rename it or add a scoped exception.

### NGB016 — Sensitive data logging

- Generic objects (`console.log(user)`) are reported only when their declared type exposes a sensitive property; untyped objects are not inspected.
- Custom logger services are not treated as sinks unless they delegate to a modeled API inside the scanned code.
- Telemetry objects are matched by their conventional global/import names; renamed instances are missed.

Possible false positives:

- Variables named like secrets that hold non-secret values (e.g. a boolean called `token`).
- Logging statements removed from production builds are still reported; consider removing them from source instead.

### NGB017 — Sensitive data in URLs

- URLs assembled in helper functions or with `URL`/`HttpParams` objects passed between functions are not reconstructed.
- Values are judged by names (parameter, variable, property, type) and traced names; an opaque variable like `x` carrying a token is missed.

Possible false positives:

- Protocols that require a token in the URL (e.g. signed download links, password-reset links received by e-mail) are reported; document an exception with the justification.
- Opaque payment references (`paymentToken`, `orderId`) are intentionally not treated as payment data.

### NGB018 — Hardcoded frontend secrets

- Secrets split across several literals, encoded (base64) or fetched at runtime are not detected.
- Only JSON files matching the configured globs are inspected; `.env` files are not read (they are not bundled by the Angular CLI).
- Whether a key is actually privileged cannot be verified offline; validity is never checked against the provider.

Possible false positives:

- Generated identifiers with high entropy assigned to a `secret`-named property in mocks or demo data.
- Test-mode keys are reported with low severity because they still grant access to test data.

### NGB019 — Unsafe CSP / Trusted Types policy

- Production HTTP response headers (CDN, reverse proxy, server config outside the repo) cannot be seen; their absence is reported as "not assessed", never as missing CSP.
- Structured header builders (e.g. helmet `contentSecurityPolicy.directives`) and dynamically built header strings are not evaluated; dynamic values produce an informational diagnostic.
- Report-only policies are ignored because they do not enforce anything.

Possible false positives:

- A meta CSP that is replaced by a stricter header at deploy time is still reported; prefer keeping one source of truth.

### NGB020 — Sensitive SSR transfer cache

- Whether the SSR response is actually cached or shared between users depends on deployment (CDN rules, `Cache-Control`) and cannot be determined statically.
- Cookie-authenticated requests cached by the HTTP transfer cache are not detected: whether a request carries cookies is decided at runtime.
- The body of a custom `filter` function is not evaluated.

Possible false positives:

- Pages rendered per request with `Cache-Control: private, no-store` limit exposure to the requesting user; such findings can be documented as exceptions.
- Public data with personal-sounding names (e.g. a public author `profile`) may be reported with medium confidence.

### NGB021 — Disabled XSRF protection

- The server side is not visible: whether the backend validates the XSRF header, uses SameSite cookies or other CSRF defences cannot be assessed.
- Angular only adds the XSRF header to mutating requests to relative / same-origin URLs; disabling it has no effect on cross-origin APIs, which need server-side CSRF protection anyway.
- Custom `HttpXsrfTokenExtractor` providers that return no token are not detected.

Possible false positives:

- Applications that authenticate exclusively with bearer tokens in headers do not need XSRF tokens; such findings are low confidence.

### NGB022 — Authorization decision from user-controllable state

- Server-side authorization is not visible. A finding does not mean the protected data is exposed; it means the client-side check alone proves nothing.
- Roles decoded from a JWT read from storage are reported (the user can edit the stored token; the signature is only checked by the server).
- Guards built by factories (`roleGuard("admin")`) are analyzed only when the returned function is visible in the factory body.

Possible false positives:

- Applications whose APIs enforce authorization server-side use guards purely for UX; suppress the finding with a justification referencing the server check.

### NGB023 — Missing OAuth state validation

- Flows handled by OAuth libraries (angular-oauth2-oidc, angular-auth-oidc-client, MSAL) are not analyzed here; those libraries validate `state` themselves (see NGB024 for settings that weaken them).
- State handling spread over several services (callback parsing in one class, comparison in another) can be missed when the exchange class neither reads nor compares the parameter.
- Whether the stored state is unguessable and single-use is not assessed.

Possible false positives:

- Backends-for-frontend that validate `state` on the server while the SPA only forwards the code can be reported; suppress with a justification.

### NGB024 — Weakened OAuth/OIDC client configuration

- Configuration loaded at runtime (from JSON files fetched over HTTP, environment variables injected at deploy time) is not visible.
- Values built dynamically (`requireHttps: environment.production`) are not evaluated.
- Identity-provider settings (allowed flows, redirect URI allowlists) are outside the repository and not assessed.

Possible false positives:

- `requireHttps: false` in a configuration used only for local development is reported; keep such configs in development-only environment files and exclude them, or use `requireHttps: "remoteOnly"`.

### NGB025 — Authentication cookie set from JavaScript

- Cookie names built dynamically are only reported when the value is identified as a credential.
- Cookies set through other wrappers or by the server (`Set-Cookie`, see NGB043) are not covered by this rule.

Possible false positives:

- Non-secret cookies that happen to use a credential-like name (e.g. a `token` cookie holding a feature flag) can be reported.

### NGB026 — Untrusted HTTP request destination

- `encodeURIComponent('..')` is still `..`; a single path level can be traversed after encoding. This is accepted as mitigation (one segment can no longer inject `/`).
- Values from HTTP responses, Web Storage and form inputs are not treated as attacker-controlled here (users control their own inputs; response-driven URLs are usually API links).
- Whether the server would accept the forged request (method, CSRF token, authorization) is not visible.

Possible false positives:

- Read-only lookups by route ID (`GET /api/items/${id}`) are low severity and low confidence; they are hidden by the default `minConfidence: medium`.

### NGB027 — Sensitive data in DOM attributes

- Template expressions are classified by identifier names only (no type information inside templates).
- Directive inputs on native elements that share a name with a reflected attribute (`[title]` consumed by a tooltip directive) are treated as attributes.
- Attributes set by third-party components from their inputs are not followed.

Possible false positives:

- Opaque, non-secret identifiers with credential-like names (e.g. a public `tokenId` attribute used for testing selectors) can be reported.

### NGB028 — Sensitive data on global objects

- Globals created through `declare global` + plain `var` declarations in scripts outside the Angular build are not seen.
- Assignments through aliases (`const w: any = window; w.token = …`) are covered only when the alias is typed as `Window`.

Possible false positives:

- Public configuration intentionally exposed on `window` (e.g. a publishable key) can be reported when its name looks like a credential.

### NGB029 — Sensitive data in navigation state

- Angular `Location.go(path, query, state)` and third-party routers are not covered.
- State objects built in another function are classified by their names/types only.

Possible false positives:

- Opaque identifiers with credential-like names (`resetTokenId`) can be reported.

### NGB030 — Permissive referrer policy

- Headers configured outside the repository (CDN, reverse proxy) are not visible; no finding is produced for them.
- Dynamic policy values are not evaluated.

Possible false positives:

- An `unsafe-url` policy on a single element whose destination is your own origin leaks nothing; it is still reported because the setting is fragile.

### NGB031 — Sensitive data in CacheStorage

- Cache keys built dynamically without a constant prefix are not classified.
- Code inside service workers is covered by NGB032, which also analyzes Angular `ngsw-config.json`.
- Whether the application clears the cache on logout (`caches.delete()`) is not verified.

Possible false positives:

- Endpoints matched by name (e.g. a public `/api/orders/statuses` list) can be reported; suppress with a justification.

### NGB032 — Service worker caches user-specific responses

- Workbox configurations (`workbox-config.js`, `registerRoute(...)` strategies) are not analyzed.
- Custom workers are matched by file name; workers with other names are not found.
- Whether the application clears caches on logout is not verified.

Possible false positives:

- Data groups for endpoints that look user-specific but return public data (e.g. `/api/orders/statuses`) can be reported.

### NGB033 — window.open() without noopener

- Popups whose handle is kept (e.g. OAuth or payment popups that use `postMessage`) need the opener and are not reported.
- Dynamic feature strings are treated as not containing `noopener`.

Possible false positives:

- A dynamic URL that always points to your own origin is reported; the impact is nil in that case.

### NGB034 — Untrusted postMessage target origin

- Origins stored in fields or services and used later are followed by the taint engine only for modeled sources; a stored `event.origin` from an earlier message is not followed.
- The payload is classified by names and types only.

Possible false positives:

- Public widgets that deliberately answer any embedder with non-sensitive data are reported with medium severity; document an exception.

### NGB035 — Untrusted dynamic method dispatch

- Dispatch through `Map.get(key)` is not reported (Maps have no prototype keys); only computed member calls are.
- Keys that pass through unmodeled libraries lose confidence or are not followed.

Possible false positives:

- Handler maps created with `Object.create(null)` and frozen are safe from prototype keys but still let the sender pick any handler; the finding is still reported with medium severity.

### NGB036 — Prototype pollution

- Hand-written recursive merge functions are only covered when the nested assignment pattern is visible; recursion depth is not modeled.
- Library versions are not checked: patched lodash versions still pollute through `merge` with `constructor.prototype` paths in some configurations, so all calls are reported.
- HTTP responses and Web Storage are not treated as attacker-controlled here.

Possible false positives:

- Merging a message payload that was already validated by a schema in another function is reported; schema validation is only recognized by NGB009.

### NGB037 — Regular expression injection

- Whether the resulting pattern is exponential is not analyzed; any unescaped untrusted pattern is reported.
- Code shared between browser and SSR is reported with medium severity unless it is in a server file.

Possible false positives:

- Search boxes that intentionally accept regular expressions from the user typing them only affect that user; such findings are low confidence.

### NGB038 — Sensitive form submission target

- Fields are attributed to the closest preceding `<form>` in the template (document order); fields placed after a form closes but before the next one are attributed to the earlier form.
- Forms built with Renderer2 / DOM APIs are not covered; dynamic `form.action = …` assignments are handled by NGB012 (scheme) and NGB011 (redirects).

Possible false positives:

- Intended posts to a payment provider (3-D Secure ACS, hosted payment page) are reported with low confidence; document an exception.

### NGB039 — JSONP request

- Hand-written JSONP (creating `<script src="…?callback=…">`) is covered by NGB005, not this rule.
- `withJsonpSupport()` / `HttpClientJsonpModule` registrations without visible `jsonp()` calls are not reported.

Possible false positives:

- Legacy first-party JSONP endpoints on the same origin are reported with low confidence.

### NGB040 — Plaintext network transport

- URLs assembled from configuration that is not a constant (`environment.apiUrl` with a non-constant value, runtime config files) are only covered through the environment-file check.
- The serving protocol of the application itself (HTTP vs HTTPS, HSTS) is not visible.

Possible false positives:

- Internal hostnames that are only reachable on a trusted network (e.g. `http://intranet-api`) are reported; they still travel unencrypted.

### NGB041 — Unsafe inline state serialization

- Strings assembled across several functions or in templates outside TypeScript (e.g. EJS views) are not followed.
- Browser-only code that sets a live script element's `textContent` is not reported (no HTML parsing happens there).

Possible false positives:

- Values that can never contain `<` (numbers, booleans, enums) serialized this way are reported with medium confidence when their origin is not resolved.

### NGB042 — Host header injection in SSR

- Proxy configuration (`app.set('trust proxy', …)`) and Angular's host allowlisting in the SSR engine (`allowedHosts`) are not evaluated; a finding may be unexploitable if the deployment already rejects unknown hosts.
- Headers copied into objects or services before use are followed only as far as the taint engine models the flow.

Possible false positives:

- Deployments behind a proxy that overwrites `Host` with a fixed value are not exploitable; document an exception that names the proxy setting.

### NGB043 — Insecure session cookie attributes

- Cookies set by frameworks or middleware (e.g. `express-session` configuration) are not analyzed.
- Cookie names that are not constant are not classified.

Possible false positives:

- A `token` cookie that intentionally must be readable by client code (not a session credential) can be reported; rename it or document an exception.

### NGB044 — Public production source maps

- Whether the generated `.map` files are actually deployed (and served) is not visible; hidden maps copied to the web root are still downloadable.
- Builders other than the Angular application / browser builders and custom webpack configs are not analyzed.

Possible false positives:

- Teams that intentionally publish source maps (open-source applications) can disable this rule.

### NGB045 — Missing subresource integrity

- Scripts injected by tag managers or other scripts at runtime are not visible.
- Whether the `integrity` hash matches the current file is not verified.
- Dynamic script URLs are handled by NGB005 (untrusted script loading).

Possible false positives:

- Version-pinned URLs on a CDN you control are still reported; SRI is cheap insurance there too.

### NGB046 — Insecure randomness for security values

- Random values passed to other functions before being named are only classified by the enclosing function name.
- Third-party random libraries (e.g. `nanoid/non-secure`, `random-js` with a Math.random engine) are not recognized.

Possible false positives:

- Non-security identifiers that use security words (e.g. a UI `stateKey` for animations) can be reported; rename or document.

### NGB047 — Static IV in Web Crypto encryption

- IVs derived deterministically from data (counters, hashes of the plaintext) are not recognized as reused.
- Encryption through libraries (crypto-js, node-forge, libsodium wrappers) is not analyzed.

Possible false positives:

- A key that is itself used only once (fresh random key per message) makes a fixed IV harmless; such designs are rare and are still reported.

### NGB048 — Weak hash algorithm

- Digests whose purpose is not visible in names (passed straight into a helper with a neutral name) are not reported.
- Strong hashes used for password storage on the client (SHA-256 of a password) are not reported by this rule.

Possible false positives:

- A value named like a secret that is only used as a non-security cache key can be reported.

### NGB049 — Insecure dependency source

- The lockfile content is not parsed; its presence only lowers confidence.
- Known-vulnerable or malicious package versions are out of scope (use `npm audit` / an SCA tool).

Possible false positives:

- Forked dependencies on a Git branch you control are reported; pin them to a commit SHA to remove the finding.

### NGB050 — document.domain relaxation

- Third-party scripts that set `document.domain` are not visible.
- Reading `document.domain` is not reported.

Possible false positives:

- Legacy integrations that still require cross-subdomain scripting are reported; plan their migration to `postMessage`.

_Generated from rule metadata in `packages/rules` by `scripts/generate-limitations.mjs`._
