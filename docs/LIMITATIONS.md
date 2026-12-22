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
- **Field-insensitive containers**: a field read from an untyped object or interface-typed DTO
  inherits the taint of the whole object; arrays and `Object.assign` are element-insensitive.
- **Not followed**: values stored in Maps/Sets, closures captured by unrelated callbacks,
  state-management libraries (NgRx, NGXS, Akita, signal stores), `Reflect`/proxies, `eval`-built
  code, dynamic property names, decorators that transform values, Web Workers, iframes of other
  applications.
- **RxJS**: only the operators listed in the docs; others (`scan`, `reduce`,
  `withLatestFrom`, `mergeWith`, custom operators, `interval`/`timer` factories …) stop the trace
  with an `unsupported-construct` diagnostic. `combineLatest`, `forkJoin` and `zip` are modeled element-insensitively.
- **Signals**: `input()`, `input.required()` and `model()` values come from parent bindings, which
  are not followed (reported as unresolved). `effect()` side effects are not modeled as writes.
- **Templates**: inline templates must be static strings; templates built at runtime are skipped
  with a diagnostic. Template expressions are not type-checked; only element/attribute structure
  and user-input bindings are used. Location mapping for inline templates containing escape
  sequences can be off by a few columns.
- **Unmodeled library calls** propagate argument taint with reduced confidence — this can create
  false positives (a library that escapes its input) and the absence of a model can hide others.
- **Validation logic**: only recognized sanitizers, configured `trustedSanitizers` and the guard
  patterns each rule documents are credited. URL rules also evaluate small project validators,
  `asserts` helpers and helpers that return a validated value (up to three nested calls). A check
  must dominate the use, concern the same unmodified value, and compare it with constants or
  configuration. Validation by a caller, in middleware or in RxJS `filter()` is not credited, and an
  allowlist passed to a project function that modifies it is not tracked.
- **Without installed dependencies**, framework APIs are identified from import declarations. This
  is reliable for direct usage but misses types flowing through generic helpers or re-exported
  wrappers (an `unresolved-imports` diagnostic is emitted).

## Rule-specific limitations

### NGB001 — Unsafe HTML trust bypass

- Values coming from component `input()`s or `@Input()`s are reported as unresolved (the parent binding is not followed).
- Data flowing through unmodeled libraries is propagated with reduced confidence; data stored in Maps, global state libraries (NgRx, NGXS) or closures is not followed.
- Validation is credited only when it limits the value to a constant allowlist (`ALLOWED.includes(html)`). Host, scheme or pattern checks do not make markup safe; a sanitizing helper must be listed in `trustedSanitizers`.

Possible false positives:

- HTTP responses from your own trusted CMS are reported (medium confidence). If the backend guarantees sanitized HTML, document an exception with a justification.
- Custom sanitizers are not trusted by default; register them in `trustedSanitizers` after review.

### NGB002 — Unsafe resource trust bypass

- For resource URLs a host allowlist without a protocol check only lowers confidence to medium: `javascript://allowed.example/%0a…` has an allowed host name. Substring and unanchored checks also lower it to medium, validators that are not fully understood to low.
- `bypassSecurityTrustStyle()` is not covered (style injection has a much smaller impact in modern browsers).

Possible false positives:

- Embeds from a trusted provider whose ID comes from the URL (`https://www.youtube.com/embed/${id}`) are reported with reduced confidence; validate the ID format to be explicit.

### NGB003 — DOM injection sink

- Only membership in a constant allowlist counts as validation; host, scheme or pattern checks do not make markup safe.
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

- Membership in a constant list of script URLs suppresses the finding. A host or same-origin check only lowers confidence to medium, because any file on that host (CDN packages, JSONP endpoints, uploads) can still be chosen.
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

- Only guards inside the function containing the sink (or a value it computes) are considered; validation performed by a caller of a redirect helper is not seen.
- A check counts only for the value that is used: a reassignment, or for fields an `await` or project call, between check and use invalidates it.
- Validators that call libraries, keep state or nest more than three calls are not fully understood; the finding is kept with low confidence. So are allowlists whose origin is unknown or that are loaded over HTTP.
- `u.startsWith("/") && !u.startsWith("//")` is accepted as a relative-path check; browsers also treat `/\evil.example` as protocol-relative, so also reject backslashes.

Possible false positives:

- Destinations already validated by a server-side allowlist before reaching the client.
- Weak checks such as `url.includes("example.com")` on a string, `startsWith("https://example.com")` without a trailing slash, or patterns with unescaped dots lower the confidence but are still reported because they are bypassable (`https://evil.example/?example.com`, `https://example.com.evil.example`).

### NGB012 — Unsafe navigation scheme

- Only validation inside the function containing the sink is considered.
- Project validators that are not fully understood (library calls, state, deep nesting) keep the finding with low confidence.
- A host allowlist alone does not fix the scheme: `javascript://allowed.example/%0a…` has an allowed host name.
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

- A value limited to a constant allowlist before the call is not reported; other validation of the pattern is not credited.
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

### NGB051 — Mismatched Angular sanitization context

- The sanitized value is followed through `const` variables only; storing it in a property and trusting it elsewhere is not linked.
- Whether the value is attacker-controlled is not required: NGB001 / NGB002 report the trust bypass when the origin is traced.

Possible false positives:

- `SecurityContext.NONE` on values that are constant or already trusted (`SafeValue`s) is reported; use the value directly instead.

### NGB052 — Unsafe custom Angular sanitizer

- Factories (`useFactory`) and implementations defined in libraries are reported only when the class is visible in the project.
- The quality of genuinely custom sanitization logic is not evaluated; such replacements are reported with low confidence for review.

Possible false positives:

- Test-only providers inside spec files are excluded by the default `exclude` patterns; other test harness modules may be reported.

### NGB053 — Runtime template compilation from dynamic input

- Templates compiled by third-party dynamic-component libraries are not visible.
- Dynamic templates are only exploitable when the JIT compiler is shipped; the rule does not check the build configuration.

Possible false positives:

- Templates assembled at runtime from constant fragments that the engine cannot prove constant (e.g. selected by a lookup) are reported with low confidence.

### NGB054 — Untrusted base URL

- A `<base>` element written into server-rendered HTML by string concatenation is not followed (see NGB069 for reflected server responses).
- `useFactory` dependencies (`deps`) are not traced into the factory's parameters.

Possible false positives:

- Multi-tenant deployments that derive the base from the first path segment are reported only with a bare `/` prefix and low confidence; validate the segment against a tenant list.

### NGB055 — Cross-request state in SSR module scope

- Module state shared through imported objects (`import { store } from …; store.user = u`) is followed only when the declaration is in the same project.
- Third-party libraries with process-wide singletons are not inspected.
- Whether the server process actually serves concurrent users (e.g. prerendering only) is not known; such projects can turn the rule off.

Possible false positives:

- Caches of data that is identical for every user (feature flags, translations) are only reported when named or traced like user data; name-only evidence is low confidence.

### NGB056 — Pass-through Trusted Types policy

- Policies defined in libraries (e.g. DOMPurify, Angular) are not inspected.
- The quality of validation in a policy is not assessed: any branch counts as a check.

Possible false positives:

- Named pass-through policies that are only ever applied to constant strings are safe in practice; restrict them with the `trusted-types` CSP directive and document an exception.

### NGB057 — Missing OIDC nonce

- Validation of the returned `nonce` claim in hand-written callbacks is not checked; only whether one is sent.
- Library configurations (angular-oauth2-oidc `AuthConfig`, angular-auth-oidc-client) generate nonces themselves and are not reported unless the check is explicitly disabled.

Possible false positives:

- Requests whose `nonce` parameter is appended later by another helper are reported; build the request in one place.

### NGB058 — ID token sent as API bearer token

- Tokens stored under a generic name (`token`) are not recognized as ID tokens.
- Whether the backend validates the audience is not visible; a backend that only accepts its own ID tokens (same client) is not exploitable through other clients.

Possible false positives:

- Backends designed around ID tokens of their own client (some Google Cloud and serverless setups) are reported; document an exception.

### NGB059 — JWT decoded without signature verification

- Verification performed by middleware before the handler (e.g. `express-jwt`) is not linked; such handlers are reported if they decode the token again themselves.
- Custom JWT parsing (`JSON.parse(atob(token.split(".")[1]))`) is not recognized.

Possible false positives:

- Handlers behind a verifying gateway / middleware that only read display claims are reported with medium severity; prefer reading the claims the middleware attached (`req.auth`).

### NGB060 — Untrusted OAuth redirect URI

- The identity provider's redirect URI registration is not visible; exact-match providers make the finding unexploitable (confidence is therefore at most medium).
- Return-URL parameters passed through `state` and used after the callback are NGB011 (untrusted redirect), not this rule.

Possible false positives:

- Applications whose identity provider enforces exact redirect URI matching are protected; keep the finding as a defence-in-depth issue or document an exception naming the IdP setting.

### NGB061 — Server-side open redirect

- Validation in middleware that runs before the handler is not seen; a project validator that is not fully understood lowers confidence to low.
- Redirect helpers of other server frameworks (Fastify `reply.redirect`, Nest `@Redirect`) are not modeled.

Possible false positives:

- A reverse proxy that rewrites or blocks external `Location` headers makes the finding unexploitable; document an exception naming that control.

### NGB062 — Permissive Permissions-Policy

- Headers added by a CDN, reverse proxy or framework middleware outside the repository are not visible.
- A missing Permissions-Policy header is not reported (the browser defaults are restrictive).

Possible false positives:

- Applications that deliberately delegate a feature to arbitrary third-party embeds (e.g. a video-conferencing marketplace) are reported; prefer listing the partner origins instead of `*`.

### NGB063 — DOM-clobberable global in a sensitive sink

- Globals passed through functions, services or Angular DI before reaching the sink are not followed.
- Whether attacker HTML can reach the page (and with which attributes) is not assessed; this is a gadget, not a complete exploit chain.
- Globals assigned by a separate inline `<script>` in index.html are not seen and may still be reported.

Possible false positives:

- Configuration injected by the server into a `<script>` before the application loads is not clobberable in practice; if it is assigned outside TypeScript sources, document an exception.

### NGB064 — Untrusted CSS injection

- Template bindings (`[style]="css"`, `[attr.style]`) are not traced.
- Validation of the CSS text (allowlisting properties, parsing) is not recognized; a project sanitizer can be listed in `trustedSanitizers`.

Possible false positives:

- Theme editors that intentionally accept CSS from the signed-in user only affect that user (self-XSS-like); document an exception if CSS is never shared between users.

### NGB065 — Broken or weak cipher

- Algorithm names must be compile-time constants; names read from configuration are not resolved.
- Unauthenticated modes (AES-CBC, AES-CTR without a MAC) are not reported.

Possible false positives:

- Decrypting legacy data for migration is reported; once re-encrypted with AES-GCM the code can be removed or the finding excepted.

### NGB066 — Sensitive data copied to the clipboard

- Values copied with `document.execCommand("copy")` from a selected element are not traced.
- Sensitivity is name- and type-based; secrets with neutral names are not recognized.

Possible false positives:

- Password managers and API-key settings pages copy secrets on purpose when the user clicks "copy"; keep the finding as a reminder to clear the clipboard after a timeout or document an exception.

### NGB067 — Sensitive data sent to analytics

- SDKs wrapped in a project analytics service are only recognized at the SDK call, not at the wrapper.
- Automatic collection (URL capture, autocapture of input fields, session replay recordings) is configured in the SDK and is not analyzed.

Possible false positives:

- Hashed or pseudonymized identifiers named `email` are reported unless the expression visibly hashes or masks them.
- Self-hosted analytics with a data-processing agreement covering personal data may accept e-mail addresses; document an exception.

### NGB068 — Hardcoded cryptographic key

- Keys loaded from bundled JSON / environment files at build time (`environment.ts`) are not followed; NGB018 reports secret-looking values there.
- Constant-ness is followed through `const` variables only, not through class fields or function returns.

Possible false positives:

- Test vectors and demo code are reported unless excluded (`**/*.spec.ts` is excluded by the presets).
- Public keys imported as constants (`spki`) are not reported; private keys and symmetric keys are.

### NGB069 — Reflected XSS in server responses

- Content types set by middleware or in another function are not seen; such responses may be reported although they are not HTML.
- Template engines (`res.render()`) are not analyzed here; server-side template injection is NGB079.

Possible false positives:

- Responses served with `X-Content-Type-Options: nosniff` and a non-HTML type set elsewhere are not exploitable; set the type in the handler to make it visible.

### NGB070 — Timing-unsafe secret comparison

- Password checks (`user.password === req.body.password`) are not reported here: plaintext password storage is the larger problem.
- Secrets that reach the comparison through function calls or class fields with neutral names are not recognized.

Possible false positives:

- Comparisons with values that are not secret despite their names (public key IDs, signature algorithm names) may be reported; rename or except them.

### NGB071 — Service worker scope expansion

- Reverse-proxy configurations (nginx, Apache, CDN rules) are not read.
- Whether the origin actually serves attacker-influenced JavaScript is not assessed; the finding reports the widened precondition.

Possible false positives:

- A wildcard source that in practice only matches the worker script (e.g. a folder that only contains `sw.js`) is reported; narrow the source to the script path.

### NGB072 — Service worker attaches credentials to any origin

- Only inline handler functions are analyzed; handlers defined elsewhere and passed by name are not followed.
- Any destination check is accepted; a check that is present but wrong (substring match) is not detected.
- Workers are found by file name only.

Possible false positives:

- A worker deployed only for an API-only origin, where every request is first-party, is reported; add an explicit origin check to make that guarantee visible.

### NGB073 — SQL injection in server code

- ORM query builders with object conditions are not analyzed (they parameterize values).
- SQL assembled in helper functions is followed only as far as the taint engine follows the flow; dynamic identifiers (table / column names) are accepted only when limited to a constant allowlist, not when matched by a pattern.

Possible false positives:

- A column name checked by a function that is not fully understood (library calls, state) is reported; compare it with a constant list or document an exception.

### NGB074 — Service worker caches unvalidated responses

- Checks in helper functions outside the handler are not followed; any `.ok` / `.status` / `.type` mention counts as a check.
- Workbox strategies and plugins (`CacheableResponsePlugin`) are not analyzed.
- Workers are found by file name only.

Possible false positives:

- Caches whose entries are short-lived or always revalidated still store the bad response for that period; the finding is about the missing check.

### NGB075 — Untrusted worker script

- Blob workers are followed when the Blob and object URL are created inline or in a local `const`.
- Only membership in a constant list of worker URLs is credited; worker URLs checked by host or origin are still reported.

Possible false positives:

- A worker URL chosen from a server response you fully control (configuration API) is reported with medium confidence; pin it to a constant or document an exception.

### NGB076 — Server-side request forgery

- Client instances (`axios.create({ baseURL })` then `api.get(path)`) are not followed; only module-level calls are matched.
- DNS rebinding and redirects to internal hosts after an allowlisted host are not assessed.

Possible false positives:

- Destinations validated by a project function that is not fully understood (library calls, DNS lookups) are reported with low confidence; document an exception.

### NGB077 — Path traversal in server code

- A path part limited to a constant list (`['jpg', 'png'].includes(ext) ? ext : 'jpg'`) is not reported; every other request-controlled part of the path still needs its own check.
- Only request data is considered (not file names from databases or other services).
- Containment checks are recognized by shape; a check that is present but wrong (e.g. `startsWith(base)` without a trailing separator) is accepted.
- Static file middleware (`express.static`) is not analyzed — it confines paths itself.

Possible false positives:

- Paths validated in a helper function before reaching the sink are reported; inline the check or document an exception.

### NGB078 — OS command injection

- Arguments passed to `spawn()` / `execFile()` without a shell are not reported, although option injection (`--upload-pack=…`, `-o`) can still be possible for some programs.
- Process helpers other than `child_process` and `shelljs` (execa, zx `$`) are not modeled.
- Allowlist checks are not recognized; validated values are still reported (document an exception).

Possible false positives:

- Values validated by anything other than a constant allowlist (`COMMANDS.includes(x)`) before reaching the command are reported; prefer `execFile()` with an argument array so the check is not needed.

### NGB079 — Server-side template injection

- Template engines reached through framework adapters (`app.engine`, `consolidate`) are not modeled; `res.render()` with a request-chosen view name is not reported.
- Templates loaded from the database or CMS (stored template injection) are only reported when the HTTP response source is traced.

Possible false positives:

- Engines configured as logic-less with escaping (e.g. Mustache) are less dangerous; the finding still means users can rewrite the page markup.

### NGB080 — NoSQL injection in server code

- Only filters written as object literals (or passed whole) at the call are inspected; filters assembled elsewhere are traced only as a whole.
- Schema-level casting (Mongoose casts to the schema type for many paths, and `sanitizeFilter`) is not evaluated — such queries are reported with the same confidence.
- Validation libraries (zod, class-validator, joi) applied in middleware are not recognized.

Possible false positives:

- Requests validated by a schema middleware that guarantees strings are reported; add an explicit `String()` conversion or document an exception.
- Mongoose `sanitizeFilter: true` makes operator injection ineffective for that query or connection.

### NGB081 — Permissive CORS with credentials

- `Access-Control-Allow-Origin: *` with credentials is not reported: browsers refuse that combination, so it fails closed.
- Allowlist checks in other functions (CORS middleware factories, config objects) are not seen; reflection guarded only elsewhere is reported.
- Reflection without `Access-Control-Allow-Credentials: true` is not reported (it is equivalent to `*`).

Possible false positives:

- APIs that intentionally serve any origin with cookies but expose only public data are reported; drop `credentials` for them.

### NGB082 — Spoofable client IP used for access control

- Checks performed in helper functions that receive the IP as a parameter are not followed.
- Proxy-specific settings (a trusted hop count, `trust proxy: 'loopback'`) make `req.ip` reliable and are not reported; the proxy deployment itself is not visible.
- Rate limiting keyed by these headers (bypassable, but not an authorization decision) is not reported.

Possible false positives:

- Code behind a proxy that strips and rewrites these headers (e.g. Cloudflare-only origins reading `CF-Connecting-IP` with origin firewalling) is not exploitable; document an exception naming that control.

### NGB083 — Cross-site WebSocket hijacking

- Origin checks inside helper functions called from the handler are not seen; mentioning `origin` anywhere in the handler counts as a check.
- Socket.IO servers created with the call form (`require('socket.io')(server)`) and other WebSocket libraries (uWebSockets.js, SockJS) are not analyzed.
- Token-based authentication sent in the first message is safe and not reported; tokens in cookies are treated as cookie authentication.

Possible false positives:

- Servers reachable only from a private network are reported; the network boundary is not visible.

### NGB084 — Session not regenerated after login

- Regeneration performed in a helper or middleware outside the handler is not seen.
- Session libraries with other APIs (Fastify `request.session.set()`, `cookie-session`, JWTs) are not analyzed; `cookie-session` stores data client-side and is not subject to fixation in the same way.
- Passport ≥ 0.6 regenerates sessions in `req.login()`; code that only calls `req.login()` is not reported.

Possible false positives:

- Updating profile data on an already authenticated session (`req.session.user = updatedUser`) is reported; such handlers are not logins — suppress them inline.

### NGB085 — Error details sent to clients

- Errors copied into other variables or wrapped in custom error classes before sending are not followed.
- Error details rendered by frameworks other than Express / Node `http` (Fastify reply, NestJS exception filters) are not analyzed.
- Whether `err.message` is safe depends on where the error was thrown; it is reported with low severity.

Possible false positives:

- Validation errors whose message is written for users (`throw new ValidationError("Email is required")`) are reported when sent as `err.message`; return a curated message or an error code instead.

### NGB086 — Static password-hashing salt

- Salts derived deterministically from user data (e-mail, username) are predictable but not constant and are not reported.
- A random salt generated once at module level and reused for every user is not reported.
- Hashing done by other libraries (node-forge, libsodium wrappers) is not analyzed.

Possible false positives:

- Deriving an application-wide key (not a per-user password hash) from a secret passphrase with a fixed salt is reported; such keys should still use a random salt stored next to the ciphertext.

### NGB087 — Insufficient password-hashing work factor

- Work factors read from environment variables or runtime configuration are not assessed.
- Hashing libraries other than the ones listed are not analyzed.

Possible false positives:

- PBKDF2 used to derive keys from high-entropy secrets (not human passwords) does not need password-grade iteration counts but is still reported; document an exception.

### NGB088 — Insufficient asymmetric key size

- Key sizes of imported keys (`importKey`, PEM files, certificates) are not visible.
- Sizes read from configuration at runtime are not assessed.

Possible false positives:

- Throwaway keys in test helpers outside excluded test folders are reported; exclude those files.

### NGB089 — Truncated authentication tag

- Tag lengths read from configuration at runtime are not assessed.
- Length validation in a caller or a helper function is not seen; the decryptor finding is reported with medium confidence.
- Libraries other than Web Crypto and Node `crypto` (node-forge, sjcl, libsodium wrappers) are not analyzed.

Possible false positives:

- Protocols that mandate a short tag (some IoT / constrained formats) are reported; document an exception.

### NGB090 — Signature verification result ignored

- A result that is read but compared incorrectly (`if (ok !== undefined)`) is not detected.
- `crypto.verify()` with a callback reports its result through the callback, which is not analyzed.
- JWT / JOSE libraries (which throw on failure) are not in scope.

Possible false positives:

- Verification run only for timing or side effects (benchmarks) is reported; such code should not live in production paths.

### NGB091 — Untrusted code in a privileged workflow

- Code executed in a different job via uploaded artifacts is NGB095; reusable workflows called with `uses:` are not followed.
- Environment protection rules (required reviewers) and repository settings that require approval for fork workflows are not visible.
- YAML anchors / aliases and composite actions are not expanded.

Possible false positives:

- Label-gated jobs (`if: contains(github.event.pull_request.labels.*.name, 'safe to test')`) are reported: a maintainer reviews one commit, but the contributor can push a new one before the job checks it out.
- Jobs that only read files of the checkout (no `run:` step) are reported with medium confidence.

### NGB092 — Excessive workflow token permissions

- The repository / organization default token permission ("Read and write" vs "Read") is not visible; missing `permissions:` is therefore low confidence.
- Individual write scopes are not judged; whether a job needs `pull-requests: write` depends on what it does.

Possible false positives:

- Repositories whose default token permission is already read-only are reported for missing `permissions:`; adding an explicit block documents the intent and removes the finding.

### NGB093 — Third-party action not pinned to a commit

- Actions referenced inside composite actions or called reusable workflows are not followed.
- A SHA pin does not prove the commit is reviewed or belongs to the upstream repository (fork commits are reachable too); keep pins updated with Dependabot / Renovate.

Possible false positives:

- Actions owned by your own organization are reported; pin them or accept the risk with an exception.

### NGB094 — Untrusted expression in a workflow script

- Values copied into step outputs or `env` and later expanded with `${{ steps.x.outputs.y }}` / `${{ env.X }}` are not traced.
- `workflow_dispatch` inputs are not treated as untrusted (only users with write access can dispatch).
- Composite actions and reusable workflows are not followed.

Possible false positives:

- Expressions wrapped in a function that cannot produce shell syntax (e.g. `${{ github.event.issue.title != '' }}`) are still reported; move them to `env:` anyway.

### NGB095 — Untrusted artifact in a privileged workflow

- Whether the artifact content is treated strictly as data (e.g. only parsed as JSON and validated) is not analyzed.
- Artifacts downloaded in one job and used in another are reported at the download step only.

Possible false positives:

- Workflows that extract artifacts into an isolated directory (`path: ${{ runner.temp }}/artifacts`) and only read validated data from it are reported with the same severity; document the validation in an exception.

### NGB096 — Development server exposed to the network

- Vite / webpack dev-server configuration files and Docker / devcontainer port mappings are not read.
- Whether the machine is reachable from untrusted networks (firewall, container) is not known.

Possible false positives:

- Containers and devcontainers often need `--host 0.0.0.0` inside the container; the finding is low severity and can be accepted with an exception when ports are only published to localhost.

### NGB097 — Package manager TLS verification disabled

- User-level (`~/.npmrc`) and CI-provided configuration, environment variables (`npm_config_strict_ssl`) and CLI flags are not visible.
- Yarn 2+ `unsafeHttpWhitelist` and per-scope `npmScopes` blocks are not interpreted.

Possible false positives:

- Corporate TLS-intercepting proxies are a common reason; configure the proxy's CA with `cafile=` instead of disabling verification.

### NGB098 — TLS certificate validation disabled

- Custom `checkServerIdentity` callbacks and certificate pinning bypasses are not analyzed.
- Angular dev-server proxy `"secure": false` (development only) is not reported.
- Values set in CI configuration or the deployment environment are not visible.

Possible false positives:

- Code that only talks to a loopback service with a self-signed certificate is reported; trust that certificate explicitly with `ca:` instead.

### NGB099 — Untrusted module federation remote

- Webpack `ModuleFederationPlugin` `remotes` in build configuration and remotes loaded from a manifest fetched at runtime are not traced; only the manifest URL is.
- Manifest JSON content served by a backend is not visible.

Possible false positives:

- Remote URLs from a backend endpoint you control are reported when the HTTP response is the only source (medium confidence); validate them against an allowlist to document the trust decision.

### NGB100 — Untrusted import map

- Import maps served by a backend or injected by SSR templates are not visible.
- Only element variables within one file are correlated.

Possible false positives:

- Maps built from a backend response you control are reported (medium confidence); validate the URLs against an origin allowlist before installing the map.

_Generated from rule metadata in `packages/rules` by `scripts/generate-limitations.mjs`._
