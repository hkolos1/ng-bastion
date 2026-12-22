---
title: Limitations
description: What NgBastion 0.1 does not analyze, and where false positives and false negatives can come from.
---

NgBastion reports the patterns it models. The following are known gaps.

## Analysis scope

- Static analysis only: runtime behaviour, server responses and deployment configuration are not observed. Response headers such as CSP are assessed only when they appear in the repository (`index.html`, constant header values in server code, hosting configs); otherwise CSP is reported as not assessed.
- Component `input()`, `model()` and `@Input()` values are followed only to parents in the scanned project. Without a visible parent, or when the router, `hostDirectives` or `createComponent()` bindings set them, they stay unresolved. `ngComponentOutlet` inputs are not seen.
- RxJS support is limited to the operators listed in [Security engine](/docs/security-engine/#rxjs). Other operators (for example `expand`, `window`) stop traces. Selecting an element of `combineLatest`, `forkJoin` or `zip` lowers confidence.
- NgRx Store: creating an action counts as dispatching it; entity adapters, meta-reducers and reducers not built with `createReducer` are not modeled. SignalStore: entity features, `rxMethod` and third-party features are not modeled.
- Other state libraries (ComponentStore, NGXS, Akita, Elf), `Map`/`Set` contents, closures captured in callbacks invoked by libraries, and dependency-injection tokens providing values are not followed.
- Arrays and spread objects are element-insensitive (approximations lower confidence).
- Validation is credited only when a check dominates the sink, concerns the same unmodified value and compares it with constants or configuration. Small project validators are evaluated (up to three nested calls); others only lower confidence. Validation by a caller, in middleware or in RxJS `filter()` is not credited.
- Third-party DOM helpers (jQuery, custom renderers), MessagePort/Worker/BroadcastChannel messaging, and storage wrappers (localForage, idb) are not modeled.

## Potential false positives

- HTTP responses from your own backend are treated as untrusted (medium trust). If the backend guarantees sanitized content, document an exception.
- Name-based sensitivity (tokens, card data, secrets in NGB006, NGB014–NGB018, NGB020, NGB025, NGB027–NGB029, NGB031, NGB034, NGB040) can match values that are not sensitive.
- Calls into unmodeled libraries propagate taint from their arguments with reduced confidence.

## Potential false negatives

- Sensitive values stored under neutral names without type information.
- Data flowing through unsupported operators, untyped `any` events, or code outside the configured projects.
- Traces cut by analysis limits (reported as `analysis-incomplete`).

## Performance

Each Angular project is analyzed in one TypeScript program. Traces are cached per sink and bounded by the [limits](/docs/configuration/#limits); very large monorepos may need higher limits or `--project` to scan apps separately.
