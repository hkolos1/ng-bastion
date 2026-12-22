# ngbastion

## 0.4.0

### Minor Changes

- 150 rules, data flow through component inputs and state stores, and an ESLint plugin.
  
  - **Fixed:** server rules (NGB061, NGB069, NGB076, NGB077, NGB078 and others) silently found nothing in projects with `@types/node` and `@types/express` installed. Expect new findings in server code after upgrading.
  - 50 new rules, NGB101–NGB150: UI libraries, identity and client state, backend services and AI SDKs, Electron / Capacitor / Ionic, and server / BFF code.
  - Values are followed through `@Input()` / `input()` / `model()`, more RxJS operators, NgRx Store and SignalStore.
  - Allowlists, same-origin checks and small project validators are credited when they are proven to hold.
  - New package `@ngbastion/eslint-plugin` shows the same findings in ESLint 9 / 10 and in editors.
  - Scans take longer, mostly because of the new rules: 3.5 s before and 4.7 s now on a mid-size Nx project.

### Patch Changes

- Updated dependencies [dac8dc3]
- Updated dependencies [f8e7985]
- Updated dependencies [4fdc384]
- Updated dependencies [ec5f4fd]
- Updated dependencies [8334f16]
- Updated dependencies [e7ad640]
- Updated dependencies [6f4bc50]
- Updated dependencies [5ffd1b1]
- Updated dependencies [6671082]
- Updated dependencies [b2a1df6]
  - @ngbastion/rules@0.4.0
  - @ngbastion/core@0.4.0
  - @ngbastion/config@0.4.0
  - @ngbastion/plugin-api@0.4.0

## 0.3.0

### Minor Changes

- 84ff6b2: Expose the reusable HTML document renderer and TypeScript literal check used by the website’s local snippet analysis.

### Patch Changes

- Updated dependencies [84ff6b2]
  - @ngbastion/rules@0.3.0
  - @ngbastion/config@0.3.0
  - @ngbastion/core@0.3.0
  - @ngbastion/plugin-api@0.3.0

## 0.2.0

### Minor Changes

- c4ccb57: Add versioned semantic finding fingerprints, local baseline comparison and status-aware security gates.
- 3eff32d: Add a self-contained offline HTML security report, observed rule evaluation counts, shareable source redaction and an interactive findings explorer.
- ee8728c: Classify finding and trace locations against a local Git revision and compare two saved JSON reports.

### Patch Changes

- Updated dependencies [c4ccb57]
- Updated dependencies [3eff32d]
- Updated dependencies [a5ecd42]
- Updated dependencies [2a03f59]
- Updated dependencies [7cb7329]
- Updated dependencies [0e2924a]
- Updated dependencies [ef02c2c]
- Updated dependencies [a59dcd4]
- Updated dependencies [cc13645]
- Updated dependencies [ce16391]
  - @ngbastion/core@0.2.0
  - @ngbastion/rules@0.2.0
  - @ngbastion/config@0.2.0
  - @ngbastion/plugin-api@0.2.0

## 0.1.2

### Patch Changes

- 9715e74: `ngbastion --version`, `--help` and the `tool.version` in terminal, JSON and SARIF reports now show the
  installed package version (also `ENGINE_VERSION` in `@ngbastion/core`). 0.1.1 still reported 0.1.0.
- Updated dependencies [9715e74]
  - @ngbastion/core@0.1.2
  - @ngbastion/config@0.1.2
  - @ngbastion/plugin-api@0.1.2
  - @ngbastion/rules@0.1.2

## 0.1.1

### Patch Changes

- b8ffb6f: Rule documentation, `--help` and SARIF/JSON report links now point to https://ngbastion.web.app
  (ngbastion.dev was never live).
- Updated dependencies [b8ffb6f]
  - @ngbastion/rules@0.1.1
  - @ngbastion/config@0.1.1
  - @ngbastion/core@0.1.1
  - @ngbastion/plugin-api@0.1.1
