import { defineRule, type RuleFinding } from '@ngbastion/plugin-api';
import { objectProp } from '../shared/http.js';
import { devOnly, isFalse, libraryCall, objectsOf } from '../shared/library-config.js';

/** Devtools registration → the option that restricts or disables it. */
const DEVTOOLS: { module: RegExp; names: string[]; option: string; library: string; fix: string }[] = [
  { module: /^@ngrx\/store-devtools$/, names: ['provideStoreDevtools', 'StoreDevtoolsModule.instrument'], option: 'logOnly', library: 'NgRx Store Devtools', fix: 'logOnly: !isDevMode()' },
  { module: /^@ngxs\/devtools-plugin$/, names: ['withNgxsReduxDevtoolsPlugin', 'NgxsReduxDevtoolsPluginModule.forRoot'], option: 'disabled', library: 'NGXS Redux Devtools plugin', fix: 'disabled: !isDevMode()' },
];

export const ngb117 = defineRule({
  meta: {
    id: 'NGB117',
    name: 'State devtools enabled in production',
    category: 'security-config',
    defaultSeverity: 'low',
    cwe: ['CWE-489'],
    docs: {
      description:
        'Reports NgRx Store Devtools (`provideStoreDevtools()`, `StoreDevtoolsModule.instrument()`) and the NGXS devtools plugin registered without anything that limits them to development: no `isDevMode()` / `environment.production` condition, no development-only environment file and no `logOnly` (NgRx) or `disabled` (NGXS) option.',
      rationale:
        'The devtools connection streams every action and the complete store — profile data, tokens, unreleased features — to the Redux DevTools browser extension, and accepts commands back: dispatching actions, importing a state, time travel. In production that hands an inspection and manipulation interface to any extension speaking the protocol and to anyone at an unlocked device. Neither library disables itself in production builds.',
      patterns: [
        '`provideStoreDevtools(…)` / `StoreDevtoolsModule.instrument(…)` (`@ngrx/store-devtools`) with no arguments or an options object without `logOnly`, or with `logOnly: false`',
        '`withNgxsReduxDevtoolsPlugin(…)` / `NgxsReduxDevtoolsPluginModule.forRoot(…)` (`@ngxs/devtools-plugin`) without `disabled`, or with `disabled: false`',
        'Accepted gates: an enclosing `if` / ternary / `&&` on `isDevMode()`, `ngDevMode`, `environment.*`; files replaced by the production `fileReplacements` in angular.json; `environment*.ts` with `production: false`; `*.dev.ts` / `*.development.ts`',
      ],
      limitations: [
        'Any value other than the literal `false` for `logOnly` / `disabled` is accepted without evaluation.',
        '`logOnly` still exposes the state to the extension; it is accepted because it is the documented NgRx setup.',
        'Devtools of other state libraries are not checked.',
      ],
      falsePositives: [
        'Devtools stored in a variable that is only used in a development branch elsewhere, or files swapped by a custom builder, are reported.',
      ],
      remediation:
        'Set `logOnly: !isDevMode()` (NgRx) or `disabled: !isDevMode()` (NGXS), or register the devtools only in development: `isDevMode() ? provideStoreDevtools() : []`. To keep the code out of the bundle, provide it from an environment file that production builds replace.',
      example: {
        unsafe: `providers: [provideStore(reducers), provideStoreDevtools({ maxAge: 25 })]`,
        safe: `providers: [provideStore(reducers), provideStoreDevtools({ maxAge: 25, logOnly: !isDevMode() })]`,
      },
      references: [
        { title: 'NgRx — Store Devtools installation', url: 'https://ngrx.io/guide/store-devtools/install' },
        { title: 'NgRx — Excluding Store Devtools in production', url: 'https://ngrx.io/guide/store-devtools/recipes/exclude' },
        { title: 'NGXS — Devtools plugin', url: 'https://www.ngxs.io/plugins/devtools' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    for (const call of ctx.index.calls) {
      const lib = libraryCall(ctx, call);
      const d = lib && DEVTOOLS.find((x) => x.module.test(lib.module) && x.names.includes(lib.name));
      if (!d) continue;
      const options = objectsOf(ctx, call.arguments[0]);
      if (call.arguments.length && !options.length) continue; // options not visible
      const limited = options.some((o) => {
        const v = objectProp(ctx, o, d.option);
        return (v && !isFalse(ctx, v)) || (!v && o.properties.some((p) => ctx.ts.isSpreadAssignment(p)));
      });
      if (limited || devOnly(ctx, call)) continue;
      findings.push({
        node: call,
        message: `${d.library} is enabled in every build; production users' state is exposed to browser extensions. Gate it with isDevMode() or set ${d.fix}.`,
        confidence: 'medium',
        evidenceKind: 'pattern',
        evidence: [`${lib!.name}() without ${d.option}`, 'no development-only condition found'],
      });
    }
    return findings;
  },
});
