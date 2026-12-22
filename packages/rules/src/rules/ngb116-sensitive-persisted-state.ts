import type * as ts from 'typescript';
import { defineRule, lowerConfidence, type AnalysisContext, type Confidence, type RuleFinding } from '@ngbastion/plugin-api';
import { codeFiles, memberName, strip } from '../shared/common.js';
import { objectProp } from '../shared/http.js';
import { importOf, initializerOf, libraryCall, objectsOf } from '../shared/library-config.js';
import { classifyName, words, type SensitiveMatch } from '../shared/sensitivity.js';

const NGRX = /^ngrx-store-localstorage$/;
const NGXS = /^@ngxs\/storage-plugin$/;
const AUTH_SLICE = new Set(['auth', 'authentication', 'session', 'credentials', 'token', 'tokens', 'oauth', 'oidc', 'login']);

interface PersistedKey {
  node: ts.Node;
  /** State path, e.g. `['auth', 'accessToken']`. A single element is a whole slice; `['*']` is the whole store. */
  path: string[];
  /** NGXS state class used as the key. */
  stateClass?: ts.ClassDeclaration;
  session?: boolean;
  encrypted?: boolean;
}

interface Sensitive {
  confidence: Confidence;
  evidence: string;
}

function arrayElements(ctx: AnalysisContext, e: ts.Expression | undefined): ts.Expression[] {
  const t = ctx.ts;
  if (!e) return [];
  const x = strip(ctx, e);
  if (t.isArrayLiteralExpression(x)) return x.elements.flatMap((el) => (t.isSpreadElement(el) ? arrayElements(ctx, el.expression) : [el]));
  const init = initializerOf(ctx, x);
  return init ? arrayElements(ctx, init) : [];
}

/** ngrx-store-localstorage `keys`: `'auth'`, `{ auth: ['token', …] }`, `{ auth: { filter: ['token'] } }`. */
function ngrxKeys(ctx: AnalysisContext, e: ts.Expression, prefix: string[] = []): PersistedKey[] {
  const t = ctx.ts;
  return arrayElements(ctx, e).flatMap((el): PersistedKey[] => {
    const name = ctx.symbols.constantString(el);
    if (name !== undefined) return [{ node: el, path: [...prefix, name] }];
    const o = strip(ctx, el);
    if (!t.isObjectLiteralExpression(o)) return [];
    return o.properties.flatMap((p): PersistedKey[] => {
      if (!t.isPropertyAssignment(p) || !(t.isIdentifier(p.name) || t.isStringLiteralLike(p.name))) return [];
      const path = [...prefix, p.name.text];
      const v = strip(ctx, p.initializer);
      if (t.isObjectLiteralExpression(v)) {
        const encrypted = !!objectProp(ctx, v, 'encrypt');
        const filter = objectProp(ctx, v, 'filter');
        // A custom serializer / replacer decides what is written; its effect is unknown.
        if (!filter && ['serialize', 'replacer'].some((k) => v.properties.some((x) => x.name?.getText() === k))) return [];
        return (filter ? ngrxKeys(ctx, filter, path) : [{ node: p, path }]).map((k) => ({ ...k, encrypted }));
      }
      return ngrxKeys(ctx, v, path);
    });
  });
}

/** NGXS `keys`: `'*'`, `'auth.token'`, `AuthState`, `{ key: AuthState, engine: SESSION_STORAGE_ENGINE }`. */
function ngxsKeys(ctx: AnalysisContext, e: ts.Expression): PersistedKey[] {
  const t = ctx.ts;
  if (ctx.symbols.constantString(e) === '*') return [{ node: e, path: ['*'] }];
  return arrayElements(ctx, e).flatMap((el): PersistedKey[] => {
    const wrapped = objectProp(ctx, el, 'key');
    const engine = objectProp(ctx, el, 'engine');
    const session = !!engine && importOf(ctx, strip(ctx, engine))?.name === 'SESSION_STORAGE_ENGINE';
    const key = wrapped ?? el;
    const name = ctx.symbols.constantString(key);
    if (name !== undefined) return [{ node: el, path: name.split('.'), session }];
    const d = ctx.symbols.declarationOf(key);
    return d && t.isClassDeclaration(d) ? [{ node: el, path: [d.name?.text ?? 'state'], stateClass: d, session }] : [];
  });
}

/** `@State<Model>({ name: 'auth' })` of an NGXS state class. */
function ngxsState(ctx: AnalysisContext, cls: ts.ClassDeclaration): { name?: string; model?: ts.TypeNode } | undefined {
  const t = ctx.ts;
  for (const d of t.getDecorators(cls) ?? []) {
    if (!t.isCallExpression(d.expression)) continue;
    const o = importOf(ctx, d.expression.expression);
    if (o?.module !== '@ngxs/store' || o.name !== 'State') continue;
    const n = objectProp(ctx, d.expression.arguments[0], 'name');
    const name = n && ctx.symbols.constantString(n);
    const model = d.expression.typeArguments?.[0];
    return { ...(name ? { name } : {}), ...(model ? { model } : {}) };
  }
  return undefined;
}

export const ngb116 = defineRule({
  meta: {
    id: 'NGB116',
    name: 'Sensitive store state persisted in the browser',
    category: 'sensitive-data',
    defaultSeverity: 'high',
    cwe: ['CWE-922', 'CWE-312'],
    docs: {
      description:
        'Reports NgRx and NGXS stores configured to copy credentials or payment data from the in-memory store to Web Storage: `localStorageSync({ keys })` from ngrx-store-localstorage and the `keys` of the NGXS storage plugin. A key is reported when its path names a credential (`auth.accessToken`) or when the declared type of the slice contains one; an authentication slice whose type cannot be found is reported with low confidence. NGB014 and NGB015 report direct storage writes, which these plugins hide.',
      rationale:
        'State persistence is usually added to keep a cart or preferences across reloads, and whole slices are listed because it is convenient. Everything a slice contains — now or after the next feature — is then written to `localStorage` on each action, where any script in the origin can read it and where it stays after logout unless the slice is explicitly cleared.',
      patterns: [
        "`localStorageSync({ keys: [{ auth: ['accessToken'] }] })`, `{ auth: { filter: ['token'] } }` (`ngrx-store-localstorage`): nested key named like a credential or card data → high confidence (medium for generic names such as `token`)",
        "`withNgxsStoragePlugin({ keys: ['auth.token'] })`, `NgxsStoragePluginModule.forRoot(…)`, `withStorageFeature([AuthState])`, `{ key, engine }` entries (`@ngxs/storage-plugin`)",
        'Whole slices: properties of the interface, type or class named `<Slice>State` / `<Slice>StateModel`, or of the model in `@State<Model>()` for NGXS (including `keys: \'*\'`) → medium confidence',
        'Slices called `auth`, `session`, `login`, `tokens`, … without a type to inspect → low confidence',
        '`sessionStorage` engines are reported with medium severity; slices with an `encrypt` option with lower confidence, because the key ships with the application',
      ],
      limitations: [
        'Hand-written meta-reducers and effects are covered by NGB014 / NGB015 at the storage call, not here.',
        'Slices with custom `serialize` / `replacer` functions are skipped because the written fields are unknown.',
        'Other persistence libraries (`withStorageSync` of the NgRx toolkit, Akita, Elf) are not modeled.',
      ],
      falsePositives: [
        'Slices whose `token` is not a credential (pagination, design tokens) when the name does not say so.',
      ],
      remediation:
        'List only the non-sensitive fields that must survive a reload (`{ auth: [\'displayName\'] }`, `\'settings\'`), keep tokens in memory or in an `HttpOnly` cookie, and restore the session from the server.',
      example: {
        unsafe: `localStorageSync({ keys: [{ auth: ['accessToken', 'refreshToken'] }, 'settings'], rehydrate: true })`,
        safe: `localStorageSync({ keys: [{ auth: ['displayName'] }, 'settings'], rehydrate: true })`,
      },
      references: [
        { title: 'ngrx-store-localstorage — keys', url: 'https://github.com/btroncone/ngrx-store-localstorage' },
        { title: 'NGXS — Storage plugin', url: 'https://www.ngxs.io/plugins/storage' },
        { title: 'OWASP HTML5 Security — Local Storage', url: 'https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#local-storage' },
      ],
    },
  },
  wholeProgram: true,
  analyze(ctx) {
    const t = ctx.ts;
    const findings: RuleFinding[] = [];

    /** Lower-cased type name → declarations, built on first use. */
    let types: Map<string, ts.Declaration[]> | undefined;
    const typesNamed = (name: string): ts.Declaration[] => {
      if (!types) {
        types = new Map();
        for (const sf of codeFiles(ctx)) for (const s of sf.statements) {
          if ((t.isInterfaceDeclaration(s) || t.isTypeAliasDeclaration(s) || t.isClassDeclaration(s)) && s.name) types.set(s.name.text.toLowerCase(), [...(types.get(s.name.text.toLowerCase()) ?? []), s]);
        }
      }
      return types.get(name) ?? [];
    };
    const sensitiveProperty = (type: ts.Type, label: string): Sensitive | undefined => {
      const hits = type.getProperties().map((p) => classifyName(p.name)).filter((m): m is SensitiveMatch => !!m);
      const best = hits.find((m) => m.strength === 'strong') ?? hits[0];
      return best && { confidence: best.strength === 'strong' ? 'medium' : 'low', evidence: `${label} has property '${best.term}' (${best.category})` };
    };
    const stateClasses = ctx.index.classes.map((c) => ({ c, s: ngxsState(ctx, c) })).filter((x) => x.s);

    const assess = (k: PersistedKey): Sensitive | undefined => {
      const leaf = k.path[k.path.length - 1]!;
      const slice = k.path[0]!;
      const authSlice = words(slice).some((w) => AUTH_SLICE.has(w));
      if (k.path.length > 1) {
        const m = classifyName(leaf);
        return m && { confidence: m.strength === 'strong' ? 'high' : authSlice ? 'medium' : 'low', evidence: `persisted key '${k.path.join('.')}' names a ${m.category}` };
      }
      const states = k.stateClass ? stateClasses.filter((x) => x.c === k.stateClass) : slice === '*' ? stateClasses : stateClasses.filter((x) => x.s!.name === slice);
      const models = states.flatMap((x) => (x.s!.model ? [{ type: ctx.checker.getTypeAtLocation(x.s!.model), label: `state '${x.s!.name ?? x.c.name?.text}'` }] : []));
      if (!k.stateClass && slice !== '*' && !models.length) {
        const base = words(slice).join('');
        // A class called AuthState without @State is a container, not a model; its members would be methods.
        for (const n of [`${base}state`, `${base}statemodel`]) for (const d of typesNamed(n)) if (!t.isClassDeclaration(d) || !ngxsState(ctx, d)) models.push({ type: ctx.checker.getTypeAtLocation(d), label: (d as ts.InterfaceDeclaration).name.text });
      }
      if (models.length) return models.map((m) => sensitiveProperty(m.type, m.label)).find(Boolean);
      const own = slice === '*' || k.stateClass ? undefined : classifyName(slice);
      if (own?.strength === 'strong') return { confidence: 'medium', evidence: `persisted key '${slice}' names a ${own.category}` };
      return slice !== '*' && authSlice ? { confidence: 'low', evidence: `authentication slice '${slice}' is persisted; its type was not found` } : undefined;
    };

    const report = (keys: PersistedKey[], library: string, session: boolean) => {
      for (const k of keys) {
        const s = assess(k);
        if (!s) continue;
        const inSession = session || k.session;
        findings.push({
          node: k.node,
          message: `${library} persists ${k.path[0] === '*' ? 'the whole store' : `'${k.path.join('.')}'`} in ${inSession ? 'sessionStorage' : 'localStorage'}, including credential or payment data readable by any script in the page.`,
          confidence: k.encrypted ? lowerConfidence(s.confidence) : s.confidence,
          severity: inSession ? 'medium' : 'high',
          evidenceKind: s.confidence === 'high' ? 'pattern' : 'heuristic',
          evidence: [s.evidence, ...(k.encrypted ? ['an encrypt option is set; its key is part of the application'] : [])],
        });
      }
    };

    for (const call of ctx.index.calls) {
      const lib = libraryCall(ctx, call);
      if (!lib) continue;
      if (NGRX.test(lib.module) && lib.name === 'localStorageSync') {
        for (const o of objectsOf(ctx, call.arguments[0])) {
          const keys = objectProp(ctx, o, 'keys');
          const storage = objectProp(ctx, o, 'storage');
          if (keys) report(ngrxKeys(ctx, keys), 'ngrx-store-localstorage', !!storage && /sessionStorage$/.test(storage.getText()));
        }
      } else if (NGXS.test(lib.module) && ['withNgxsStoragePlugin', 'NgxsStoragePluginModule.forRoot'].includes(lib.name)) {
        for (const o of objectsOf(ctx, call.arguments[0])) {
          const keys = objectProp(ctx, o, 'keys');
          const storage = objectProp(ctx, o, 'storage');
          if (keys) report(ngxsKeys(ctx, keys), 'NGXS storage plugin', !!storage && memberName(ctx, storage) === 'SessionStorage');
        }
      } else if (NGXS.test(lib.module) && lib.name === 'withStorageFeature' && call.arguments[0]) report(ngxsKeys(ctx, call.arguments[0]), 'NGXS storage plugin', false);
    }
    return findings;
  },
});
