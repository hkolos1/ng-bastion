import type * as ts from 'typescript';
import type { AnalysisContext } from '@ngbastion/plugin-api';
import { codeFiles, is, memberName, receiverOf, strip } from './common.js';
import { objectProp } from './http.js';
import { returns } from './functions.js';

export interface ImportedName {
  module: string;
  /** Exported name; `*` / `default` for namespace and default imports. */
  name: string;
}

/**
 * Import specifier an identifier is bound to. Unlike `ctx.symbols.typeOrigin` this names the module written in the
 * import, so re-exports (`@sentry/angular` → `@sentry/browser`) and uninstalled packages behave the same.
 */
export function importOf(ctx: AnalysisContext, e: ts.Node): ImportedName | undefined {
  const t = ctx.ts;
  if (!t.isIdentifier(e)) return undefined;
  const d = ctx.checker.getSymbolAtLocation(e)?.declarations?.[0];
  if (!d) return undefined;
  const from = (spec: ts.Expression, name: string) => (t.isStringLiteral(spec) ? { module: spec.text, name } : undefined);
  if (t.isImportSpecifier(d)) return from(d.parent.parent.parent.moduleSpecifier, (d.propertyName ?? d.name).text);
  if (t.isImportClause(d)) return from(d.parent.moduleSpecifier, 'default');
  if (t.isNamespaceImport(d)) return from(d.parent.parent.moduleSpecifier, '*');
  return undefined;
}

/**
 * Library API a call targets: `provideAuth0(…)` → `provideAuth0`, `Sentry.init(…)` (namespace / default import) → `init`,
 * `AuthModule.forRoot(…)` → `AuthModule.forRoot`, `this.oauth.setStorage(…)` → `OAuthService.setStorage`.
 */
export function libraryCall(ctx: AnalysisContext, call: ts.CallExpression | ts.NewExpression): ImportedName | undefined {
  const callee = strip(ctx, call.expression);
  const direct = importOf(ctx, callee);
  if (direct) return direct;
  const method = memberName(ctx, callee);
  const recv = receiverOf(ctx, callee);
  if (!method || !recv) return undefined;
  const owner = importOf(ctx, strip(ctx, recv)) ?? ctx.symbols.typeOrigin(recv);
  if (!owner) return undefined;
  return { module: owner.module, name: owner.name === '*' || owner.name === 'default' ? method : `${owner.name}.${method}` };
}

/** Initializer behind an identifier / property access (`const`, class field, `environment.auth`), across files. */
export function initializerOf(ctx: AnalysisContext, e: ts.Expression): ts.Expression | undefined {
  const t = ctx.ts;
  if (!t.isIdentifier(e) && !t.isPropertyAccessExpression(e)) return undefined;
  let d = ctx.symbols.declarationOf(e);
  if (d && t.isShorthandPropertyAssignment(d)) d = ctx.checker.getShorthandAssignmentValueSymbol(d)?.valueDeclaration;
  return d && (t.isVariableDeclaration(d) || t.isPropertyAssignment(d) || t.isPropertyDeclaration(d)) ? d.initializer : undefined;
}

/** Object literals an expression evaluates to: inline, through a variable, `new Config({…})`, or a factory's return values. */
export function objectsOf(ctx: AnalysisContext, expr: ts.Expression | undefined, depth = 0): ts.ObjectLiteralExpression[] {
  const t = ctx.ts;
  if (!expr || depth > 5) return [];
  const e = strip(ctx, expr);
  if (t.isObjectLiteralExpression(e)) return [e];
  if (t.isNewExpression(e)) return objectsOf(ctx, e.arguments?.[0], depth + 1);
  const fn = ctx.flow.resolveFunction(e);
  if (fn) return returns(ctx, fn).flatMap((r) => objectsOf(ctx, r, depth + 1));
  const init = initializerOf(ctx, e);
  return init ? objectsOf(ctx, init, depth + 1) : [];
}

export interface ConfigProperty {
  key: string;
  value: ts.Expression;
  node: ts.Node;
  owner: ts.ObjectLiteralExpression;
}

/** Every property of a configuration object, including nested objects, arrays, spreads and referenced constants. */
export function configProperties(ctx: AnalysisContext, root: ts.ObjectLiteralExpression): ConfigProperty[] {
  const t = ctx.ts;
  const out: ConfigProperty[] = [];
  const seen = new Set<ts.Node>();
  const value = (e: ts.Expression): void => {
    const x = strip(ctx, e);
    if (t.isArrayLiteralExpression(x)) x.elements.forEach(value);
    else if (t.isObjectLiteralExpression(x)) object(x);
    else if (t.isIdentifier(x) || t.isPropertyAccessExpression(x)) {
      const init = initializerOf(ctx, x);
      if (init && !seen.has(init)) {
        seen.add(init);
        value(init);
      }
    }
  };
  const object = (o: ts.ObjectLiteralExpression): void => {
    if (seen.has(o)) return;
    seen.add(o);
    for (const p of o.properties) {
      if (t.isSpreadAssignment(p)) value(p.expression);
      const key = p.name && (t.isIdentifier(p.name) || t.isStringLiteralLike(p.name)) ? p.name.text : undefined;
      if (!key) continue;
      const v = t.isPropertyAssignment(p) ? p.initializer : t.isShorthandPropertyAssignment(p) ? p.name : undefined;
      if (!v) continue;
      out.push({ key, value: v, node: p, owner: o });
      value(v);
    }
  };
  object(root);
  return out;
}

interface Declared {
  name: ImportedName;
  value: ts.Expression;
}
const cache = new WeakMap<object, { typed: Declared[]; providers: Declared[] }>();

/** Values annotated with an imported type and Angular providers registered under an imported token (one walk per scan). */
function declared(ctx: AnalysisContext): { typed: Declared[]; providers: Declared[] } {
  const hit = cache.get(ctx.program);
  if (hit) return hit;
  const t = ctx.ts;
  const out = { typed: [] as Declared[], providers: [] as Declared[] };
  const typed = (type: ts.TypeNode | undefined, value: ts.Expression | undefined) => {
    const name = type && t.isTypeReferenceNode(type) ? importOf(ctx, type.typeName) : undefined;
    if (name && value) out.typed.push({ name, value });
  };
  for (const sf of codeFiles(ctx)) {
    const visit = (n: ts.Node): void => {
      if (t.isVariableDeclaration(n) || t.isPropertyDeclaration(n)) typed(n.type, n.initializer);
      else if (t.isAsExpression(n) || t.isSatisfiesExpression(n)) typed(n.type, n.expression);
      else if ((t.isFunctionDeclaration(n) || t.isArrowFunction(n) || t.isMethodDeclaration(n)) && n.type) for (const r of returns(ctx, n)) typed(n.type, r);
      else if (t.isObjectLiteralExpression(n)) {
        const token = objectProp(ctx, n, 'provide');
        const name = token && importOf(ctx, strip(ctx, token));
        const value = ['useValue', 'useFactory', 'useClass', 'useExisting'].map((k) => objectProp(ctx, n, k)).find(Boolean);
        if (name && value) out.providers.push({ name, value });
      }
      t.forEachChild(n, visit);
    };
    visit(sf);
  }
  cache.set(ctx.program, out);
  return out;
}

/** Values provided for an imported injection token: `{ provide: TOKEN, useValue | useFactory | useClass: … }`. */
export function providedValues(ctx: AnalysisContext, modules: RegExp, token: string): ts.Expression[] {
  return declared(ctx).providers.filter((p) => p.name.name === token && modules.test(p.name.module)).map((p) => p.value);
}

/**
 * Configuration object literals of a library: arguments of the APIs in `names` (see `libraryCall`), values annotated with a
 * type in `names`, and values provided for an injection token in `names`.
 */
export function configObjects(ctx: AnalysisContext, modules: RegExp, names: readonly string[]): ts.ObjectLiteralExpression[] {
  const matches = (n: ImportedName | undefined) => !!n && names.includes(n.name) && modules.test(n.module);
  const { typed, providers } = declared(ctx);
  const values = [...typed, ...providers].filter((d) => matches(d.name)).map((d) => d.value);
  for (const call of [...ctx.index.calls, ...ctx.index.newExpressions]) if (matches(libraryCall(ctx, call))) values.push(...(call.arguments ?? []));
  return [...new Set(values.flatMap((v) => objectsOf(ctx, v)))];
}

/** Deduplicated properties named `key` of the library's configuration objects. */
export function configValues(ctx: AnalysisContext, modules: RegExp, names: readonly string[], ...keys: string[]): ConfigProperty[] {
  const byNode = new Map<ts.Node, ConfigProperty>();
  for (const o of configObjects(ctx, modules, names)) for (const p of configProperties(ctx, o)) if (keys.includes(p.key)) byNode.set(p.node, p);
  return [...byNode.values()];
}

/** `localStorage` / `window.localStorage` (the DOM global, not a project symbol). */
export function isLocalStorage(ctx: AnalysisContext, e: ts.Expression | undefined): boolean {
  return !!e && /(^|\.)localStorage$/.test(strip(ctx, e).getText()) && is(ctx.symbols.typeOrigin(e), 'dom', 'Storage');
}

export const isTrue = (ctx: AnalysisContext, e: ts.Expression): boolean => strip(ctx, e).kind === ctx.ts.SyntaxKind.TrueKeyword;
export const isFalse = (ctx: AnalysisContext, e: ts.Expression): boolean => strip(ctx, e).kind === ctx.ts.SyntaxKind.FalseKeyword;

/**
 * Whether code only takes effect in development builds: an enclosing condition mentions the environment (`isDevMode()`,
 * `!environment.production`, `ngDevMode`), or the file is a development environment file / swapped out by the
 * production `fileReplacements`.
 */
export function devOnly(ctx: AnalysisContext, node: ts.Node): boolean {
  const gated = ctx.flow.guards(node).some((g) => {
    const text = g.condition.getText();
    if (!/dev|prod|debug|local|stag|test|env/i.test(text)) return false;
    // `environment.production ? devtools : []` is the opposite of a development gate.
    const positive = g.whenTrue !== text.startsWith('!');
    return !(positive && /^!?[\w$.]*prod(uction|mode)?(\(\))?$/i.test(text));
  });
  if (gated) return true;
  const sf = node.getSourceFile();
  const file = sf.fileName.replace(/\\/g, '/');
  // `environment.ts` is the development or the production variant depending on the project's age; its content tells.
  if (/\.(dev|development|local)\.ts$/.test(file) || (/(^|\/)environment[^/]*\.ts$/.test(file) && /\bproduction\s*:\s*false\b/.test(sf.text))) return true;
  const targets = (ctx.project.angularProject?.['architect'] ?? ctx.project.angularProject?.['targets']) as { build?: { configurations?: Record<string, { fileReplacements?: { replace?: string }[] }> } } | undefined;
  return Object.entries(targets?.build?.configurations ?? {}).some(([name, c]) => /prod/i.test(name)
    && c.fileReplacements?.some((r) => r.replace && file.endsWith(`/${r.replace.replace(/^\.?\//, '')}`)));
}
