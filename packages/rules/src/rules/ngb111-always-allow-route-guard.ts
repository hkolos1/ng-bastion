import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type RuleFinding } from '@ngbastion/plugin-api';
import { codeFiles, enclosingClass, memberName, strip } from '../shared/common.js';
import { returns } from '../shared/functions.js';
import { importOf } from '../shared/library-config.js';
import { words } from '../shared/sensitivity.js';

const ROUTER = '@angular/router';
const GUARD_TYPES = new Set(['CanActivateFn', 'CanActivateChildFn', 'CanMatchFn', 'CanLoadFn']);
const GUARD_INTERFACES = new Set(['CanActivate', 'CanActivateChild', 'CanMatch', 'CanLoad']);
const GUARD_METHODS = new Set(['canActivate', 'canActivateChild', 'canMatch', 'canLoad']);
const ROUTE_KEYS = new Set(['path', 'matcher', 'component', 'loadComponent', 'loadChildren', 'children']);
const AUTH_WORDS = new Set(['auth', 'authenticated', 'authentication', 'authorization', 'authorized', 'admin', 'role', 'roles', 'permission', 'permissions', 'login', 'logged', 'session', 'user', 'member', 'staff', 'access', 'acl', 'private', 'secure', 'protected']);
const TEST_DOUBLE = new Set(['mock', 'stub', 'fake', 'dummy', 'test', 'testing', 'noop']);

/** Guard function → display name (undefined for inline functions in a route). */
function guards(ctx: AnalysisContext): Map<ts.SignatureDeclaration, string | undefined> {
  const t = ctx.ts;
  const out = new Map<ts.SignatureDeclaration, string | undefined>();
  const add = (fn: ts.SignatureDeclaration | undefined, name: string | undefined) => {
    if (fn && !out.has(fn)) out.set(fn, name);
  };
  const addClass = (cls: ts.ClassDeclaration) => {
    for (const m of cls.members) if (t.isMethodDeclaration(m) && GUARD_METHODS.has(m.name.getText())) add(m, cls.name?.text);
  };
  const fromRouter = (n: ts.Node, names: Set<string>) => {
    const o = importOf(ctx, n);
    return o?.module === ROUTER && names.has(o.name);
  };
  const element = (el: ts.Expression) => {
    const e = strip(ctx, el);
    const d = ctx.symbols.declarationOf(e);
    if (d && t.isClassDeclaration(d)) return addClass(d);
    if (t.isCallExpression(e)) {
      // canActivate: [roleGuard('admin')] — the function returned by the factory
      const factory = ctx.symbols.callee(e)?.declaration;
      if (factory) for (const r of returns(ctx, factory)) add(ctx.flow.resolveFunction(r), ctx.symbols.callee(e)!.name);
      return;
    }
    add(ctx.flow.resolveFunction(e), t.isIdentifier(e) ? e.text : undefined);
  };
  for (const sf of codeFiles(ctx)) {
    const visit = (n: ts.Node): void => {
      if (t.isVariableDeclaration(n) && n.type && t.isTypeReferenceNode(n.type) && n.initializer && fromRouter(n.type.typeName, GUARD_TYPES)) add(ctx.flow.resolveFunction(n.initializer), n.name.getText());
      if (t.isClassDeclaration(n) && n.heritageClauses?.some((h) => h.types.some((x) => fromRouter(x.expression, GUARD_INTERFACES)))) addClass(n);
      if (t.isPropertyAssignment(n) && GUARD_METHODS.has(n.name.getText()) && t.isObjectLiteralExpression(n.parent) && n.parent.properties.some((p) => p.name && ROUTE_KEYS.has(p.name.getText()))) {
        const list = strip(ctx, n.initializer);
        if (t.isArrayLiteralExpression(list)) list.elements.forEach(element);
      }
      t.forEachChild(n, visit);
    };
    visit(sf);
  }
  return out;
}

/** `true`, `of(true)`, `Promise.resolve(true)`, `x || true`, `cond ? true : true`. */
function alwaysTrue(ctx: AnalysisContext, expr: ts.Expression): boolean {
  const t = ctx.ts;
  const e = strip(ctx, expr);
  if (e.kind === t.SyntaxKind.TrueKeyword) return true;
  if (t.isCallExpression(e) && e.arguments.length === 1) {
    const o = importOf(ctx, strip(ctx, e.expression));
    return ((o?.module === 'rxjs' && o.name === 'of') || e.expression.getText() === 'Promise.resolve') && alwaysTrue(ctx, e.arguments[0]!);
  }
  if (t.isBinaryExpression(e) && e.operatorToken.kind === t.SyntaxKind.BarBarToken) return alwaysTrue(ctx, e.left) || alwaysTrue(ctx, e.right);
  if (t.isConditionalExpression(e)) return alwaysTrue(ctx, e.whenTrue) && alwaysTrue(ctx, e.whenFalse);
  return false;
}

/**
 * `constant`: nothing but `return true`. `ignored`: something is evaluated but cannot change the result.
 * Guards that do other work (dispatch, navigate, load data, throw) are not decisions and yield undefined.
 */
function verdict(ctx: AnalysisContext, fn: ts.SignatureDeclaration): 'constant' | 'ignored' | undefined {
  const t = ctx.ts;
  const results = returns(ctx, fn);
  if (!results.length || !results.every((r) => alwaysTrue(ctx, r))) return undefined;
  let sideEffect = false;
  let evaluated = false;
  const visit = (n: ts.Node): void => {
    if (t.isThrowStatement(n)) sideEffect = true;
    if (t.isExpressionStatement(n)) {
      const e = strip(ctx, n.expression);
      if (!t.isCallExpression(e) || !/^console\.\w+$/.test(e.expression.getText())) sideEffect = true;
      return;
    }
    if (t.isCallExpression(n)) {
      const name = t.isIdentifier(n.expression) ? n.expression.text : memberName(ctx, n.expression);
      if (!['inject', 'of', 'resolve'].includes(name ?? '')) evaluated = true;
    }
    if (t.isBinaryExpression(n) && n.operatorToken.kind === t.SyntaxKind.BarBarToken) evaluated = true;
    if (!t.isFunctionLike(n)) t.forEachChild(n, visit);
  };
  const body = (fn as { body?: ts.Node }).body!;
  if (t.isBlock(body)) t.forEachChild(body, visit);
  else visit(body);
  return sideEffect ? undefined : evaluated ? 'ignored' : 'constant';
}

export const ngb111 = defineRule({
  meta: {
    id: 'NGB111',
    name: 'Route guard that always allows navigation',
    category: 'navigation-auth',
    defaultSeverity: 'medium',
    cwe: ['CWE-862', 'CWE-489'],
    docs: {
      description:
        'Reports Angular route guards (`canActivate`, `canActivateChild`, `canMatch`, `canLoad`; functional or class-based) that return `true` on every path without doing anything else: `() => true`, `return of(true)`, `return this.auth.isLoggedIn() || true`, or a check whose result is computed and then ignored. NGB022 covers guards that decide from user-controllable state; this rule covers guards that do not decide at all.',
      rationale:
        'A guard stubbed out during development keeps its name and its place in the route table, so reviews and route listings show a protected area that anybody can open. The guard is only the client-side half of access control, but the pages behind it were built on the assumption that it runs: they load data, expose actions and may be the only place where a missing server check would have been noticed.',
      patterns: [
        'Functions typed `CanActivateFn` / `CanActivateChildFn` / `CanMatchFn` / `CanLoadFn`, classes implementing the matching interfaces from `@angular/router`, and functions, classes or guard factories listed in the guard arrays of a route object',
        'Every return value is `true`, `of(true)`, `Promise.resolve(true)`, `x || true` or a ternary with two such branches',
        'Guards named after access control (`authGuard`, `AdminGuard`, `roleGuard`, …) → medium severity, high confidence; inline functions → medium / medium; other names → low / medium',
      ],
      limitations: [
        'Guards that return `true` after side effects (dispatching an action, preloading data, navigating elsewhere) are treated as intentional and not reported.',
        'Values that are constant only through a variable or an environment flag (`return environment.skipAuth`) are not evaluated.',
        '`map(() => true)` inside an RxJS pipe is not reported: it is the usual way to wait for data before activating a route.',
      ],
      falsePositives: [
        'Placeholder guards for routes that are public on purpose; remove the guard instead of keeping one that says otherwise.',
      ],
      remediation:
        'Implement the check (return the authentication state, or a `UrlTree` / `RedirectCommand` to the login page) or remove the guard from the route. Enforce the same rule in the API: a client-side guard never protects data by itself.',
      example: {
        unsafe: `export const adminGuard: CanActivateFn = () => {
  // return inject(AuthService).isAdmin();
  return true;
};`,
        safe: `export const adminGuard: CanActivateFn = () =>
  inject(AuthService).isAdmin() || inject(Router).createUrlTree(['/login']);`,
      },
      references: [
        { title: 'Angular — Route guards', url: 'https://angular.dev/guide/routing/route-guards' },
        { title: 'OWASP — Authorization Cheat Sheet', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    for (const [fn, name] of guards(ctx)) {
      const parts = name ? words(name) : [];
      if (parts.some((w) => TEST_DOUBLE.has(w))) continue;
      const kind = verdict(ctx, fn);
      if (!kind) continue;
      const accessControl = parts.some((w) => AUTH_WORDS.has(w));
      const label = name ? `'${name}'` : 'Inline route guard';
      findings.push({
        node: enclosingClass(ctx, fn) && ctx.ts.isMethodDeclaration(fn) ? fn.name : fn,
        message: `${name ? `Route guard ${label}` : label} always allows navigation${kind === 'ignored' ? '; the check it evaluates has no effect on the result' : ''}. The route looks protected but is not.`,
        confidence: accessControl ? 'high' : 'medium',
        severity: accessControl || !name ? 'medium' : 'low',
        evidenceKind: 'pattern',
        evidence: ['every return value is true', ...(kind === 'ignored' ? ['a check is evaluated but its result is not used'] : []), ...(accessControl ? [`name suggests access control: ${name}`] : [])],
      });
    }
    return findings;
  },
});
