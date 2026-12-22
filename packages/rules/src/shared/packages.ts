import type * as ts from 'typescript';
import type { AnalysisContext, Confidence, RuleFinding, Severity, TraceStep } from '@ngbastion/plugin-api';
import { memberName, receiverOf, sinkStep, strip } from './common.js';
import { objectLiteral, objectProp } from './http.js';
import { isServerRequest } from './server.js';
import { flowFinding, SERVER_SOURCE, taintedFlow } from './server-flow.js';

/** Export of an npm package; `default` stands for the default export, namespace import and `require()` result. */
export interface PackageExport {
  module: string;
  name: string;
}

/**
 * Package export an expression refers to, from the import / `require()` that introduces it. Works the
 * same with and without installed typings, and never matches a local symbol of the same name.
 */
export function exportOf(ctx: AnalysisContext, expr: ts.Expression, depth = 0): PackageExport | undefined {
  const t = ctx.ts;
  if (depth > 6) return undefined;
  const e = strip(ctx, expr);
  if (t.isCallExpression(e)) {
    const a = e.arguments[0];
    return t.isIdentifier(e.expression) && e.expression.text === 'require' && a && t.isStringLiteralLike(a) ? { module: a.text, name: 'default' } : undefined;
  }
  const member = memberName(ctx, e);
  if (member) {
    const owner = exportOf(ctx, receiverOf(ctx, e)!, depth + 1);
    return owner?.name === 'default' ? { module: owner.module, name: member } : undefined;
  }
  if (!t.isIdentifier(e)) return undefined;
  // The unresolved (alias) symbol: `declarationOf` follows aliases into the package's own declarations.
  const sym = t.isShorthandPropertyAssignment(e.parent) && e.parent.name === e ? ctx.checker.getShorthandAssignmentValueSymbol(e.parent) : ctx.checker.getSymbolAtLocation(e);
  const d = sym?.declarations?.[0];
  if (!d) return undefined;
  const from = (spec: ts.Expression, name: string) => (t.isStringLiteral(spec) ? { module: spec.text, name } : undefined);
  if (t.isImportSpecifier(d)) return from(d.parent.parent.parent.moduleSpecifier, (d.propertyName ?? d.name).text);
  if (t.isImportClause(d)) return from(d.parent.moduleSpecifier, 'default');
  if (t.isNamespaceImport(d)) return from(d.parent.parent.moduleSpecifier, 'default');
  if (t.isImportEqualsDeclaration(d)) return t.isExternalModuleReference(d.moduleReference) ? from(d.moduleReference.expression, 'default') : undefined;
  if (t.isVariableDeclaration(d) && d.initializer) return exportOf(ctx, d.initializer, depth + 1);
  if (t.isBindingElement(d) && t.isObjectBindingPattern(d.parent) && t.isVariableDeclaration(d.parent.parent) && d.parent.parent.initializer) {
    const owner = exportOf(ctx, d.parent.parent.initializer, depth + 1);
    const key = d.propertyName ?? d.name;
    return owner?.name === 'default' && t.isIdentifier(key) ? { module: owner.module, name: key.text } : undefined;
  }
  return undefined;
}

/** Declaration behind an expression; for `{ name }` that of the variable, not of the property. */
export function valueDeclaration(ctx: AnalysisContext, expr: ts.Expression): ts.Declaration | undefined {
  const e = strip(ctx, expr);
  if (!ctx.ts.isShorthandPropertyAssignment(e.parent) || e.parent.name !== e) return ctx.symbols.declarationOf(e);
  let s = ctx.checker.getShorthandAssignmentValueSymbol(e.parent);
  if (s && s.flags & ctx.ts.SymbolFlags.Alias) s = ctx.checker.getAliasedSymbol(s);
  return s?.valueDeclaration ?? s?.declarations?.[0];
}

/** Export called / constructed by `call` when it belongs to one of `modules`. */
export function packageCall(ctx: AnalysisContext, call: ts.CallExpression | ts.NewExpression, modules: readonly string[]): string | undefined {
  const x = exportOf(ctx, call.expression);
  return x && modules.includes(x.module) ? x.name : undefined;
}

/** Initializer behind a variable / class property, or the expression itself. */
export function initializerOf(ctx: AnalysisContext, expr: ts.Expression, depth = 0): ts.Expression {
  const t = ctx.ts;
  const e = strip(ctx, expr);
  if (depth > 5) return e;
  if (t.isAwaitExpression(e)) return initializerOf(ctx, e.expression, depth + 1);
  if (t.isIdentifier(e) || t.isPropertyAccessExpression(e)) {
    const d = valueDeclaration(ctx, e);
    if (d && (t.isVariableDeclaration(d) || t.isPropertyDeclaration(d)) && d.initializer) return initializerOf(ctx, d.initializer, depth + 1);
  }
  return e;
}

/** Type of `expr` as `package` + name; `@types/x` counts as `x`. */
export function packageType(ctx: AnalysisContext, expr: ts.Expression): PackageExport | undefined {
  const o = ctx.symbols.typeOrigin(expr);
  return o && { module: o.module.replace(/^@types\//, ''), name: o.name };
}

/** Function-valued property: `{ key: () => … }`, `{ key() {} }`, `{ key: handler }`. */
export function functionProp(ctx: AnalysisContext, obj: ts.ObjectLiteralExpression | undefined, name: string): ts.SignatureDeclaration | undefined {
  const t = ctx.ts;
  const method = obj?.properties.find((p) => t.isMethodDeclaration(p) && t.isIdentifier(p.name) && p.name.text === name);
  if (method) return method as ts.MethodDeclaration;
  const value = objectProp(ctx, obj, name);
  return value && ctx.flow.resolveFunction(value);
}

export const isTrue = (ctx: AnalysisContext, e: ts.Expression | undefined): boolean => !!e && strip(ctx, e).kind === ctx.ts.SyntaxKind.TrueKeyword;
export const isFalse = (ctx: AnalysisContext, e: ts.Expression | undefined): boolean => !!e && strip(ctx, e).kind === ctx.ts.SyntaxKind.FalseKeyword;

/** Whether the object literal has a spread, i.e. properties this analysis does not see. */
export const hasSpread = (ctx: AnalysisContext, o: ts.ObjectLiteralExpression): boolean => o.properties.some((p) => ctx.ts.isSpreadAssignment(p));

/** Code that only runs in one environment: `if (isDev) …`, `process.env.NODE_ENV !== 'production' && …`. */
export function environmentGuarded(ctx: AnalysisContext, node: ts.Node): boolean {
  return ctx.flow.guards(node).some((g) => /NODE_ENV|\bis_?(dev|prod|local)|\b_*(dev|prod)(elopment|uction)?_*\b|devMode/i.test(g.condition.getText()));
}

/** Visits `root` and everything below it. */
export function walk(ctx: AnalysisContext, root: ts.Node, visit: (n: ts.Node) => void): void {
  visit(root);
  ctx.ts.forEachChild(root, (c) => walk(ctx, c, visit));
}

const REQUEST_PARTS = new Set(['headers', 'body', 'query', 'params', 'cookies', 'url', 'originalUrl', 'file', 'files']);
/** String operations that keep the client in control of the value. */
const KEEPS_VALUE = new Set(['String', 'decodeURIComponent', 'decodeURI', 'toString', 'trim', 'toLowerCase', 'slice', 'split', 'replace', 'at', 'concat']);

/** Express / Node request object, also when its typings come from `@types/*`. */
export function isRequest(ctx: AnalysisContext, e: ts.Expression): boolean {
  if (isServerRequest(ctx, e)) return true;
  // `req: express.Request` while the typings are not installed.
  const d = valueDeclaration(ctx, e);
  const type = d && ctx.ts.isParameter(d) ? d.type : undefined;
  if (type && ctx.ts.isTypeReferenceNode(type) && ctx.ts.isQualifiedName(type.typeName) && ctx.ts.isIdentifier(type.typeName.left)) {
    if (type.typeName.right.text === 'Request' && exportOf(ctx, type.typeName.left)?.module === 'express') return true;
  }
  const o = packageType(ctx, e);
  return !!o && ((/^express(-serve-static-core)?$/.test(o.module) && o.name === 'Request') || (o.module === 'node' && ['IncomingMessage', 'Http2ServerRequest'].includes(o.name)));
}

/**
 * The request read (`req.query.x`, `req.headers['x']`, `req.get('x')`) an expression takes its value from,
 * within one function. Values looked up in a table (`TARGETS[req.query.x]`) and values passed through
 * unknown functions are not request values. `param` additionally marks a callback parameter as the request.
 */
export function requestValue(ctx: AnalysisContext, expr: ts.Expression, param?: ts.Declaration, depth = 0): ts.Expression | undefined {
  const t = ctx.ts;
  if (depth > 12) return undefined;
  const next = (e: ts.Expression | undefined) => (e ? requestValue(ctx, e, param, depth + 1) : undefined);
  const isReq = (e: ts.Expression) => isRequest(ctx, e) || (!!param && t.isIdentifier(strip(ctx, e)) && valueDeclaration(ctx, e) === param);
  const e = strip(ctx, expr);
  if (t.isAwaitExpression(e)) return next(e.expression);
  if (t.isConditionalExpression(e)) return next(e.whenTrue) ?? next(e.whenFalse);
  if (t.isBinaryExpression(e)) {
    const k = e.operatorToken.kind;
    return [t.SyntaxKind.PlusToken, t.SyntaxKind.BarBarToken, t.SyntaxKind.QuestionQuestionToken].includes(k) ? next(e.left) ?? next(e.right) : undefined;
  }
  if (t.isTemplateExpression(e)) {
    for (const s of e.templateSpans) {
      const hit = next(s.expression);
      if (hit) return hit;
    }
    return undefined;
  }
  if (t.isNewExpression(e)) return t.isIdentifier(e.expression) && e.expression.text === 'URL' ? next(e.arguments?.[0]) : undefined;
  if (t.isCallExpression(e)) {
    const callee = strip(ctx, e.expression);
    const recv = receiverOf(ctx, callee);
    const name = t.isIdentifier(callee) ? callee.text : memberName(ctx, callee);
    if (recv && (name === 'get' || name === 'header') && isReq(recv)) return e;
    if (recv && /^(Buffer\.from|JSON\.parse)$/.test(callee.getText())) return next(e.arguments[0]);
    if (!name || !KEEPS_VALUE.has(name)) return undefined;
    return next(recv ?? e.arguments[0]);
  }
  if (t.isPropertyAccessExpression(e) || t.isElementAccessExpression(e)) {
    const name = memberName(ctx, e);
    if (name && REQUEST_PARTS.has(name) && isReq(e.expression)) return e;
    const hit = next(e.expression);
    return hit === strip(ctx, e.expression) ? e : hit;
  }
  if (t.isIdentifier(e)) {
    const d = valueDeclaration(ctx, e);
    if (d && t.isVariableDeclaration(d)) return next(d.initializer);
    if (d && t.isBindingElement(d) && t.isObjectBindingPattern(d.parent)) {
      const from = d.parent.parent;
      if (t.isVariableDeclaration(from) && from.initializer) {
        const key = d.propertyName ?? d.name;
        return next(from.initializer) ?? (t.isIdentifier(key) && REQUEST_PARTS.has(key.text) && isReq(from.initializer) ? from.initializer : undefined);
      }
    }
  }
  return undefined;
}

/** Finding for a request value observed at `source` and used at `sink`. */
export function requestFinding(ctx: AnalysisContext, sink: ts.Node, source: ts.Expression, what: string, message: string, confidence: Confidence, severity?: Severity, evidence: string[] = []): RuleFinding {
  const text = source.getText().replace(/\s+/g, ' ').slice(0, 60);
  const step: TraceStep = { kind: 'source', location: ctx.location(source), description: `request data ${text}` };
  return {
    node: sink,
    message,
    confidence,
    evidenceKind: 'dataflow',
    trace: [step, sinkStep(ctx, sink, what)],
    evidence: [`source: ${text}`, ...evidence],
    ...(severity ? { severity } : {}),
  };
}

/** Options literal passed to `app.register(plugin, options)` for a Fastify plugin from one of `modules`. */
export function fastifyRegistration(ctx: AnalysisContext, call: ts.CallExpression, modules: readonly string[]): ts.ObjectLiteralExpression | undefined {
  if (memberName(ctx, call.expression) !== 'register' || !call.arguments[0]) return undefined;
  const x = exportOf(ctx, call.arguments[0]);
  return x && modules.includes(x.module) ? objectLiteral(ctx, call.arguments[1]) : undefined;
}

/** Untrusted value reaching `expr`: a request read in the same function, otherwise a traced data flow. */
export function untrustedInput(ctx: AnalysisContext, expr: ts.Expression): { description: string; server: boolean; finding: (sink: ts.Node, what: string, message: string, severity?: Severity, evidence?: string[]) => RuleFinding } | undefined {
  const direct = requestValue(ctx, expr);
  if (direct) {
    return { description: direct.getText().slice(0, 60), server: true, finding: (sink, what, message, severity, evidence) => requestFinding(ctx, sink, direct, what, message, 'high', severity, evidence) };
  }
  const tv = taintedFlow(ctx, expr);
  return tv && {
    description: tv.flow.source.description,
    server: SERVER_SOURCE.test(tv.flow.source.description),
    finding: (sink, what, message, severity, evidence) => flowFinding(ctx, sink, tv, what, message, { ...(severity ? { severity } : {}), ...(evidence ? { evidence } : {}) }),
  };
}
