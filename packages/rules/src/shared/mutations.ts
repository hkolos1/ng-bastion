import type * as ts from 'typescript';
import type { AnalysisContext } from '@ngbastion/plugin-api';
import { memberName, receiverOf, strip } from './common.js';

interface Mutations {
  writes: Map<ts.Node, ts.Node[]>;
  collections: Map<ts.Node, ts.CallExpression[]>;
}

const cache = new WeakMap<ts.Program, Mutations>();
const COLLECTION = new Set(['push', 'unshift', 'splice', 'fill', 'add', 'set']);
/** Changing these does not change where a URL points. */
const URL_DETAILS = new Set(['hash', 'search', 'pathname']);

/** One pass over the project: assignments and in-place changes per declaration. */
function collect(ctx: AnalysisContext): Mutations {
  const hit = cache.get(ctx.program);
  if (hit) return hit;
  const t = ctx.ts;
  const out: Mutations = { writes: new Map(), collections: new Map() };
  const push = <V>(m: Map<ts.Node, V[]>, k: ts.Node | undefined, v: V) => {
    if (!k) return;
    const list = m.get(k);
    if (!list) m.set(k, [v]);
    else if (list[list.length - 1] !== v) list.push(v);
  };
  const target = (left: ts.Expression, write: ts.Node): void => {
    const e = strip(ctx, left);
    if (t.isArrayLiteralExpression(e)) return e.elements.forEach((x) => target(t.isSpreadElement(x) ? x.expression : x, write));
    if (t.isObjectLiteralExpression(e)) {
      for (const p of e.properties) {
        if (t.isPropertyAssignment(p)) target(p.initializer, write);
        else if (t.isShorthandPropertyAssignment(p)) push(out.writes, ctx.checker.getShorthandAssignmentValueSymbol(p)?.valueDeclaration, write);
        else if (t.isSpreadAssignment(p)) target(p.expression, write);
      }
      return;
    }
    if (t.isBinaryExpression(e)) return target(e.left, write); // `[a = 1] = …`
    if (t.isPropertyAccessExpression(e) && URL_DETAILS.has(e.name.text) && ctx.symbols.typeOrigin(e.expression)?.name === 'URL') return;
    push(out.writes, ctx.symbols.declarationOf(e), write);
    // `a.b.c = v` also changes what `a` and `a.b` hold.
    let x = e;
    while (t.isPropertyAccessExpression(x) || t.isElementAccessExpression(x)) {
      x = strip(ctx, x.expression);
      if (x.kind !== t.SyntaxKind.ThisKeyword) push(out.writes, ctx.symbols.declarationOf(x), write);
    }
  };
  const visit = (n: ts.Node): void => {
    if (t.isBinaryExpression(n) && n.operatorToken.kind >= t.SyntaxKind.FirstAssignment && n.operatorToken.kind <= t.SyntaxKind.LastAssignment) target(n.left, n);
    else if ((t.isForOfStatement(n) || t.isForInStatement(n)) && !t.isVariableDeclarationList(n.initializer)) target(n.initializer, n.initializer);
    else if ((t.isPrefixUnaryExpression(n) || t.isPostfixUnaryExpression(n)) && (n.operator === t.SyntaxKind.PlusPlusToken || n.operator === t.SyntaxKind.MinusMinusToken)) target(n.operand, n);
    else if (t.isCallExpression(n)) {
      const name = memberName(ctx, n.expression);
      const recv = receiverOf(ctx, n.expression);
      if (recv && name === 'assign' && strip(ctx, recv).getText() === 'Object' && n.arguments[0]) push(out.collections, ctx.symbols.declarationOf(n.arguments[0]), n);
      else if (recv && name && COLLECTION.has(name)) push(out.collections, ctx.symbols.declarationOf(recv), n);
      // Signals: `this.url.set(v)`.
      if (recv && (name === 'set' || name === 'update') && !['Map', 'Set', 'URLSearchParams', 'WeakMap'].includes(ctx.symbols.typeOrigin(recv)?.name ?? '')) push(out.writes, ctx.symbols.declarationOf(recv), n);
    }
    t.forEachChild(n, visit);
  };
  for (const sf of ctx.sourceFiles) visit(sf);
  cache.set(ctx.program, out);
  return out;
}

/** Assignments to a variable / field, or to something inside the object it holds. */
export function writesTo(ctx: AnalysisContext, decl: ts.Node): readonly ts.Node[] {
  return collect(ctx).writes.get(decl) ?? [];
}

/** `list.push(x)`, `set.add(x)`, `Object.assign(map, x)` … on the collection held by a variable / field. */
export function mutationsOf(ctx: AnalysisContext, decl: ts.Node): readonly ts.CallExpression[] {
  return collect(ctx).collections.get(decl) ?? [];
}
