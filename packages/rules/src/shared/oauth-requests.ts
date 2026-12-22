import type * as ts from 'typescript';
import type { AnalysisContext } from '@ngbastion/plugin-api';
import { codeFiles, memberName } from './common.js';
import { isServerFile } from './server.js';

/** A form / JSON / query parameter written in browser code: `{ grant_type: v }`, `.set('grant_type', v)`, `'grant_type=v'`. */
export interface WireParameter {
  name: string;
  node: ts.Node;
  /** Undefined when the parameter is part of a string. */
  value?: ts.Expression;
  /** Text after `name=` for parameters inside strings (up to the next `&`). */
  text?: string;
  /** Object literal, enclosing function or string the parameter belongs to. */
  scope: ts.Node;
}

const NAMES = ['grant_type', 'client_secret'];
const cache = new WeakMap<object, WireParameter[]>();

/** OAuth token-request parameters in browser code (server files are skipped). */
export function oauthParameters(ctx: AnalysisContext): WireParameter[] {
  const hit = cache.get(ctx.program);
  if (hit) return hit;
  const t = ctx.ts;
  const out: WireParameter[] = [];
  const functionScope = (n: ts.Node): ts.Node => ctx.flow.enclosingFunction(n) ?? n.getSourceFile();
  for (const sf of codeFiles(ctx)) {
    if (!/grant_type|client_secret/.test(sf.text) || isServerFile(ctx, sf)) continue;
    const visit = (n: ts.Node): void => {
      if ((t.isPropertyAssignment(n) || t.isShorthandPropertyAssignment(n)) && (t.isIdentifier(n.name) || t.isStringLiteralLike(n.name)) && NAMES.includes(n.name.text)) {
        out.push({ name: n.name.text, node: n, value: t.isPropertyAssignment(n) ? n.initializer : n.name, scope: n.parent });
      }
      if (t.isCallExpression(n) && n.arguments[1] && ['set', 'append'].includes(memberName(ctx, n.expression) ?? '')) {
        const name = ctx.symbols.constantString(n.arguments[0]!);
        if (name && NAMES.includes(name)) out.push({ name, node: n, value: n.arguments[1], scope: functionScope(n) });
      }
      if (t.isStringLiteralLike(n) || t.isTemplateHead(n) || t.isTemplateMiddle(n) || t.isTemplateTail(n)) {
        for (const m of n.text.matchAll(/(?:^|[?&\s])(grant_type|client_secret)=([^&\s]*)/g)) out.push({ name: m[1]!, node: n, text: m[2]!, scope: functionScope(n) });
      }
      t.forEachChild(n, visit);
    };
    visit(sf);
  }
  cache.set(ctx.program, out);
  return out;
}
