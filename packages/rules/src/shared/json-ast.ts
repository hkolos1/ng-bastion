import type * as ts from 'typescript';
import type { AnalysisContext } from '@ngbastion/plugin-api';
import { textLocation } from './files.js';

/** JSON file (comments and trailing commas allowed) as an AST, so findings point at the exact property. */
export interface JsonFile {
  file: string;
  text: string;
  root: ts.Expression;
}

export function parseJsonFile(ctx: AnalysisContext, file: string): JsonFile | undefined {
  const text = ctx.readFile(file);
  if (text === undefined) return undefined;
  const root = ctx.ts.parseJsonText(file, text).statements[0]?.expression;
  return root ? { file, text, root } : undefined;
}

export interface JsonProp {
  key: string;
  value: ts.Expression;
  node: ts.PropertyAssignment;
}

export function jsonProps(ctx: AnalysisContext, e: ts.Expression | undefined): JsonProp[] {
  const t = ctx.ts;
  if (!e || !t.isObjectLiteralExpression(e)) return [];
  return e.properties.flatMap((p) => (t.isPropertyAssignment(p) && t.isStringLiteral(p.name) ? [{ key: p.name.text, value: p.initializer, node: p }] : []));
}

/** Value at a property path. */
export function jsonGet(ctx: AnalysisContext, e: ts.Expression | undefined, ...path: string[]): ts.Expression | undefined {
  let cur = e;
  for (const key of path) cur = jsonProps(ctx, cur).find((p) => p.key === key)?.value;
  return cur;
}

export function jsonLocation(f: JsonFile, node: ts.Node) {
  // `parseJsonText` sets no parent pointers, so `getStart()` is unavailable; skip leading trivia by hand.
  const lead = /^(\s|\/\/[^\n]*(\n|$)|\/\*[\s\S]*?\*\/)*/.exec(f.text.slice(node.pos, node.end))![0].length;
  return textLocation(f.file, f.text, node.pos + lead, node.end - node.pos - lead);
}
