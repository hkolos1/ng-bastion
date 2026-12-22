import type { AnalysisContext, SourceLocation } from '@ngbastion/plugin-api';
import { textLocation } from './files.js';
import { configFiles } from './workflows.js';

/** One nginx directive with its arguments and, for blocks, the nested directives. */
export interface NginxDirective {
  name: string;
  args: string[];
  index: number;
  /** End of the arguments (before `;` or `{`). */
  end: number;
  block?: NginxDirective[];
}

/** Tokenizes nginx configuration: quotes, escapes, `#` comments, nested blocks. Malformed input never throws. */
export function parseNginx(text: string): NginxDirective[] {
  const root: NginxDirective[] = [];
  const stack = [root];
  let words: { v: string; i: number; e: number }[] = [];
  const flush = (block?: NginxDirective[]) => {
    const [first, ...rest] = words;
    if (first) stack[stack.length - 1]!.push({ name: first.v, args: rest.map((w) => w.v), index: first.i, end: words[words.length - 1]!.e, ...(block ? { block } : {}) });
    words = [];
  };
  // Quoted string | comment | punctuation | bare word (`${var}` and regex quantifiers `{n}` stay inside the word).
  const re = /"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)'|#[^\n]*|[;{}]|(?:\$\{\w+\}|\\.|[^\s;{}"'\\]|(?<=[^\s;{}])\{\d+,?\d*\})(?:\$\{\w+\}|\\.|\{\d+,?\d*\}|[^\s;{}\\])*/g;
  for (const m of text.slice(0, 1_000_000).matchAll(re)) {
    const s = m[0];
    if (s.startsWith('#')) continue;
    if (s === ';') flush();
    else if (s === '{') {
      const block: NginxDirective[] = [];
      flush(block);
      stack.push(block);
    } else if (s === '}') {
      flush();
      if (stack.length > 1) stack.pop();
    } else words.push({ v: m[1] ?? m[2] ?? s, i: m.index, e: m.index + s.length });
  }
  flush();
  return root;
}

export interface NginxFile {
  file: string;
  text: string;
  directives: NginxDirective[];
  loc(d: NginxDirective): SourceLocation;
}

/** nginx configuration files: `*.conf`, `*.conf.template`, `*.nginx` and files below an `nginx` directory. */
export function nginxFiles(ctx: AnalysisContext): NginxFile[] {
  const files = new Set(['**/*.{conf,conf.template,nginx}', '**/{nginx,sites-available,sites-enabled}/**'].flatMap((g) => configFiles(ctx, g)));
  return [...files].filter((f) => !/\.(md|txt|ts|js|json|ya?ml|html|sh)$/i.test(f)).flatMap((file) => {
    const text = ctx.readFile(file);
    // Cheap check that this is nginx syntax and not another `.conf` format.
    if (!text || !/\b(server|location|add_header)\b[^\n]*[{;]/.test(text)) return [];
    return [{ file, text, directives: parseNginx(text), loc: (d) => textLocation(file, text, d.index, d.end - d.index) }];
  });
}

export function walkNginx(ds: readonly NginxDirective[], visit: (d: NginxDirective, parents: readonly NginxDirective[]) => void, parents: readonly NginxDirective[] = []): void {
  for (const d of ds) {
    visit(d, parents);
    if (d.block) walkNginx(d.block, visit, [...parents, d]);
  }
}
