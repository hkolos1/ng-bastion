import type * as ts from 'typescript';
import type { AnalysisContext, Confidence } from '@ngbastion/plugin-api';
import { memberName, relative, strip } from './common.js';
import { isServerFile } from './server.js';

interface Reach {
  browser: Set<ts.SourceFile>;
  server: Set<ts.SourceFile>;
}
const cache = new WeakMap<ts.Program, Reach>();

/** Code that is deployed separately or never bundled. Folder names count only outside `src/app` (`src/app/api` is browser code). */
const NON_BROWSER = /\.server\.[cm]?[jt]s$|^(?!(.*\/)?src\/app\/)((.*\/)?(functions|scripts|tools|api|e2e)\/|(.*\/)?(?!app\.)[\w.-]+\.config\.[cm]?[jt]s$)/;

function serverFile(ctx: AnalysisContext, sf: ts.SourceFile): boolean {
  return isServerFile(ctx, sf) || NON_BROWSER.test(relative(ctx, sf.fileName).replace(/\\/g, '/')) || /from\s+['"](firebase-functions|@angular\/ssr\/node)[/'"]/.test(sf.text);
}

/** Import / re-export / `import()` that survives compilation (type-only imports are erased). */
function runtimeSpecifiers(ctx: AnalysisContext, sf: ts.SourceFile): ts.Expression[] {
  const t = ctx.ts;
  const out: ts.Expression[] = [];
  for (const s of sf.statements) {
    if (t.isImportDeclaration(s)) {
      const c = s.importClause;
      const named = c?.namedBindings;
      if (c?.isTypeOnly || (c && !c.name && named && t.isNamedImports(named) && named.elements.length > 0 && named.elements.every((e) => e.isTypeOnly))) continue;
      out.push(s.moduleSpecifier);
    } else if (t.isExportDeclaration(s) && s.moduleSpecifier && !s.isTypeOnly) out.push(s.moduleSpecifier);
  }
  for (const c of ctx.index.calls) {
    if (c.expression.kind === t.SyntaxKind.ImportKeyword && c.getSourceFile() === sf && c.arguments[0]) out.push(c.arguments[0]);
  }
  return out;
}

function reach(ctx: AnalysisContext): Reach {
  const hit = cache.get(ctx.program);
  if (hit) return hit;
  const t = ctx.ts;
  const own = new Set(ctx.sourceFiles);
  const walk = (entries: ts.SourceFile[]) => {
    const seen = new Set(entries);
    for (const sf of seen) {
      for (const spec of runtimeSpecifiers(ctx, sf)) {
        const d = ctx.checker.getSymbolAtLocation(spec)?.declarations?.[0];
        if (d && t.isSourceFile(d) && own.has(d)) seen.add(d);
      }
    }
    return seen;
  };
  const bootstraps = new Set(ctx.index.calls
    .filter((c) => ['bootstrapApplication', 'bootstrapModule'].includes(memberName(ctx, c.expression) ?? (t.isIdentifier(strip(ctx, c.expression)) ? (strip(ctx, c.expression) as ts.Identifier).text : '')))
    .map((c) => c.getSourceFile()));
  const r = {
    browser: walk([...bootstraps].filter((sf) => !serverFile(ctx, sf))),
    server: walk(ctx.sourceFiles.filter((sf) => serverFile(ctx, sf))),
  };
  cache.set(ctx.program, r);
  return r;
}

/**
 * Whether a file ends up in the browser bundle: `high` when it is reachable from the module that
 * bootstraps the application, `medium` when nothing links it to a browser or server entry point,
 * `undefined` for server code (by name, imports, or because only server code imports it).
 */
export function browserCode(ctx: AnalysisContext, sf: ts.SourceFile): Confidence | undefined {
  if (serverFile(ctx, sf)) return undefined;
  const r = reach(ctx);
  if (r.browser.has(sf)) return 'high';
  return r.server.has(sf) ? undefined : 'medium';
}

/** Runtime imports (`import`, `export … from`, `import()`) of `modules` or their sub-paths. */
export function runtimeImports(ctx: AnalysisContext, sf: ts.SourceFile, modules: readonly string[]): { node: ts.Expression; module: string }[] {
  return runtimeSpecifiers(ctx, sf).flatMap((node) => {
    const m = ctx.ts.isStringLiteralLike(node) ? node.text : undefined;
    return m && modules.some((x) => m === x || m.startsWith(`${x}/`)) ? [{ node, module: m }] : [];
  });
}

/** Module and exported name of a class / function identifier, following the import (`import X from`, `import { X as Y } from`, `ns.X`). */
export function importOf(ctx: AnalysisContext, e: ts.Expression): { module: string; name: string } | undefined {
  const t = ctx.ts;
  const x = strip(ctx, e);
  const id = t.isPropertyAccessExpression(x) ? strip(ctx, x.expression) : x;
  if (!t.isIdentifier(id)) return undefined;
  const d = ctx.checker.getSymbolAtLocation(id)?.declarations?.[0];
  if (!d) return undefined;
  const from = (n: ts.Node | undefined): string | undefined => (n && t.isImportDeclaration(n) && t.isStringLiteral(n.moduleSpecifier) ? n.moduleSpecifier.text : undefined);
  const member = t.isPropertyAccessExpression(x) ? x.name.text : undefined;
  let module: string | undefined;
  let name: string | undefined;
  if (t.isImportSpecifier(d)) {
    module = from(d.parent.parent.parent);
    name = member ?? (d.propertyName ?? d.name).text;
  } else if (t.isNamespaceImport(d)) {
    module = from(d.parent.parent);
    name = member ?? '*';
  } else if (t.isImportClause(d)) {
    module = from(d.parent);
    name = member ?? 'default';
  }
  return module && name ? { module, name } : undefined;
}
