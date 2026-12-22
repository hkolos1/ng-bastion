import path from 'node:path';
import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type RuleFinding } from '@ngbastion/plugin-api';
import { memberName, receiverOf, strip } from '../shared/common.js';
import { objectLiteral, objectProp, urlParts } from '../shared/http.js';
import { exportOf, fastifyRegistration, valueDeclaration } from '../shared/packages.js';
import { nodeModules } from '../shared/server.js';

const PATH = nodeModules('path', 'path/posix', 'path/win32');

/** Folder known relative to the working directory, the source file's folder, or the file system root. */
interface Folder {
  base: 'cwd' | 'dir' | 'root';
  /** Path segments below `base`, `..` resolved. */
  segments: string[];
  /** Levels above `base`. */
  up: number;
}

function append(f: Folder, text: string): Folder {
  const out: Folder = { ...f, segments: [...f.segments] };
  for (const s of text.split(/[\\/]+/)) {
    if (!s || s === '.') continue;
    if (s !== '..') out.segments.push(s);
    else if (out.segments.length) out.segments.pop();
    else out.up++;
  }
  return out;
}

/** Evaluates a folder expression; undefined as soon as a part is not known. */
function folder(ctx: AnalysisContext, expr: ts.Expression, depth = 0): Folder | undefined {
  const t = ctx.ts;
  if (depth > 10) return undefined;
  const e = strip(ctx, expr);
  const constant = ctx.symbols.constantString(e);
  if (constant !== undefined) return append({ base: constant.startsWith('/') ? 'root' : 'cwd', segments: [], up: 0 }, constant);
  if (t.isIdentifier(e)) {
    const d = valueDeclaration(ctx, e);
    if (d && t.isVariableDeclaration(d) && !d.getSourceFile().isDeclarationFile) return d.initializer ? folder(ctx, d.initializer, depth + 1) : undefined;
    if (e.text === '__dirname') return { base: 'dir', segments: [], up: 0 };
    if (e.text === '__filename') return { base: 'dir', segments: ['<file>'], up: 0 };
    return undefined;
  }
  const text = e.getText().replace(/\s+/g, '');
  if (text === 'import.meta.dirname') return { base: 'dir', segments: [], up: 0 };
  if (text === 'import.meta.url' || text === 'import.meta.filename') return { base: 'dir', segments: ['<file>'], up: 0 };
  if (text === 'process.cwd()') return { base: 'cwd', segments: [], up: 0 };
  if (t.isTemplateExpression(e) || t.isBinaryExpression(e)) {
    const [first, ...rest] = urlParts(ctx, e);
    const base = first?.expr && folder(ctx, first.expr, depth + 1);
    if (!base || rest.some((p) => p.text === undefined)) return undefined;
    return rest.reduce((f, p) => append(f, p.text!), base);
  }
  if (t.isNewExpression(e) && e.expression.getText() === 'URL' && e.arguments?.[1]) {
    const rel = ctx.symbols.constantString(e.arguments[0]!);
    return rel !== undefined && /^import\.meta\.url$/.test(e.arguments[1].getText()) ? append({ base: 'dir', segments: [], up: 0 }, rel) : undefined;
  }
  if (!t.isCallExpression(e)) return undefined;
  const x = exportOf(ctx, e.expression);
  if (x && nodeModules('url').includes(x.module) && x.name === 'fileURLToPath' && e.arguments[0]) return folder(ctx, e.arguments[0], depth + 1);
  if (!x || !PATH.includes(x.module)) return undefined;
  if (x.name === 'dirname' && e.arguments[0]) {
    const f = folder(ctx, e.arguments[0], depth + 1);
    return f && append(f, '..');
  }
  if (!['join', 'resolve', 'normalize'].includes(x.name)) return undefined;
  let f: Folder | undefined = { base: 'cwd', segments: [], up: 0 };
  for (const [i, a] of e.arguments.entries()) {
    const part = ctx.symbols.constantString(a);
    if (part !== undefined && i > 0 && !(x.name === 'resolve' && part.startsWith('/'))) f = append(f, part);
    else if (i === 0 || x.name === 'resolve') f = folder(ctx, a, depth + 1);
    else return undefined;
    if (!f) return undefined;
  }
  return f;
}

/** What a folder without any named segment exposes. */
function exposure(ctx: AnalysisContext, f: Folder, sf: ts.SourceFile): { what: string; root: boolean } | undefined {
  if (f.segments.length) return undefined;
  if (f.base === 'root') return { what: 'the whole file system', root: true };
  if (f.base === 'cwd') return { what: f.up ? 'a parent of the working directory' : 'the working directory (project root)', root: true };
  const dir = path.resolve(path.dirname(sf.fileName), '../'.repeat(f.up) || '.');
  const root = [ctx.project.root, ctx.project.workspaceRoot].some((r) => r === dir || r.startsWith(`${dir}/`));
  return { what: root ? 'the project root' : 'the folder that contains the server code', root };
}

export const ngb147 = defineRule({
  meta: {
    id: 'NGB147',
    name: 'Static file server exposes project files',
    category: 'ssr',
    defaultSeverity: 'high',
    cwe: ['CWE-552', 'CWE-538'],
    docs: {
      description:
        "Reports static file middleware (`express.static()`, `serve-static`, `@fastify/static`, `serve-index`) whose folder is the project root, the working directory, a parent of it or the folder of the server code, and middleware that serves dotfiles (`dotfiles: 'allow'`).",
      rationale:
        "Everything below the folder can be downloaded by guessing its name: `/package.json`, `/server.mjs`, `/config/production.json`, source maps, key files, SQLite databases. Dotfiles are hidden by default; with `dotfiles: 'allow'` the server also hands out `/.env` and `/.git/config`.",
      patterns: [
        "`express.static('.')`, `express.static(process.cwd())`, `express.static('/')`, `express.static(path.join(__dirname, '..'))` when the result is the project root or a parent — high",
        "`express.static(__dirname)` (also `import.meta.dirname`, `dirname(fileURLToPath(import.meta.url))`) below the project root: the folder with the server code — medium",
        'The same folders in `serveStatic()` (`serve-static`), `serveIndex()` (`serve-index`) and `fastify.register(fastifyStatic, { root })`',
        "`dotfiles: 'allow'` for a named folder — low; ignored for `.well-known`",
      ],
      limitations: [
        'Folders from configuration or environment variables are not evaluated.',
        'The location of the compiled file is not known: `__dirname` refers to the source layout, after bundling it is the output folder.',
        'Named folders with sensitive content (`express.static("config")`) are not recognized.',
      ],
      falsePositives: [
        'A small server file placed inside the folder it is meant to publish (for example a `public/` folder) is reported.',
      ],
      remediation:
        "Serve a dedicated folder that contains only public build output — for Angular the `browser` folder: `express.static(resolve(serverDistFolder, '../browser'), { index: false })` — and keep the default `dotfiles: 'ignore'`. Publish `.well-known` through its own mount.",
      example: {
        unsafe: 'app.use(express.static(process.cwd()));',
        safe: "app.use(express.static(path.join(import.meta.dirname, '../browser'), { index: false, redirect: false }));",
      },
      references: [
        { title: 'Express — serve-static (root, dotfiles)', url: 'https://expressjs.com/en/resources/middleware/serve-static.html' },
        { title: 'CWE-552: Files or Directories Accessible to External Parties', url: 'https://cwe.mitre.org/data/definitions/552.html' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    for (const call of ctx.index.calls) {
      const x = exportOf(ctx, call.expression);
      let root: ts.Expression | undefined;
      let options: ts.ObjectLiteralExpression | undefined;
      let api: string;
      if ((x?.module === 'express' && x.name === 'static') || (x && ['serve-static', 'serve-index'].includes(x.module) && x.name === 'default')) {
        root = call.arguments[0];
        options = objectLiteral(ctx, call.arguments[1]);
        api = x.module === 'express' ? 'express.static()' : x.module;
      } else {
        options = fastifyRegistration(ctx, call, ['@fastify/static', 'fastify-static']);
        root = objectProp(ctx, options, 'root');
        api = '@fastify/static';
      }
      if (!root) continue;
      const f = folder(ctx, root);
      const exposed = f && exposure(ctx, f, call.getSourceFile());
      const dotfiles = objectProp(ctx, options, 'dotfiles');
      const allowsDotfiles = !!dotfiles && ctx.symbols.constantString(dotfiles) === 'allow';
      if (exposed) {
        findings.push({
          node: call,
          message: `${api} publishes ${exposed.what}${allowsDotfiles ? ' including dotfiles such as .env' : ''}; clients can download server code, configuration and package files.`,
          confidence: exposed.root ? 'high' : 'medium',
          severity: exposed.root ? 'high' : 'medium',
          evidenceKind: 'pattern',
          evidence: [`folder: ${root.getText().replace(/\s+/g, ' ').slice(0, 80)}`, ...(allowsDotfiles ? ["dotfiles: 'allow'"] : [])],
        });
      } else if (allowsDotfiles && !mountedForWellKnown(ctx, call)) {
        findings.push({
          node: dotfiles!,
          message: `${api} serves dotfiles; files such as .env or .git/config that end up in the folder become downloadable.`,
          confidence: 'medium',
          severity: 'low',
          evidenceKind: 'pattern',
          evidence: ["dotfiles: 'allow'"],
        });
      }
    }
    return findings;
  },
});

/** `.well-known` in the folder or in the mount path: `app.use('/.well-known', express.static(…))`. */
function mountedForWellKnown(ctx: AnalysisContext, call: ts.CallExpression): boolean {
  const p = call.parent;
  const mount = ctx.ts.isCallExpression(p) && receiverOf(ctx, p.expression) && memberName(ctx, p.expression) === 'use' ? p : call;
  return /\.well-known/.test(mount.getText());
}
