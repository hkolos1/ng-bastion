import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type RuleFinding } from '@ngbastion/plugin-api';
import { memberName, receiverOf, strip } from '../shared/common.js';
import { objectLiteral, objectProp } from '../shared/http.js';
import { exportOf, functionProp, hasSpread, initializerOf, isTrue, packageCall, valueDeclaration, walk } from '../shared/packages.js';

const CHECKS_NAME = /originalname|extname|\bext\b/i;

/** How the client's file name is used in the stored name. */
type NameUse = 'exact' | 'combined' | 'extension';

/** `file.originalname` inside the value passed to the `filename` callback. */
function nameUse(ctx: AnalysisContext, value: ts.Expression, file: ts.ParameterDeclaration): NameUse | undefined {
  const t = ctx.ts;
  let use: NameUse | undefined;
  let otherParts = false;
  const visit = (n: ts.Node, extension: boolean, depth: number): void => {
    if (t.isPropertyAccessExpression(n) && t.isIdentifier(n.expression) && valueDeclaration(ctx, n.expression) === file) {
      if (n.name.text === 'originalname') use = extension && use !== 'exact' ? 'extension' : 'exact';
      return;
    }
    if (t.isCallExpression(n)) {
      const name = memberName(ctx, n.expression) ?? n.expression.getText();
      if (!n.arguments.length || /^(randomUUID|randomBytes|now|uuid\w*|v4|nanoid)$/.test(name)) otherParts = true;
      if (name === 'extname') extension = true;
    }
    if (t.isIdentifier(n) && depth < 4) {
      const d = valueDeclaration(ctx, n);
      if (d && t.isVariableDeclaration(d) && d.initializer) visit(d.initializer, extension, depth + 1);
      return;
    }
    t.forEachChild(n, (c) => visit(c, extension, depth));
  };
  visit(value, false, 0);
  return use === 'exact' && otherParts ? 'combined' : use;
}

/** The stored name ends in an extension the server chose: `… + '.png'`, `… + '.' + EXTENSIONS[file.mimetype]`. */
function serverExtension(ctx: AnalysisContext, value: ts.Expression, file: ts.ParameterDeclaration): boolean {
  const t = ctx.ts;
  const parts = (expr: ts.Expression): (ts.Expression | string)[] => {
    const e = strip(ctx, initializerOf(ctx, expr));
    if (t.isStringLiteralLike(e)) return [e.text];
    if (t.isBinaryExpression(e) && e.operatorToken.kind === t.SyntaxKind.PlusToken) return [...parts(e.left), ...parts(e.right)];
    if (t.isTemplateExpression(e)) return [e.head.text, ...e.templateSpans.flatMap((s) => [...parts(s.expression), ...(s.literal.text ? [s.literal.text] : [])])];
    return [e];
  };
  const all = parts(value);
  const last = all.at(-1);
  if (typeof last === 'string') return /\.\w+$/.test(last);
  const before = all.at(-2);
  if (!last || typeof before !== 'string' || !before.endsWith('.')) return false;
  // A lookup in a server-side table; `file.mimetype.split('/')[1]` is still the client's choice.
  return t.isElementAccessExpression(last) && !new RegExp(`\\b${file.name.getText()}\\b`).test(last.expression.getText()) && nameUse(ctx, last.expression, file) === undefined;
}

export const ngb144 = defineRule({
  meta: {
    id: 'NGB144',
    name: 'Unsafe file upload handling',
    category: 'ssr',
    defaultSeverity: 'medium',
    cwe: ['CWE-434', 'CWE-770'],
    docs: {
      description:
        "Reports two upload weaknesses in Express servers: `multer.diskStorage()` that stores files under the client's file name or extension without checking the extension, and `multer` / `express-fileupload` configurations that buffer whole uploads in memory without a size limit.",
      rationale:
        "`file.originalname` is chosen by the client. Stored as is, `index.html` or `logo.svg` overwrites an existing upload or is later served as active content from your origin; with `preservePath: true` it can also contain `../`. The `Content-Type` of an upload is client-supplied as well, so a `mimetype` filter does not restrict what is stored. `multer` has no default file size limit: with memory storage a single large request can exhaust the memory of the SSR process.",
      patterns: [
        '`multer.diskStorage({ filename: (req, file, cb) => cb(null, file.originalname) })` — medium; high when the `multer()` that uses it sets `preservePath: true`',
        '`originalname` combined with a unique part, or only `path.extname(file.originalname)` — low (the client still picks the type)',
        "Not reported when a unique name ends in an extension chosen by the server (`'.png'`, `'.' + EXTENSIONS[file.mimetype]`)",
        "Not reported when the callback is guarded by an extension check or the `fileFilter` of the `multer()` using the storage inspects `originalname` / the extension",
        '`multer()`, `multer({ storage: multer.memoryStorage() })` and `fileUpload()` (`express-fileupload`, without `useTempFiles`) without `limits.fileSize` — medium; instances used only for `.none()` are ignored',
      ],
      limitations: [
        'Files written by the handler itself (`fs.writeFile(req.file.originalname, …)`, `req.files.x.mv()`), `busboy` and `formidable` are not analyzed.',
        'Whether the upload folder is publicly served is not determined.',
      ],
      falsePositives: [
        'A reverse proxy or API gateway may already limit the request size; the finding still points at a server that relies on it.',
        'Extensions validated later in the route handler, before the file is used, are not linked.',
      ],
      remediation:
        "Generate the stored name on the server (`crypto.randomUUID()`), derive the extension from an allowlist, keep uploads outside the web root and set `limits: { fileSize, files }`. Verify the content (magic bytes) instead of the client's `mimetype`.",
      example: {
        unsafe: 'const storage = multer.diskStorage({ filename: (req, file, cb) => cb(null, file.originalname) });',
        safe: "const upload = multer({ dest: 'uploads/', limits: { fileSize: 5_000_000, files: 1 } }); // random names without extension",
      },
      references: [
        { title: 'OWASP — File Upload Cheat Sheet', url: 'https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html' },
        { title: 'multer — limits, DiskStorage and preservePath', url: 'https://github.com/expressjs/multer' },
      ],
    },
  },
  wholeProgram: true,
  analyze(ctx) {
    const t = ctx.ts;
    const findings: RuleFinding[] = [];
    const uploads = ctx.index.calls.filter((c) => packageCall(ctx, c, ['multer']) === 'default');

    /** Every use of the instance is `.none()` (text fields only). */
    const textOnly = (call: ts.CallExpression): boolean => {
      let p: ts.Node = call.parent;
      if (t.isPropertyAccessExpression(p)) return p.name.text === 'none';
      while (t.isParenthesizedExpression(p) || t.isAsExpression(p)) p = p.parent;
      if (!t.isVariableDeclaration(p)) return false;
      const uses = ctx.index.calls.filter((c) => {
        const recv = receiverOf(ctx, c.expression);
        return !!recv && t.isIdentifier(strip(ctx, recv)) && valueDeclaration(ctx, recv) === p;
      });
      return uses.length > 0 && uses.every((c) => memberName(ctx, c.expression) === 'none');
    };

    const unlimited = (call: ts.CallExpression, api: string) => findings.push({
      node: call,
      message: `${api} buffers uploads in memory without limits.fileSize; one large upload can exhaust the memory of the server.`,
      confidence: 'medium',
      severity: 'medium',
      evidenceKind: 'pattern',
      evidence: ['memory storage', 'no limits.fileSize'],
    });
    /** `limits` is absent, or a visible literal without `fileSize`. */
    const noSizeLimit = (o: ts.ObjectLiteralExpression | undefined): boolean => {
      const limits = objectProp(ctx, o, 'limits');
      if (!limits) return !o || (!hasSpread(ctx, o) && !functionProp(ctx, o, 'limits'));
      const l = objectLiteral(ctx, limits);
      return !!l && !hasSpread(ctx, l) && !objectProp(ctx, l, 'fileSize');
    };

    for (const call of uploads) {
      const o = objectLiteral(ctx, call.arguments[0]);
      if (call.arguments[0] && !o) continue;
      const storage = objectProp(ctx, o, 'storage');
      const made = storage && initializerOf(ctx, storage);
      const inMemory = storage ? !!made && t.isCallExpression(made) && packageCall(ctx, made, ['multer']) === 'memoryStorage' : !objectProp(ctx, o, 'dest');
      if (inMemory && noSizeLimit(o) && !textOnly(call)) unlimited(call, 'multer()');
    }

    for (const call of ctx.index.calls) {
      const x = exportOf(ctx, call.expression);
      if (x?.module === 'express-fileupload' && x.name === 'default') {
        const o = objectLiteral(ctx, call.arguments[0]);
        if ((!call.arguments[0] || o) && !objectProp(ctx, o, 'useTempFiles') && noSizeLimit(o)) unlimited(call, 'express-fileupload');
      }
      if (x?.module !== 'multer' || x.name !== 'diskStorage') continue;
      const fn = functionProp(ctx, objectLiteral(ctx, call.arguments[0]), 'filename');
      const body = fn && (fn as ts.FunctionLikeDeclaration).body;
      const [, file, cb] = fn?.parameters ?? [];
      if (!body || !file || !cb || !t.isIdentifier(cb.name)) continue;
      const users = uploads.map((u) => objectLiteral(ctx, u.arguments[0])).filter((o) => {
        const s = objectProp(ctx, o, 'storage');
        return !!s && initializerOf(ctx, s) === call;
      });
      const filters = users.map((o) => functionProp(ctx, o, 'fileFilter'));
      if (filters.length && filters.every((f) => f && CHECKS_NAME.test(f.getText()))) continue;
      const preserved = users.some((o) => isTrue(ctx, objectProp(ctx, o, 'preservePath')));
      walk(ctx, body, (n) => {
        if (!t.isCallExpression(n) || !t.isIdentifier(n.expression) || valueDeclaration(ctx, n.expression) !== cb || !n.arguments[1]) return;
        const use = nameUse(ctx, n.arguments[1], file);
        if (!use || ctx.flow.guards(n).some((g) => CHECKS_NAME.test(g.condition.getText()))) return;
        const traversal = preserved && use !== 'extension';
        if (use === 'combined' && !traversal && serverExtension(ctx, n.arguments[1], file)) return;
        findings.push({
          node: n,
          message: traversal ? "Uploads are stored under the client's file name while preservePath keeps its folders; '../' in the name writes outside the upload folder."
            : use === 'exact' ? "Uploads are stored under the client's file name (file.originalname); clients can overwrite existing files and choose the file type."
            : 'The stored file name keeps the extension chosen by the client; files such as .html or .svg can be stored and later served as active content.',
          confidence: use === 'exact' || traversal ? 'high' : 'medium',
          severity: traversal ? 'high' : use === 'exact' ? 'medium' : 'low',
          evidenceKind: 'pattern',
          evidence: [use === 'extension' ? 'extension of file.originalname' : 'file.originalname in the stored name', filters.some(Boolean) ? 'fileFilter does not check the file name or extension' : 'no extension allowlist found'],
        });
      });
    }
    return findings;
  },
});
