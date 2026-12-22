import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type RuleFinding } from '@ngbastion/plugin-api';
import { memberName, receiverOf, sinkStep, strip } from '../shared/common.js';
import { objectLiteral, objectProp } from '../shared/http.js';
import { exportOf, isTrue, packageCall, packageType, valueDeclaration } from '../shared/packages.js';
import { nodeModules } from '../shared/server.js';

/** Property holding the raw entry name, per archive library. `jszip` sanitizes `name` and keeps the original separately. */
const ENTRY_NAMES: Record<string, string[]> = {
  entryName: ['adm-zip'],
  path: ['unzipper'],
  name: ['tar-stream'],
  unsafeOriginalName: ['jszip'],
};
const FS = [...nodeModules('fs', 'fs/promises'), 'fs-extra', 'graceful-fs'];
const WRITE = ['writeFile', 'writeFileSync', 'createWriteStream', 'appendFile', 'appendFileSync', 'outputFile', 'outputFileSync'];
/** Calls that keep `..` segments in the path. Anything else (basename, project helpers) ends the search. */
const KEEPS_PATH = new Set(['join', 'resolve', 'normalize', 'String', 'toString', 'trim', 'replace', 'replaceAll', 'concat', 'toLowerCase']);
/** Containment checks. `name.startsWith('__MACOSX')` and other literal prefixes are entry filters, not containment. */
const CONTAINMENT = /\.startsWith\(\s*(?!['"`])|\brelative\(|\.\.|\\\.\\\.|\bis_?(Inside|Within|SubPath|PathInside|Safe)/i;

/** Expression originates from one of the archive libraries: instance, stream, entry list, callback parameter, loop variable. */
function fromLibrary(ctx: AnalysisContext, expr: ts.Expression | undefined, modules: readonly string[], depth = 0): boolean {
  const t = ctx.ts;
  if (!expr || depth > 12) return false;
  const next = (e: ts.Expression | undefined) => fromLibrary(ctx, e, modules, depth + 1);
  const e = strip(ctx, expr);
  const x = exportOf(ctx, e);
  if (x) return modules.includes(x.module);
  const type = packageType(ctx, e);
  if (type && modules.includes(type.module)) return true;
  if (t.isAwaitExpression(e)) return next(e.expression);
  if (t.isCallExpression(e)) return next(e.expression) || (memberName(ctx, e.expression) === 'pipe' && next(e.arguments[0]));
  if (t.isNewExpression(e)) return next(e.expression);
  if (t.isPropertyAccessExpression(e) || t.isElementAccessExpression(e)) return next(e.expression);
  if (!t.isIdentifier(e)) return false;
  const d = valueDeclaration(ctx, e);
  if (!d) return false;
  if (t.isVariableDeclaration(d)) {
    if (d.initializer) return next(d.initializer);
    const loop = d.parent.parent;
    return t.isForOfStatement(loop) && next(loop.expression);
  }
  // zip.getEntries().forEach((entry) => …), extract.on('entry', (header, stream, next) => …)
  if (t.isParameter(d) && t.isCallExpression(d.parent.parent)) return next(receiverOf(ctx, d.parent.parent.expression));
  return false;
}

/** Archive entry name inside a path expression that no path-reducing call removes. */
function entryName(ctx: AnalysisContext, expr: ts.Expression, depth = 0): ts.Expression | undefined {
  const t = ctx.ts;
  if (depth > 10) return undefined;
  const first = (list: readonly ts.Expression[]) => {
    for (const x of list) {
      const hit = entryName(ctx, x, depth + 1);
      if (hit) return hit;
    }
    return undefined;
  };
  const e = strip(ctx, expr);
  if (t.isTemplateExpression(e)) return first(e.templateSpans.map((s) => s.expression));
  if (t.isBinaryExpression(e)) return first([e.left, e.right]);
  if (t.isCallExpression(e)) {
    const recv = receiverOf(ctx, e.expression);
    const name = memberName(ctx, e.expression) ?? e.expression.getText();
    return KEEPS_PATH.has(name) ? first(recv ? [recv, ...e.arguments] : e.arguments) : undefined;
  }
  if (t.isPropertyAccessExpression(e)) {
    const modules = Object.hasOwn(ENTRY_NAMES, e.name.text) ? ENTRY_NAMES[e.name.text] : undefined;
    return modules && fromLibrary(ctx, e.expression, modules) ? e : undefined;
  }
  if (t.isIdentifier(e)) {
    const d = valueDeclaration(ctx, e);
    if (d && t.isVariableDeclaration(d) && d.initializer) return entryName(ctx, d.initializer, depth + 1);
    if (d && t.isBindingElement(d) && t.isObjectBindingPattern(d.parent)) {
      const key = (d.propertyName ?? d.name).getText();
      const modules = Object.hasOwn(ENTRY_NAMES, key) ? ENTRY_NAMES[key]! : [];
      const from = d.parent.parent;
      const source = t.isVariableDeclaration(from) ? from.initializer ?? (t.isForOfStatement(from.parent.parent) ? from.parent.parent.expression : undefined)
        : t.isParameter(from) && t.isCallExpression(from.parent.parent) ? receiverOf(ctx, from.parent.parent.expression) : undefined;
      return modules.length && fromLibrary(ctx, source, modules) ? e : undefined;
    }
  }
  return undefined;
}

export const ngb143 = defineRule({
  meta: {
    id: 'NGB143',
    name: 'Archive extraction path traversal',
    category: 'ssr',
    defaultSeverity: 'high',
    cwe: ['CWE-22'],
    docs: {
      description:
        'Reports server code that writes archive entries to a path built from the entry name without checking that the result stays inside the target folder ("Zip Slip"), for `adm-zip`, `unzipper`, `tar-stream` and the unsanitized name of `jszip`. Also reports extraction options that switch the built-in protection off: `preservePaths: true` (`tar`) and `skipEntryNameValidation: true` (`node-stream-zip`).',
      rationale:
        'Entry names are chosen by whoever built the archive and may be `../../app/server.mjs`. `path.join(target, entry.entryName)` resolves the dots, so an uploaded ZIP or TAR can overwrite application code, configuration or SSH keys and often leads to remote code execution.',
      patterns: [
        '`entry.entryName` (`adm-zip`), `entry.path` (`unzipper`), `header.name` (`tar-stream`), `file.unsafeOriginalName` (`jszip`) inside the path of `fs.writeFile`, `createWriteStream`, `appendFile`, `outputFile` (sync variants, `fs-extra`), also through `path.join()` / `resolve()` and local variables',
        'Entries are followed from `getEntries()`, `for…of`, `.forEach()`, `.on("entry", …)`, `.pipe(unzipper.Parse())` and typed parameters',
        "Not reported: `path.basename()`, and a dominating containment check (`resolved.startsWith(root + path.sep)`, `path.relative()`, `.includes('..')`); a filter on a literal prefix such as `startsWith('__MACOSX')` does not count",
        '`tar.x({ preservePaths: true })` / `extract` / `Unpack` and `new StreamZip({ skipEntryNameValidation: true })`',
      ],
      limitations: [
        'Symbolic links inside archives and decompression bombs are not analyzed.',
        'Paths passed through project functions are assumed to be checked there.',
        '`yauzl` validates names by default and is not reported; reading raw names with `decodeStrings: false` is not detected. Known vulnerable versions of extraction packages are a dependency-audit topic.',
      ],
      falsePositives: [
        'Archives that the server built itself are reported too; add the check or document an exception.',
      ],
      remediation:
        'Resolve the destination and compare it with the target folder before writing: `const out = path.resolve(root, name); if (!out.startsWith(root + path.sep)) throw new Error("bad entry");`. Prefer the extraction functions of maintained libraries, which contain this check, and keep their protections enabled.',
      example: {
        unsafe: "for (const entry of zip.getEntries()) fs.writeFileSync(path.join(target, entry.entryName), entry.getData());",
        safe: "for (const entry of zip.getEntries()) {\n  const out = path.resolve(target, entry.entryName);\n  if (!out.startsWith(target + path.sep)) throw new Error('Entry outside target folder');\n  fs.writeFileSync(out, entry.getData());\n}",
      },
      references: [
        { title: 'Snyk — Zip Slip vulnerability', url: 'https://security.snyk.io/research/zip-slip-vulnerability' },
        { title: 'node-tar — preservePaths', url: 'https://github.com/isaacs/node-tar' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    const unprotected = (node: ts.Node, api: string, option: string) => findings.push({
      node,
      message: `${api} is configured with ${option}, which disables the check for '..' and absolute entry names; a crafted archive can write files outside the target folder.`,
      confidence: 'high',
      severity: 'high',
      evidenceKind: 'pattern',
      evidence: [option],
    });
    for (const n of ctx.index.newExpressions) {
      const fn = packageCall(ctx, n, ['node-stream-zip', 'tar']);
      if (!fn) continue;
      const o = objectLiteral(ctx, n.arguments?.[0]);
      if (isTrue(ctx, objectProp(ctx, o, 'skipEntryNameValidation'))) unprotected(n, 'node-stream-zip', 'skipEntryNameValidation: true');
      if (/^Unpack(Sync)?$/.test(fn) && isTrue(ctx, objectProp(ctx, o, 'preservePaths'))) unprotected(n, `tar ${fn}`, 'preservePaths: true');
    }
    for (const call of ctx.index.calls) {
      const target = call.arguments[0];
      if (!target) continue;
      const tar = packageCall(ctx, call, ['tar']);
      if (tar && ['x', 'extract'].includes(tar)) {
        const o = objectLiteral(ctx, target);
        const option = ['preservePaths', 'P'].find((k) => isTrue(ctx, objectProp(ctx, o, k)));
        if (option) unprotected(call, `tar ${tar}()`, `${option}: true`);
        continue;
      }
      const fn = packageCall(ctx, call, FS);
      const name = fn && WRITE.includes(fn) && entryName(ctx, target);
      if (!name || ctx.flow.guards(call).some((g) => CONTAINMENT.test(g.condition.getText()))) continue;
      const text = name.getText();
      findings.push({
        node: call,
        message: `Archive entry name ${text} becomes part of the path written by fs.${fn}() without a containment check; an entry named '../../…' is written outside the target folder (Zip Slip).`,
        confidence: 'high',
        evidenceKind: 'dataflow',
        trace: [{ kind: 'source', location: ctx.location(name), description: `archive entry name ${text}` }, sinkStep(ctx, call, `path of fs.${fn}()`)],
        evidence: [`entry name: ${text}`, 'no containment check dominates the write'],
      });
    }
    return findings;
  },
});
