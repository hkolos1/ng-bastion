import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type RuleFinding } from '@ngbastion/plugin-api';
import { ANGULAR_SANITIZER_MODULES, constantPrefix, hasFixedOrigin, is, memberName, relative, strip } from '../shared/common.js';
import { chainRoot, textLeaves } from '../shared/ui-libs.js';

const BYPASS = /^bypassSecurityTrust(Html|Script|ResourceUrl|Url|Style)$/;
/** Most dangerous first: decides which call of a multi-purpose pipe is reported. */
const ORDER = ['Script', 'Html', 'ResourceUrl', 'Url', 'Style'];

function decorator(ctx: AnalysisContext, cls: ts.Node | undefined, ...names: string[]): ts.CallExpression | undefined {
  const t = ctx.ts;
  if (!cls || !t.isClassDeclaration(cls)) return undefined;
  for (const d of t.getDecorators(cls) ?? []) {
    if (!t.isCallExpression(d.expression)) continue;
    const info = ctx.symbols.callee(d.expression);
    if (info && names.includes(info.name) && info.origin?.module === '@angular/core') return d.expression;
  }
  return undefined;
}

/** A guard that looks at the parameter itself (`ALLOWED.includes(url)`, `isTrusted(url)`), not just at its presence or type. */
function validated(ctx: AnalysisContext, call: ts.Node, param: ts.ParameterDeclaration): boolean {
  const t = ctx.ts;
  const mentions = (n: ts.Node): boolean => (t.isIdentifier(n) && ctx.symbols.declarationOf(n) === param) || !!t.forEachChild(n, (c) => mentions(c) || undefined);
  const checks = (n: ts.Node): boolean => ((t.isCallExpression(n) || t.isNewExpression(n)) && mentions(n)) || !!t.forEachChild(n, (c) => checks(c) || undefined);
  return ctx.flow.guards(call).some((g) => checks(g.condition));
}

function isReturned(ctx: AnalysisContext, call: ts.Node): boolean {
  const t = ctx.ts;
  let n = call.parent;
  while (t.isParenthesizedExpression(n) || t.isAsExpression(n) || t.isNonNullExpression(n) || t.isConditionalExpression(n) || t.isBinaryExpression(n)) n = n.parent;
  return t.isReturnStatement(n) || t.isArrowFunction(n);
}

const exported = (ctx: AnalysisContext, n: ts.Node) =>
  ctx.ts.canHaveModifiers(n) && !!ctx.ts.getModifiers(n)?.some((m) => m.kind === ctx.ts.SyntaxKind.ExportKeyword);

/** `pipe` / `helper` when the function is meant to be reused by other code. */
function reusable(ctx: AnalysisContext, fn: ts.SignatureDeclaration): { kind: 'pipe' | 'helper'; name: string; pipe?: ts.CallExpression } | undefined {
  const t = ctx.ts;
  if (t.isMethodDeclaration(fn) && t.isClassDeclaration(fn.parent)) {
    const cls = fn.parent;
    const name = fn.name.getText();
    const pipe = decorator(ctx, cls, 'Pipe');
    if (pipe) return name === 'transform' ? { kind: 'pipe', name: cls.name?.text ?? 'pipe', pipe } : undefined;
    const hidden = t.isPrivateIdentifier(fn.name) || fn.modifiers?.some((m) => m.kind === t.SyntaxKind.PrivateKeyword || m.kind === t.SyntaxKind.ProtectedKeyword);
    if (hidden || !exported(ctx, cls) || decorator(ctx, cls, 'Component', 'Directive')) return undefined;
    return { kind: 'helper', name: `${cls.name?.text ?? 'class'}.${name}` };
  }
  if (t.isFunctionDeclaration(fn)) return exported(ctx, fn) ? { kind: 'helper', name: fn.name?.text ?? 'function' } : undefined;
  if (t.isArrowFunction(fn) || t.isFunctionExpression(fn)) {
    const decl = fn.parent;
    if (t.isVariableDeclaration(decl) && t.isVariableStatement(decl.parent.parent) && exported(ctx, decl.parent.parent)) return { kind: 'helper', name: decl.name.getText() };
  }
  return undefined;
}

/** `[innerHTML]="x | safeHtml"` bindings that use the pipe. */
function pipeUses(ctx: AnalysisContext, pipe: ts.CallExpression): string[] {
  const t = ctx.ts;
  const meta = pipe.arguments[0] && strip(ctx, pipe.arguments[0]);
  const prop = meta && t.isObjectLiteralExpression(meta) ? meta.properties.find((p) => p.name?.getText() === 'name') : undefined;
  const name = prop && t.isPropertyAssignment(prop) ? ctx.symbols.constantString(prop.initializer) : undefined;
  if (!name || !/^\w+$/.test(name)) return [];
  const re = new RegExp(`(^|[^|])\\|\\s*${name}\\b`);
  return ctx.templates.flatMap((tpl) => tpl.elements.flatMap((el) => el.attributes.filter((a) => a.bound && re.test(a.value))
    .map((a) => `used in <${el.name} [${a.name}]> at ${relative(ctx, a.location.file)}:${a.location.line}`)));
}

export const ngb101 = defineRule({
  meta: {
    id: 'NGB101',
    name: 'Reusable trust-bypass pipe or helper',
    category: 'angular-xss',
    defaultSeverity: 'medium',
    cwe: ['CWE-79', 'CWE-116'],
    docs: {
      description:
        'Reports pipes whose `transform()` passes its own input to `DomSanitizer.bypassSecurityTrust*()` without sanitizing or validating it (the widespread `SafeHtmlPipe`), and exported functions or public service methods that return such a bypassed parameter. The finding is the disabled safety boundary itself: no source has to be traced.',
      rationale:
        'A `safeHtml` pipe turns one reviewed trust decision into a one-word opt-out that any template can use: `[innerHTML]="comment.body | safeHtml"` renders stored XSS although the name suggests the opposite. Data that reaches a pipe comes from templates, where data-flow analysis (NGB001 / NGB002) cannot follow it, so the pipe is the only place where the weakness is visible.',
      patterns: [
        '`@Pipe` classes whose `transform(value)` calls `bypassSecurityTrustHtml|Script|ResourceUrl|Url|Style(value)` — also through `value ?? \'\'`, string methods, template literals and local variables. One finding per pipe, high confidence',
        'Exported functions and public methods of exported non-component classes that return `bypassSecurityTrust*(parameter)` (medium confidence), unless a call passes traced untrusted data, which NGB001 / NGB002 report with the full path',
        'HTML, script and resource-URL bypasses are medium severity; URL and style bypasses are low',
        'Not reported: input that went through any other function first (`DOMPurify.sanitize()`, a project sanitizer), `.replace(/</g, …)` escaping, a preceding check of the value (`ALLOWED.includes(url)`), and URLs with a constant `https://host/` prefix',
      ],
      limitations: [
        'Component and directive methods (`safe(html) { return this.sanitizer.bypass…(html); }`) are left to NGB001 / NGB002.',
        'The quality of a sanitizer or check is not assessed; any function applied to the value counts.',
        'Whether templates pass untrusted values to the pipe is not determined; template uses are listed as evidence.',
      ],
      falsePositives: [
        'Pipes that are only ever applied to constant, build-time markup (icons, bundled documentation). Prefer a constant map inside the pipe, or document an exception.',
      ],
      remediation:
        'Delete the pipe and bind the value directly: `[innerHTML]="html"` is sanitized by Angular. If markup that Angular strips is required, sanitize inside the pipe (`DOMPurify.sanitize(value)`) before trusting the result. For resource URLs, build the URL from a constant origin or compare it with an allowlist inside the pipe.',
      example: {
        unsafe: `@Pipe({ name: 'safeHtml' })
export class SafeHtmlPipe implements PipeTransform {
  private readonly sanitizer = inject(DomSanitizer);
  transform(value: string) { return this.sanitizer.bypassSecurityTrustHtml(value); }
}`,
        safe: `@Pipe({ name: 'richText' })
export class RichTextPipe implements PipeTransform {
  private readonly sanitizer = inject(DomSanitizer);
  transform(value: string) { return this.sanitizer.bypassSecurityTrustHtml(DOMPurify.sanitize(value)); }
}`,
      },
      references: [
        { title: 'Angular — Trusting safe values', url: 'https://angular.dev/best-practices/security#trusting-safe-values' },
        { title: 'Angular API — DomSanitizer', url: 'https://angular.dev/api/platform-browser/DomSanitizer' },
      ],
    },
  },
  wholeProgram: true,
  analyze(ctx) {
    const t = ctx.ts;
    const byFunction = new Map<ts.SignatureDeclaration, { call: ts.CallExpression; type: string; param: string }[]>();
    for (const call of ctx.index.calls) {
      const type = BYPASS.exec(memberName(ctx, call.expression) ?? '')?.[1];
      const value = call.arguments[0];
      if (!type || !value) continue;
      const info = ctx.symbols.callee(call);
      if (!info || info.declaration || !is(info.receiver, ANGULAR_SANITIZER_MODULES, 'DomSanitizer')) continue;
      const fn = ctx.flow.enclosingFunction(call);
      if (!fn || !reusable(ctx, fn)) continue;
      const param = textLeaves(ctx, value).map((e) => {
        const root = chainRoot(ctx, e);
        const d = t.isIdentifier(root) ? ctx.symbols.declarationOf(root) : undefined;
        return d && t.isParameter(d) && d.parent === fn ? d : undefined;
      }).find((d) => d);
      if (!param || validated(ctx, call, param)) continue;
      if (type === 'ResourceUrl' && hasFixedOrigin(constantPrefix(ctx, value))) continue;
      const list = byFunction.get(fn) ?? [];
      list.push({ call, type, param: param.name.getText() });
      byFunction.set(fn, list);
    }

    const findings: RuleFinding[] = [];
    for (const [fn, calls] of byFunction) {
      const target = reusable(ctx, fn)!;
      calls.sort((a, b) => ORDER.indexOf(a.type) - ORDER.indexOf(b.type));
      const { call, type, param } = calls[0]!;
      if (target.kind === 'helper') {
        if (!isReturned(ctx, call)) continue;
        const context = ({ Html: 'html', Script: 'script', ResourceUrl: 'resource-url', Url: 'url', Style: 'generic' } as const)[type as 'Html'];
        if (ctx.taint.trace(call.arguments[0]!, { context }).flows.length) continue; // NGB001 / NGB002 own the traced path
      }
      const uses = target.pipe ? pipeUses(ctx, target.pipe) : [];
      findings.push({
        node: call,
        message: target.kind === 'pipe'
          ? `Pipe ${target.name} marks whatever a template passes to it as trusted (bypassSecurityTrust${type}); Angular's sanitization is off wherever it is used.`
          : `${target.name}() returns its parameter '${param}' as trusted (bypassSecurityTrust${type}) without sanitizing it; every caller skips Angular's sanitization.`,
        confidence: target.kind === 'pipe' ? 'high' : 'medium',
        severity: type === 'Url' || type === 'Style' ? 'low' : 'medium',
        evidenceKind: 'pattern',
        evidence: [
          `parameter '${param}' reaches bypassSecurityTrust${type}() unsanitized`,
          ...(calls.length > 1 ? [`also bypasses: ${[...new Set(calls.slice(1).map((c) => c.type))].join(', ')}`] : []),
          ...uses.slice(0, 5),
        ],
      });
    }
    return findings;
  },
});
