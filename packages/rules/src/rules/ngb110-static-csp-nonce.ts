import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type Confidence, type RuleFinding, type SourceLocation } from '@ngbastion/plugin-api';
import { importedFrom, relative, strip } from '../shared/common.js';
import { hostingHeaders, textLocation } from '../shared/files.js';
import { returns } from '../shared/functions.js';
import { objectProp } from '../shared/http.js';

const HEADER = 'content-security-policy';
const NONCE_SOURCE = /'nonce-([^'\s]+)'/i;
/** Values a server or build step is expected to replace: `{{nonce}}`, `__CSP_NONCE__`, `randomNonceGoesHere`, `$request_id`. */
const PLACEHOLDER = /[{}<>%$#@*[\]]|^_|_$|nonce|placeholder|random|replace|csp|here$|change|^$/i;

interface Nonce {
  value: string;
  where: string;
  confidence: Confidence;
  node?: ts.Node;
  location?: SourceLocation;
}

function inIndexHtml(ctx: AnalysisContext): Nonce[] {
  const file = ctx.project.indexHtml;
  const text = file && ctx.readFile(file);
  if (!file || !text) return [];
  const html = text.replace(/<!--[\s\S]*?-->/g, (c) => ' '.repeat(c.length));
  const out: Nonce[] = [];
  for (const tag of html.matchAll(/<([a-z][\w-]*)\b(?:"[^"]*"|'[^']*'|[^'">])*>/gi)) {
    const at = (value: string, where: string, confidence: Confidence) =>
      out.push({ value, where: `${where} in ${relative(ctx, file)}`, confidence, location: textLocation(file, text, tag.index, tag[0].length) });
    const attr = /\s(ngCspNonce|nonce)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/i.exec(tag[0]);
    if (attr) at(attr[2] ?? attr[3] ?? attr[4] ?? '', `${attr[1]!.toLowerCase() === 'nonce' ? 'nonce' : 'ngCspNonce'} attribute of <${tag[1]}>`, 'medium');
    if (/^meta$/i.test(tag[1]!) && /http-equiv\s*=\s*["']?content-security-policy["'\s>]/i.test(tag[0])) {
      const m = NONCE_SOURCE.exec(tag[0]);
      if (m) at(m[1]!, 'Content-Security-Policy <meta>', 'medium');
    }
  }
  return out;
}

/** The string literal is part of a policy: a directive list, or a value under a CSP-related name. */
function inPolicy(ctx: AnalysisContext, lit: ts.StringLiteral | ts.NoSubstitutionTemplateLiteral): boolean {
  const t = ctx.ts;
  if (/\b(script|style|default)-src(-elem)?\b/i.test(lit.text)) return true;
  let n: ts.Node = lit.parent;
  for (let i = 0; n && i < 6; i++, n = n.parent) {
    if ((t.isPropertyAssignment(n) || t.isVariableDeclaration(n) || t.isPropertyDeclaration(n)) && /^['"]?(script|style|default)-?src|csp|content-?security/i.test(n.name.getText())) return true;
    if (t.isFunctionLike(n)) return false;
  }
  return false;
}

function inCode(ctx: AnalysisContext): Nonce[] {
  const t = ctx.ts;
  const out: Nonce[] = [];
  const add = (node: ts.Node, text: string | undefined, where: string) => {
    const m = text && NONCE_SOURCE.exec(text);
    if (m) out.push({ value: m[1]!, where, confidence: 'high', node });
  };
  for (const lit of ctx.index.stringLiterals) {
    // Imported JSON modules are data (documentation, fixtures), not a policy the application sends.
    if (lit.getSourceFile().fileName.endsWith('.json')) continue;
    if (lit.text.toLowerCase() === HEADER) {
      const p = lit.parent;
      const value = t.isCallExpression(p) && p.arguments[0] === lit ? p.arguments[1] : t.isPropertyAssignment(p) && p.name === lit ? p.initializer : undefined;
      // Literal values are found below; this resolves constants spliced into the policy.
      if (value && !t.isStringLiteralLike(strip(ctx, value))) add(value, ctx.symbols.constantString(value), 'Content-Security-Policy header set in code');
    } else if (NONCE_SOURCE.test(lit.text) && inPolicy(ctx, lit)) add(lit, lit.text, 'Content-Security-Policy value in code');
  }
  // { provide: CSP_NONCE, useValue: 'literal' } / useFactory: () => 'literal'
  for (const sf of ctx.sourceFiles) {
    if (!sf.text.includes('CSP_NONCE')) continue;
    const visit = (n: ts.Node): void => {
      const token = t.isObjectLiteralExpression(n) ? objectProp(ctx, n, 'provide') : undefined;
      if (token && importedFrom(ctx, strip(ctx, token), '@angular/core', 'CSP_NONCE')) {
        const factory = objectProp(ctx, n as ts.ObjectLiteralExpression, 'useFactory');
        const fn = factory && ctx.flow.resolveFunction(factory);
        const values = fn ? returns(ctx, fn) : [objectProp(ctx, n as ts.ObjectLiteralExpression, 'useValue')];
        for (const v of values) {
          const value = v && ctx.symbols.constantString(v);
          if (v && value !== undefined) out.push({ value, where: 'CSP_NONCE provider', confidence: 'high', node: v });
        }
      }
      t.forEachChild(n, visit);
    };
    visit(sf);
  }
  return out;
}

export const ngb110 = defineRule({
  meta: {
    id: 'NGB110',
    name: 'Static CSP nonce',
    category: 'security-config',
    defaultSeverity: 'medium',
    cwe: ['CWE-330', 'CWE-693'],
    docs: {
      description:
        'Reports Content Security Policy nonces that are constants in the repository: `ngCspNonce` / `nonce` attributes with a literal value in index.html, `{ provide: CSP_NONCE, useValue: "literal" }`, and `\'nonce-…\'` sources in policies written in code, in a `<meta>` tag or in hosting configuration (`firebase.json`, `vercel.json`, `staticwebapp.config.json`, `_headers`).',
      rationale:
        'A nonce protects only because an attacker cannot know it: injected markup without the current nonce is blocked. A value that is the same in every response can be read from the page source once and put into every payload (`<script nonce="…">`), so the policy looks strict but allows injected scripts. The Angular security guide requires nonces that are unique per request and says not to hard-code them.',
      patterns: [
        'index.html: `<app-root ngCspNonce="d29ybGQ=">`, `<script nonce="…">`, `<style nonce="…">`, `<meta http-equiv="Content-Security-Policy" content="… \'nonce-…\'">` (medium confidence; high when a configured header uses the same nonce)',
        '`CSP_NONCE` from `@angular/core` provided with a constant `useValue` or a `useFactory` that returns a constant',
        "Constant `'nonce-…'` in a `Content-Security-Policy` header set in code, in helmet directive arrays, and in static hosting headers",
        'Placeholders are not reported: `{{nonce}}`, `<%= nonce %>`, `${NONCE}`, `__CSP_NONCE__`, `$request_id`, `randomNonceGoesHere`',
      ],
      limitations: [
        'A nonce generated once at startup or cached by a CDN is static as well but is not detected.',
        'nginx / Apache configuration files are not analyzed.',
      ],
      falsePositives: [
        'A literal that the server replaces on every response although it does not look like a placeholder. Name it `__CSP_NONCE__` to make the intent clear.',
      ],
      remediation:
        "Generate a random nonce per response (`crypto.randomBytes(16).toString('base64')`), and insert it into both the header and `ngCspNonce`. On static hosting use hashes instead: set `security.autoCsp: true` in angular.json.",
      example: {
        unsafe: `<app-root ngCspNonce="d29ybGQ="></app-root>`,
        safe: `<app-root ngCspNonce="__CSP_NONCE__"></app-root> <!-- replaced by the server for every response -->`,
      },
      references: [
        { title: 'Angular — Content security policy', url: 'https://angular.dev/best-practices/security#content-security-policy' },
        { title: 'Angular API — CSP_NONCE', url: 'https://angular.dev/api/core/CSP_NONCE' },
        { title: 'W3C CSP3 — Nonce reuse', url: 'https://www.w3.org/TR/CSP3/#security-nonces' },
      ],
    },
  },
  wholeProgram: true,
  analyze(ctx) {
    const nonces: Nonce[] = [
      ...inIndexHtml(ctx),
      ...inCode(ctx),
      ...hostingHeaders(ctx, HEADER).flatMap((h): Nonce[] => {
        const m = NONCE_SOURCE.exec(h.value);
        return m ? [{ value: m[1]!, where: `Content-Security-Policy header in ${h.origin}`, confidence: 'high', location: h.location }] : [];
      }),
    ].filter((n) => !PLACEHOLDER.test(n.value));

    // One finding per nonce and file: index.html usually repeats the value.
    const groups = new Map<string, Nonce[]>();
    for (const n of nonces) {
      const key = `${n.location?.file ?? n.node!.getSourceFile().fileName}\0${n.value}`;
      groups.set(key, [...(groups.get(key) ?? []), n]);
    }
    return [...groups.values()].map(([first, ...others]): RuleFinding => ({
      ...(first!.node ? { node: first!.node } : { location: first!.location! }),
      message: `Static CSP nonce '${first!.value}' (${first!.where}): the value is the same for every response, so injected scripts can carry it and pass the policy.`,
      confidence: nonces.some((n) => n.value === first!.value && n.confidence === 'high') ? 'high' : 'medium',
      evidenceKind: 'pattern',
      evidence: ['nonce is a constant in the repository', ...others.map((o) => `also used: ${o.where}`)],
    }));
  },
});
