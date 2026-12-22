import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type RuleFinding, type Severity } from '@ngbastion/plugin-api';
import { strip } from '../shared/common.js';
import { hostingHeaders } from '../shared/files.js';
import { objectLiteral, objectProp } from '../shared/http.js';
import { environmentGuarded, exportOf, fastifyRegistration, isFalse } from '../shared/packages.js';

interface Header {
  /** helmet option names (current and legacy). */
  options: string[];
  header: string;
  severity: Severity;
  effect: string;
}

const HEADERS: Header[] = [
  { options: ['contentSecurityPolicy'], header: 'Content-Security-Policy', severity: 'medium', effect: 'injected scripts run without any second line of defence' },
  { options: ['frameguard', 'xFrameOptions'], header: 'X-Frame-Options', severity: 'medium', effect: 'other sites can frame the application (clickjacking)' },
  { options: ['hsts', 'strictTransportSecurity'], header: 'Strict-Transport-Security', severity: 'low', effect: 'browsers may be downgraded to plain HTTP' },
  { options: ['noSniff', 'xContentTypeOptions'], header: 'X-Content-Type-Options', severity: 'low', effect: 'browsers may interpret uploads or JSON as scripts' },
];

/** Whether the project visibly sends the header (or its CSP equivalent) some other way. */
function sentElsewhere(ctx: AnalysisContext, h: Header): boolean {
  const name = h.header.toLowerCase();
  if (ctx.index.stringLiterals.some((l) => l.text.toLowerCase() === name) || hostingHeaders(ctx, h.header).length) return true;
  // helmet.contentSecurityPolicy({ … }) / helmet.frameguard() mounted separately.
  if (ctx.index.calls.some((c) => {
    const x = exportOf(ctx, c.expression);
    return x?.module === 'helmet' && h.options.includes(x.name);
  })) return true;
  if (h.header === 'X-Frame-Options') return ctx.sourceFiles.some((sf) => /frame-?ancestors/i.test(sf.text)) || hostingHeaders(ctx, 'Content-Security-Policy').some((p) => /frame-ancestors/i.test(p.value));
  if (h.header !== 'Content-Security-Policy') return false;
  if (/"autoCsp":(true|\{)/.test(JSON.stringify(ctx.project.angularProject ?? {}))) return true;
  const html = ctx.project.indexHtml && ctx.readFile(ctx.project.indexHtml);
  return !!html && /http-equiv\s*=\s*["']?content-security-policy/i.test(html.replace(/<!--[\s\S]*?-->/g, ''));
}

export const ngb148 = defineRule({
  meta: {
    id: 'NGB148',
    name: 'Security headers explicitly disabled',
    category: 'ssr',
    defaultSeverity: 'medium',
    cwe: ['CWE-693', 'CWE-1021'],
    docs: {
      description:
        'Reports `helmet` / `@fastify/helmet` configurations that switch off a default protection — `contentSecurityPolicy: false`, `frameguard` / `xFrameOptions: false`, `hsts` / `strictTransportSecurity: false` (or `maxAge: 0`), `noSniff` / `xContentTypeOptions: false` — when the project does not visibly send that header in another way.',
      rationale:
        'Helmet enables these headers because they limit the damage of other bugs: the CSP stops injected scripts, `X-Frame-Options` / `frame-ancestors` stop clickjacking, HSTS stops downgrade attacks. They are often disabled to get past a blocked script during development and stay disabled in production.',
      patterns: [
        '`helmet({ contentSecurityPolicy: false })` and `app.register(helmet, { contentSecurityPolicy: false })` — medium',
        "`frameguard: false` / `xFrameOptions: false` — medium, only when helmet's CSP (which contains `frame-ancestors 'self'`) is disabled as well",
        '`hsts: false`, `strictTransportSecurity: false`, `{ maxAge: 0 }` and `noSniff: false`, `xContentTypeOptions: false` — low',
        'Not reported when the header name appears in the code (`res.setHeader("Content-Security-Policy", …)`), in hosting configuration (`firebase.json`, `vercel.json`, `staticwebapp.config.json`, `_headers`), as a CSP `<meta>` tag, through Angular `autoCsp`, or via a separate `helmet.<header>()` call',
        'Only the literal `false` is reported; environment-dependent values and calls inside an environment check are ignored',
      ],
      limitations: [
        'Servers that never use helmet are not reported; a missing header is not visible in code.',
        'Headers added by a reverse proxy, CDN or ingress are not visible.',
      ],
      falsePositives: [
        'The header is set by a reverse proxy in front of the server (common for HSTS). Disable the rule for that call and note where the header is configured.',
      ],
      remediation:
        'Keep the defaults and configure instead of disabling: pass `contentSecurityPolicy: { directives: { … } }` with nonces for the inline scripts of the SSR page (Angular `ngCspNonce` / `autoCsp`), start with `reportOnly: true` if needed, and allow specific embedding sites through `frameAncestors`.',
      example: {
        unsafe: 'app.use(helmet({ contentSecurityPolicy: false }));',
        safe: "app.use(helmet({ contentSecurityPolicy: { directives: { scriptSrc: [\"'self'\", (req, res) => `'nonce-${res.locals.nonce}'`] } } }));",
      },
      references: [
        { title: 'Helmet — reference', url: 'https://helmetjs.github.io/' },
        { title: 'OWASP — HTTP Security Response Headers Cheat Sheet', url: 'https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html' },
      ],
    },
  },
  wholeProgram: true,
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    for (const call of ctx.index.calls) {
      const x = exportOf(ctx, call.expression);
      const options = x?.module === 'helmet' && ['default', 'helmet'].includes(x.name) ? objectLiteral(ctx, call.arguments[0]) : fastifyRegistration(ctx, call, ['@fastify/helmet', 'fastify-helmet']);
      if (!options || environmentGuarded(ctx, call)) continue;
      const disabled = (h: Header): ts.Expression | undefined => {
        for (const o of h.options) {
          const v = objectProp(ctx, options, o);
          if (!v) continue;
          const maxAge = o === 'hsts' || o === 'strictTransportSecurity' ? objectProp(ctx, strip(ctx, v), 'maxAge') : undefined;
          if (isFalse(ctx, v) || (maxAge && ctx.symbols.constantString(maxAge) === '0')) return v;
        }
        return undefined;
      };
      const cspOff = !!disabled(HEADERS[0]!);
      for (const h of HEADERS) {
        const node = disabled(h);
        if (!node || (h.header === 'X-Frame-Options' && !cspOff) || sentElsewhere(ctx, h)) continue;
        findings.push({
          node: node.parent,
          message: `helmet is configured not to send ${h.header} and the project does not set it elsewhere; ${h.effect}.`,
          confidence: 'medium',
          severity: h.severity,
          evidenceKind: 'pattern',
          evidence: [node.parent.getText().slice(0, 80), `no other ${h.header} found in code, index.html or hosting configuration`],
        });
      }
    }
    return findings;
  },
});
