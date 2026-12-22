import type * as ts from 'typescript';
import { defineRule, type RuleFinding } from '@ngbastion/plugin-api';
import { memberName, relative } from '../shared/common.js';
import { parseCsp } from '../shared/csp.js';
import { hostingHeaders, type ObservedHeader } from '../shared/files.js';
import { objectLiteral, objectProp } from '../shared/http.js';
import { nginxFiles, walkNginx } from '../shared/nginx.js';
import { isFalse } from '../shared/packages.js';

/** Headers that show that the file is where the project maintains its security headers. */
const SECURITY_HEADERS = ['X-Content-Type-Options', 'Referrer-Policy', 'Strict-Transport-Security', 'Permissions-Policy', 'Cross-Origin-Opener-Policy', 'X-XSS-Protection'];
const CSP = 'Content-Security-Policy';
const XFO = 'X-Frame-Options';

/** `DENY` and `SAMEORIGIN` are the only values browsers support; variables are assumed to be fine. */
const framesDenied = (header: string, value: string): boolean => {
  if (/\$/.test(value)) return true;
  if (header === XFO) return /^\s*(deny|sameorigin)\s*$/i.test(value);
  const ancestors = parseCsp(value).get('frame-ancestors');
  return !!ancestors && !ancestors.some((s) => /^(\*|https?:)$/i.test(s));
};

export const ngb130 = defineRule({
  meta: {
    id: 'NGB130',
    name: 'Missing clickjacking protection',
    category: 'security-config',
    defaultSeverity: 'medium',
    cwe: ['CWE-1021'],
    docs: {
      description:
        'Reports hosting configurations that define security headers but do not control who may embed the app in a frame: neither a `Content-Security-Policy` with a restrictive `frame-ancestors` directive nor `X-Frame-Options: DENY | SAMEORIGIN` is set. Configurations without any security header are not reported, because the headers may be set elsewhere.',
      rationale:
        'Without this protection any site can load the app in an invisible frame and trick a signed-in user into clicking on it, for example to confirm a payment or change a setting. The protection must be sent as an HTTP header: `frame-ancestors` is ignored in a `<meta>` tag, so an Angular app cannot add it in `index.html`.',
      patterns: [
        'Files: `firebase.json`, `vercel.json`, `staticwebapp.config.json`, `_headers`, and nginx configuration with `add_header`',
        'Reported when the file sets at least one of `X-Content-Type-Options`, `Referrer-Policy`, `Strict-Transport-Security`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `X-XSS-Protection` or `Content-Security-Policy`, at the first of them',
        'Values that do not protect: `X-Frame-Options: ALLOW-FROM …` / `ALLOWALL` (ignored by browsers), `frame-ancestors *` / `https:`, and `Content-Security-Policy-Report-Only`',
        'Not reported when any hosting configuration in the project, or a constant `setHeader()` / `set()` / `header()` call or `helmet()` in server code, sets the protection',
      ],
      limitations: [
        'Headers set by a CDN, load balancer or hosting console are not visible.',
        'The rule checks the project as a whole, not each route: protection on one path only counts as protection.',
        'Other hosting formats (`netlify.toml`, Apache, Caddy) are not read.',
      ],
      falsePositives: [
        'Apps that are meant to be embedded anywhere, such as widgets or public documentation without user sessions.',
        'Headers added by infrastructure outside the repository.',
      ],
      remediation:
        "Send `Content-Security-Policy: frame-ancestors 'none'` (or `'self'` and the origins that embed the app) for all pages, and `X-Frame-Options: DENY` for old browsers.",
      example: {
        unsafe: `"headers": [{ "key": "X-Content-Type-Options", "value": "nosniff" }]`,
        safe: `"headers": [
  { "key": "X-Content-Type-Options", "value": "nosniff" },
  { "key": "Content-Security-Policy", "value": "frame-ancestors 'none'" }
]`,
      },
      references: [
        { title: 'OWASP — Clickjacking Defense Cheat Sheet', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html' },
        { title: 'MDN — CSP: frame-ancestors', url: 'https://developer.mozilla.org/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/frame-ancestors' },
      ],
    },
  },
  wholeProgram: true,
  analyze(ctx) {
    const seen: { header: string; h: ObservedHeader }[] = [XFO, CSP, ...SECURITY_HEADERS].flatMap((header) => hostingHeaders(ctx, header).map((h) => ({ header, h })));
    for (const f of nginxFiles(ctx)) {
      walkNginx(f.directives, (d) => {
        const [name, value] = d.args;
        const header = [XFO, CSP, ...SECURITY_HEADERS].find((x) => x.toLowerCase() === name?.toLowerCase());
        if (d.name === 'add_header' && header && value !== undefined) seen.push({ header, h: { value, location: f.loc(d), origin: relative(ctx, f.file) } });
      });
    }
    if (!seen.length || seen.some((s) => (s.header === XFO || s.header === CSP) && framesDenied(s.header, s.h.value))) return [];
    const inCode = ctx.index.calls.some((c) => {
      const name = memberName(ctx, c.expression) ?? c.expression.getText();
      if (name === 'helmet') {
        // Helmet sends both headers unless both are switched off.
        const options = objectLiteral(ctx, c.arguments[0]);
        const off = (...keys: string[]) => keys.some((k) => isFalse(ctx, objectProp(ctx, options, k)));
        return !(off('contentSecurityPolicy') && off('frameguard', 'xFrameOptions'));
      }
      const [k, v] = c.arguments as unknown as (ts.Expression | undefined)[];
      if (!k || !v || !['setHeader', 'set', 'header', 'append'].includes(name)) return false;
      const header = [XFO, CSP].find((x) => x.toLowerCase() === ctx.symbols.constantString(k)?.toLowerCase());
      return !!header && framesDenied(header, ctx.symbols.constantString(v) ?? '$');
    });
    if (inCode) return [];

    const findings: RuleFinding[] = [];
    for (const origin of new Set(seen.map((s) => s.h.origin))) {
      const own = seen.filter((s) => s.h.origin === origin).sort((a, b) => a.h.location.line - b.h.location.line);
      const weak = own.find((s) => s.header === XFO || /frame-ancestors/i.test(s.h.value));
      findings.push({
        location: (weak ?? own[0]!).h.location,
        message: weak
          ? `${origin}: ${weak.header}: ${weak.h.value} does not stop other sites from framing the app (clickjacking).`
          : `${origin} sets security headers but neither CSP frame-ancestors nor X-Frame-Options; any site can frame the app (clickjacking).`,
        confidence: weak ? 'high' : 'medium',
        evidenceKind: 'pattern',
        evidence: [`headers in this file: ${[...new Set(own.map((s) => s.header))].join(', ')}`],
      });
    }
    return findings;
  },
});
