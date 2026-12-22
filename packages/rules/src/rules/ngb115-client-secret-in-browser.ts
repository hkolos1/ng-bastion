import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type RuleFinding } from '@ngbastion/plugin-api';
import { strip } from '../shared/common.js';
import { configValues } from '../shared/library-config.js';
import { oauthParameters } from '../shared/oauth-requests.js';
import { classifySecret } from '../shared/secrets.js';

/** Values that carry no secret: `''`, `undefined`, `null`. */
function empty(ctx: AnalysisContext, e: ts.Expression): boolean {
  return ctx.symbols.constantString(e) === '' || /^(undefined|null)$/.test(strip(ctx, e).getText());
}

/** An inline literal that NGB018 already reports at the same place. */
function coveredByNgb018(ctx: AnalysisContext, e: ts.Expression, name: string): boolean {
  const x = strip(ctx, e);
  // NGB018 sees the property name only for object properties, not for `.set('client_secret', '…')`.
  return ctx.ts.isStringLiteralLike(x) && !!classifySecret(x.text, ctx.ts.isPropertyAssignment(x.parent) ? name : undefined);
}

export const ngb115 = defineRule({
  meta: {
    id: 'NGB115',
    name: 'OAuth client secret used in browser code',
    category: 'navigation-auth',
    defaultSeverity: 'high',
    cwe: ['CWE-522', 'CWE-798'],
    docs: {
      description:
        'Reports OAuth token requests in browser code that authenticate with a `client_secret`, and client secrets passed to browser OIDC libraries (`client_secret` for oidc-client-ts, `dummyClientSecret` for angular-oauth2-oidc). NGB018 finds secret-looking literals wherever they are written; this rule finds the place where a secret is used, including one that comes from an environment file or runtime configuration. A literal that NGB018 already reports in the same place is not repeated.',
      rationale:
        'Browser applications are public clients (RFC 6749, section 2.1): whatever they send can be read in the bundle or the network tab. A client secret there no longer authenticates the application, so anyone can redeem intercepted codes, use the refresh or client-credentials grant and act as your client. It also shows that the client is registered as confidential, which disables the protections providers apply to public clients.',
      patterns: [
        "`{ grant_type: …, client_secret: … }` in one object, `.set('client_secret', …)` / `.append(…)` in a function that also sets `grant_type`, `client_secret=` and `grant_type=` in body strings of one function → high",
        '`client_secret` in `UserManagerSettings` / `OidcClientSettings` / `new UserManager({ … })` (`oidc-client-ts`) → high',
        '`dummyClientSecret` in `AuthConfig` / `OAuthService.configure()` (`angular-oauth2-oidc`) → medium severity: the option exists for providers that insist on a value',
        'Server-side files (SSR entry points, files importing Node or Express modules) are not reported',
      ],
      limitations: [
        'Secrets sent in an HTTP Basic `Authorization` header or under another parameter name are not recognized.',
        'A `client_secret` without a `grant_type` next to it is ignored: administration screens that register OAuth clients send that field legitimately.',
      ],
      falsePositives: [
        'Some providers issue "secrets" for single-page or desktop clients and document them as non-confidential; record that in an exception.',
      ],
      remediation:
        'Register the application as a public client and use the authorization code flow with PKCE without a secret. If the provider requires a confidential client, exchange the code on a backend (backend-for-frontend). Rotate any secret that has been shipped to browsers.',
      example: {
        unsafe: `this.http.post(TOKEN_URL, new HttpParams({ fromObject: {
  grant_type: 'authorization_code', code, client_id: env.clientId, client_secret: env.clientSecret,
} }));`,
        safe: `this.http.post(TOKEN_URL, new HttpParams({ fromObject: {
  grant_type: 'authorization_code', code, client_id: env.clientId, code_verifier: verifier,
} }));`,
      },
      references: [
        { title: 'RFC 6749 — Client types (2.1)', url: 'https://www.rfc-editor.org/rfc/rfc6749#section-2.1' },
        { title: 'RFC 10017 — OAuth 2.0 for Browser-Based Applications', url: 'https://www.rfc-editor.org/rfc/rfc10017' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    const params = oauthParameters(ctx);
    const grants = new Set(params.filter((p) => p.name === 'grant_type').map((p) => p.scope));
    for (const p of params) {
      if (p.name !== 'client_secret' || !grants.has(p.scope)) continue;
      if (p.value && (empty(ctx, p.value) || coveredByNgb018(ctx, p.value, p.name))) continue;
      // `client_secret=` followed by nothing: an empty parameter unless a template placeholder follows.
      if (p.text === '' && !ctx.ts.isTemplateHead(p.node) && !ctx.ts.isTemplateMiddle(p.node) && !ctx.ts.isBinaryExpression(p.node.parent)) continue;
      findings.push({
        node: p.node,
        message: 'OAuth token request in browser code sends a client_secret; browser applications cannot keep it confidential. Use a public client with PKCE or exchange the code on a server.',
        confidence: 'high',
        evidenceKind: 'pattern',
        evidence: ['client_secret and grant_type in the same request'],
        redactSnippet: true,
      });
    }
    const library = (name: string, props: ReturnType<typeof configValues>, severity: 'high' | 'medium') => {
      for (const p of props) {
        if (empty(ctx, p.value) || coveredByNgb018(ctx, p.value, p.key)) continue;
        findings.push({
          node: p.node,
          message: `${name} is configured with a client secret (${p.key}) that is delivered to every visitor; it does not authenticate the application.`,
          confidence: 'high',
          severity,
          evidenceKind: 'pattern',
          evidence: [`library: ${name}`, `option: ${p.key}`],
          redactSnippet: true,
        });
      }
    };
    library('oidc-client-ts', configValues(ctx, /^oidc-client(-ts)?$/, ['UserManager', 'OidcClient', 'UserManagerSettings', 'OidcClientSettings'], 'client_secret'), 'high');
    library('angular-oauth2-oidc', configValues(ctx, /^angular-oauth2-oidc$/, ['AuthConfig', 'OAuthService.configure', 'provideOAuthClient'], 'dummyClientSecret'), 'medium');
    return findings;
  },
});
