import type * as ts from 'typescript';
import { defineRule, type RuleFinding } from '@ngbastion/plugin-api';
import { libraryCall } from '../shared/library-config.js';
import { oauthParameters } from '../shared/oauth-requests.js';

const LIBRARY_CALLS: { module: RegExp; name: RegExp; label: string }[] = [
  { module: /^angular-oauth2-oidc$/, name: /^OAuthService\.fetchTokenUsingPasswordFlow(AndLoadUserProfile)?$/, label: 'angular-oauth2-oidc' },
  { module: /^oidc-client-ts$/, name: /^UserManager\.signinResourceOwnerCredentials$/, label: 'oidc-client-ts' },
];

export const ngb114 = defineRule({
  meta: {
    id: 'NGB114',
    name: 'Password grant used from the browser',
    category: 'navigation-auth',
    defaultSeverity: 'medium',
    cwe: ['CWE-522'],
    docs: {
      description:
        "Reports the OAuth 2.0 Resource Owner Password Credentials grant in browser code: token requests with `grant_type=password` and the library methods that send one (`OAuthService.fetchTokenUsingPasswordFlow()` in angular-oauth2-oidc, `UserManager.signinResourceOwnerCredentials()` in oidc-client-ts). The application collects the user's identity-provider password itself instead of redirecting to the provider.",
      rationale:
        "RFC 9700 states that this grant MUST NOT be used, and RFC 10017 repeats it for browser-based applications. It exposes the password to every script in the page rather than only to the identity provider, trains users to type it into other sites, and cannot support multi-factor authentication, passkeys, single sign-on or the provider's phishing and brute-force protection. OAuth 2.1 removes it.",
      patterns: [
        "`{ grant_type: 'password' }` in a request body or `HttpParams({ fromObject })`, `.set('grant_type', 'password')` / `.append(…)`, `'grant_type=password'` in a body string",
        '`OAuthService.fetchTokenUsingPasswordFlow()` / `fetchTokenUsingPasswordFlowAndLoadUserProfile()` (`angular-oauth2-oidc`)',
        '`UserManager.signinResourceOwnerCredentials()` (`oidc-client-ts`)',
        "Extension grants that only start with the word (`http://auth0.com/oauth/grant-type/password-realm`) and server-side files are not reported",
      ],
      limitations: [
        'A grant type that comes from configuration or a function parameter is not evaluated.',
        'Proprietary login endpoints that accept a user name and password without OAuth are not reported.',
      ],
      falsePositives: [
        "A first-party API that reuses the OAuth parameter names for its own login endpoint is reported; the password then never belongs to another party, but the migration advice still applies.",
      ],
      remediation:
        'Use the authorization code flow with PKCE and let the identity provider show the login page. For an embedded login experience use the flow your provider documents for it (hosted or embedded login, passkeys), not the password grant.',
      example: {
        unsafe: `const body = new HttpParams().set('grant_type', 'password').set('username', u).set('password', p);
this.http.post('https://login.example.com/token', body);`,
        safe: `this.oauthService.initCodeFlow(); // redirect to the identity provider, PKCE handled by the library`,
      },
      references: [
        { title: 'RFC 9700 — OAuth 2.0 Security Best Current Practice (2.4)', url: 'https://www.rfc-editor.org/rfc/rfc9700#section-2.4' },
        { title: 'RFC 10017 — OAuth 2.0 for Browser-Based Applications (7.3)', url: 'https://www.rfc-editor.org/rfc/rfc10017#section-7.3' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    const report = (node: ts.Node, evidence: string) => findings.push({
      node,
      message: `Resource owner password credentials grant in browser code (${evidence}); the user's password passes through the application. Use the authorization code flow with PKCE.`,
      confidence: 'high',
      evidenceKind: 'pattern',
      evidence: [evidence],
    });
    for (const p of oauthParameters(ctx)) {
      if (p.name === 'grant_type' && (p.text ?? (p.value && ctx.symbols.constantString(p.value))) === 'password') report(p.node, 'grant_type=password');
    }
    for (const call of ctx.index.calls) {
      const lib = libraryCall(ctx, call);
      const match = lib && LIBRARY_CALLS.find((x) => x.module.test(lib.module) && x.name.test(lib.name));
      if (match) report(call, `${match.label} ${lib.name}()`);
    }
    return findings;
  },
});
