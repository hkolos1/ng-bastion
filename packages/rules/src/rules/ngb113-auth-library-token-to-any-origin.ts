import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type Confidence, type RuleFinding, type Severity } from '@ngbastion/plugin-api';
import { memberName, receiverOf, strip } from '../shared/common.js';
import { objectProp } from '../shared/http.js';
import { returns } from '../shared/functions.js';
import { configObjects, configProperties, initializerOf, isFalse, isTrue } from '../shared/library-config.js';

const OAUTH2_OIDC = /^angular-oauth2-oidc$/;
const AUTH0 = /^@auth0\/auth0-angular$/;
const JWT = /^@auth0\/angular-jwt$/;
const AUTH_OIDC = /^angular-auth-oidc-client$/;
const MSAL = /^@azure\/msal-angular$/;

/** URL prefix without any host: every absolute URL (of that scheme) starts with it. */
const anyOrigin = (prefix: string) => /^(https?(:\/{0,2})?)?$/i.test(prefix.trim());

function elements(ctx: AnalysisContext, e: ts.Expression): ts.Expression[] {
  const t = ctx.ts;
  const x = strip(ctx, e);
  if (t.isArrayLiteralExpression(x)) return [...x.elements];
  const init = initializerOf(ctx, x);
  return init && t.isArrayLiteralExpression(strip(ctx, init)) ? elements(ctx, init) : [];
}

function regexSource(ctx: AnalysisContext, e: ts.Expression): string | undefined {
  const t = ctx.ts;
  const x = strip(ctx, initializerOf(ctx, strip(ctx, e)) ?? e);
  if (t.isRegularExpressionLiteral(x)) return x.text.slice(1, x.text.lastIndexOf('/'));
  if (t.isNewExpression(x) && x.expression.getText() === 'RegExp' && x.arguments?.[0]) return ctx.symbols.constantString(x.arguments[0]);
  return undefined;
}

/** `any`: accepts unrelated hosts. `unanchored`: accepts hosts that merely contain the intended one. */
function hostRegex(source: string): 'any' | 'unanchored' | undefined {
  if (source.length > 200) return undefined;
  let re: RegExp;
  try {
    re = new RegExp(source, 'i');
  } catch {
    return undefined;
  }
  if (['attacker.test', 'other.invalid'].every((h) => re.test(h))) return 'any';
  const start = /^(\^|\\\.|\((\?:)?(\^\||\|?\^|\\\.))/.test(source);
  const end = /\$\)*$/.test(source);
  return start && end ? undefined : 'unanchored';
}

/** Entries of a `protectedResourceMap`: `new Map([[key, scopes]])` plus later `.set(key, scopes)` calls. */
function mapEntries(ctx: AnalysisContext, value: ts.Expression): { key: ts.Expression; scopes: ts.Expression | undefined }[] {
  const t = ctx.ts;
  const x = strip(ctx, value);
  const init = initializerOf(ctx, x);
  const map = strip(ctx, init ?? x);
  if (!t.isNewExpression(map)) return [];
  const out = (map.arguments?.[0] ? elements(ctx, map.arguments[0]) : []).flatMap((entry) => {
    const pair = strip(ctx, entry);
    return t.isArrayLiteralExpression(pair) && pair.elements[0] ? [{ key: pair.elements[0], scopes: pair.elements[1] }] : [];
  });
  for (const call of init ? ctx.index.calls : []) {
    const recv = receiverOf(ctx, call.expression);
    if (memberName(ctx, call.expression) === 'set' && recv && call.arguments[0] && initializerOf(ctx, strip(ctx, recv)) === init) out.push({ key: call.arguments[0], scopes: call.arguments[1] });
  }
  return out;
}

export const ngb113 = defineRule({
  meta: {
    id: 'NGB113',
    name: 'Auth library attaches tokens to any origin',
    category: 'navigation-auth',
    defaultSeverity: 'high',
    cwe: ['CWE-522', 'CWE-200'],
    docs: {
      description:
        'Reports the HTTP interceptors of authentication libraries configured so that the access token is added to requests to arbitrary hosts: angular-oauth2-oidc `sendAccessToken` without `allowedUrls`, wildcard entries in Auth0 `allowedList`, angular-auth-oidc-client `secureRoutes` and the MSAL `protectedResourceMap`, and permissive regular expressions in @auth0/angular-jwt `allowedDomains`. Hand-written interceptors are covered by NGB013.',
      rationale:
        "The library's interceptor sees every `HttpClient` request of the application, including calls to analytics, map, translation and other third-party services and any URL built from user input. With a catch-all allowlist each of those hosts receives the user's bearer token and can call your API as that user until it expires.",
      patterns: [
        '`resourceServer: { sendAccessToken: true }` without `allowedUrls` or `customUrlValidation`, or with an `allowedUrls` entry that has no host (`angular-oauth2-oidc`) → high',
        "`httpInterceptor.allowedList` entries `'*'`, `'http*'`, `'https://*'` (also as `uri`) and `uriMatcher: () => true` (`@auth0/auth0-angular`) → high",
        "`secureRoutes` entries `''`, `'*'`, `'https://'`, `'https://*'` (`angular-auth-oidc-client`) → high",
        '`allowedDomains` regular expressions that match unrelated hosts (`/.*/`) → high; expressions missing `^` or `$`, which also match `api.example.com.attacker.test` or `evilapi.example.com` → medium (`@auth0/angular-jwt`)',
        "`protectedResourceMap` keys whose host is a wildcard (`https://*/`, `https://*.com/`) with scopes (`@azure/msal-angular`) → high confidence with `strictMatching: false`, medium otherwise because version 5 limits a host wildcard to one DNS label",
      ],
      limitations: [
        'Prefixes without a trailing slash (`https://api.example.com` in `allowedUrls`) also match `https://api.example.com.attacker.test`; they are not reported because the library documentation recommends that form.',
        'Allowlists built at runtime are not visible.',
      ],
      falsePositives: [
        'Applications that provably call a single backend; an explicit allowlist documents that and protects later additions.',
      ],
      remediation:
        'List the exact API origins that need the token, including the scheme and a trailing slash or path (`https://api.example.com/*`), and anchor regular expressions on both ends (`/^api\\.example\\.com$/`).',
      example: {
        unsafe: `provideOAuthClient({ resourceServer: { sendAccessToken: true } });`,
        safe: `provideOAuthClient({
  resourceServer: { sendAccessToken: true, allowedUrls: ['https://api.example.com/'] },
});`,
      },
      references: [
        { title: 'angular-oauth2-oidc — Calling a Web API with an access token', url: 'https://github.com/manfredsteyer/angular-oauth2-oidc#calling-a-web-api-with-an-access-token' },
        { title: 'Auth0 Angular SDK — Call an API', url: 'https://github.com/auth0/auth0-angular/blob/main/EXAMPLES.md' },
        { title: 'MSAL Angular — MsalInterceptor', url: 'https://github.com/AzureAD/microsoft-authentication-library-for-js/blob/dev/lib/msal-angular/docs/msal-interceptor.md' },
        { title: 'auth0/angular-jwt — allowedDomains', url: 'https://github.com/auth0/angular2-jwt' },
      ],
    },
  },
  analyze(ctx) {
    const t = ctx.ts;
    const found = new Map<ts.Node, RuleFinding>();
    const report = (node: ts.Node, library: string, detail: string, opts: { severity?: Severity; confidence?: Confidence; what?: string } = {}) => found.set(node, {
      node,
      message: `${library} attaches the access token to ${opts.what ?? 'requests to any origin'} (${detail}).`,
      confidence: opts.confidence ?? 'high',
      severity: opts.severity ?? 'high',
      evidenceKind: 'pattern',
      evidence: [`library: ${library}`, detail],
    });
    const each = (modules: RegExp, names: string[], visit: (p: ReturnType<typeof configProperties>[number], root: ts.ObjectLiteralExpression) => void) => {
      for (const root of configObjects(ctx, modules, names)) for (const p of configProperties(ctx, root)) visit(p, root);
    };

    each(OAUTH2_OIDC, ['provideOAuthClient', 'OAuthModule.forRoot', 'OAuthModuleConfig', 'OAuthResourceServerConfig'], (p) => {
      if (p.key !== 'sendAccessToken' || !isTrue(ctx, p.value) || p.owner.properties.some((x) => t.isSpreadAssignment(x) || x.name?.getText() === 'customUrlValidation')) return;
      const urls = objectProp(ctx, p.owner, 'allowedUrls');
      if (!urls || strip(ctx, urls).getText() === 'undefined') report(p.node, 'angular-oauth2-oidc', 'sendAccessToken without allowedUrls');
      else for (const u of elements(ctx, urls)) {
        const c = ctx.symbols.constantString(u);
        if (c !== undefined && anyOrigin(c)) report(u, 'angular-oauth2-oidc', `allowedUrls entry '${c}'`);
      }
    });

    each(AUTH0, ['provideAuth0', 'AuthModule.forRoot', 'AuthConfig', 'AuthClientConfig.set', 'HttpInterceptorConfig'], (p) => {
      if (p.key !== 'allowedList') return;
      for (const entry of elements(ctx, p.value)) {
        const uri = objectProp(ctx, entry, 'uri') ?? entry;
        const c = ctx.symbols.constantString(uri);
        if (c?.endsWith('*') && anyOrigin(c.slice(0, -1))) report(entry, 'Auth0', `allowedList entry '${c}'`);
        const matcher = objectProp(ctx, entry, 'uriMatcher');
        const fn = matcher && ctx.flow.resolveFunction(matcher);
        const results = fn ? returns(ctx, fn) : [];
        if (results.length && results.every((r) => isTrue(ctx, r))) report(entry, 'Auth0', 'uriMatcher always returns true');
      }
    });

    each(AUTH_OIDC, ['provideAuth', 'AuthModule.forRoot', 'OpenIdConfiguration', 'PassedInitialConfig'], (p) => {
      if (p.key !== 'secureRoutes') return;
      for (const entry of elements(ctx, p.value)) {
        const c = ctx.symbols.constantString(entry);
        if (c !== undefined && anyOrigin(c.replace(/\*+$/, ''))) report(entry, 'angular-auth-oidc-client', `secureRoutes entry '${c}'`);
      }
    });

    each(JWT, ['JwtModule.forRoot', 'JWT_OPTIONS', 'JwtConfig', 'JwtModuleOptions'], (p) => {
      if (p.key !== 'allowedDomains') return;
      for (const entry of elements(ctx, p.value)) {
        const source = regexSource(ctx, entry);
        const kind = source === undefined ? undefined : hostRegex(source);
        if (kind === 'any') report(entry, '@auth0/angular-jwt', `allowedDomains expression /${source}/ matches every host`);
        else if (kind) report(entry, '@auth0/angular-jwt', `allowedDomains expression /${source}/ is not anchored with ^ and $`, { severity: 'medium', confidence: 'medium', what: 'hosts that merely contain the intended name' });
      }
    });

    each(MSAL, ['MsalInterceptorConfiguration', 'MSAL_INTERCEPTOR_CONFIG', 'MsalModule.forRoot'], (p) => {
      if (p.key !== 'protectedResourceMap') return;
      const strict = objectProp(ctx, p.owner, 'strictMatching');
      const legacy = !!strict && isFalse(ctx, strict);
      for (const { key, scopes } of mapEntries(ctx, p.value)) {
        if (scopes && strip(ctx, scopes).kind === t.SyntaxKind.NullKeyword) continue;
        const c = ctx.symbols.constantString(key);
        if (c && /^(https?|\*):\/\/\*+(\.[a-z]{2,6})?(:[\d*]+)?(\/|$)/i.test(c)) report(key, 'MSAL', `protectedResourceMap key '${c}'`, { confidence: legacy ? 'high' : 'medium', what: 'requests to hosts matched by a wildcard' });
      }
    });
    return [...found.values()];
  },
});
