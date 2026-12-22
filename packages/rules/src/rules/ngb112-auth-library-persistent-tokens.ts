import type * as ts from 'typescript';
import { defineRule, type RuleFinding, type Severity } from '@ngbastion/plugin-api';
import { memberName, strip } from '../shared/common.js';
import { objectProp } from '../shared/http.js';
import { returns } from '../shared/functions.js';
import { configObjects, configProperties, importOf, initializerOf, isLocalStorage, libraryCall, objectsOf, providedValues } from '../shared/library-config.js';

const MSAL = /^@azure\/msal-(browser|angular)$/;
const AUTH0 = /^@auth0\/auth0-(angular|spa-js)$/;
const OIDC_CLIENT = /^oidc-client(-ts)?$/;
const OAUTH2_OIDC = /^angular-oauth2-oidc$/;
const AUTH_OIDC = /^angular-auth-oidc-client$/;

export const ngb112 = defineRule({
  meta: {
    id: 'NGB112',
    name: 'Auth library persists tokens in localStorage',
    category: 'sensitive-data',
    defaultSeverity: 'high',
    cwe: ['CWE-922'],
    docs: {
      description:
        'Reports authentication libraries configured to keep access, refresh and ID tokens in `localStorage`: MSAL `cacheLocation`, Auth0 `cacheLocation` / `LocalStorageCache`, oidc-client-ts `userStore`, angular-oauth2-oidc `setStorage()` / `OAuthStorage`, and angular-auth-oidc-client `DefaultLocalStorageService`. NGB014 reports direct `localStorage.setItem()` calls; here the library does the writing.',
      rationale:
        'All of these libraries default to memory or `sessionStorage`; `localStorage` is an explicit opt-in, usually to survive a reload or share a session between tabs. It leaves tokens — including long-lived refresh tokens — on disk after the tab is closed, readable by any script that ever runs in the origin. One XSS bug or compromised dependency is then enough to take the session away to another machine.',
      patterns: [
        "`cacheLocation: 'localStorage'` / `BrowserCacheLocation.LocalStorage` in the configuration of `PublicClientApplication` and its factories or a `Configuration` object (`@azure/msal-browser`) → medium severity, because MSAL 4+ encrypts the cache with a key held in a session cookie",
        "`cacheLocation: 'localstorage'` or `cache: new LocalStorageCache()` for `provideAuth0()`, `AuthModule.forRoot()`, `createAuth0Client()`, `new Auth0Client()` → high",
        '`userStore: new WebStorageStateStore({ store: localStorage })` (`oidc-client-ts`, `oidc-client`) → high',
        '`OAuthService.setStorage(localStorage)` or a provider for `OAuthStorage` that resolves to `localStorage` (`angular-oauth2-oidc`) → high',
        '`{ provide: AbstractSecurityStorage, useClass: DefaultLocalStorageService }` (`angular-auth-oidc-client`) → high',
      ],
      limitations: [
        'Libraries that use persistent storage by default without configuration (Firebase Authentication, AWS Amplify, Supabase) are not reported.',
        'Custom storage classes that wrap `localStorage` are not followed; their direct writes are covered by NGB014 when the names are recognizable.',
        'Configuration loaded at runtime is not visible.',
      ],
      falsePositives: [
        'Applications that accept the risk for cross-tab sign-in with short-lived, sender-constrained tokens; document an exception.',
      ],
      remediation:
        'Keep the library default (memory or `sessionStorage`) and restore the session with a silent request to the identity provider. For high-value applications use a backend-for-frontend that keeps tokens on the server and gives the browser an `HttpOnly` session cookie.',
      example: {
        unsafe: `provideAuth0({ domain, clientId, cacheLocation: 'localstorage', useRefreshTokens: true });`,
        safe: `provideAuth0({ domain, clientId, useRefreshTokens: true }); // cacheLocation defaults to 'memory'`,
      },
      references: [
        { title: 'RFC 10017 — OAuth 2.0 for Browser-Based Applications (token storage)', url: 'https://www.rfc-editor.org/rfc/rfc10017' },
        { title: 'MSAL Browser — Caching', url: 'https://github.com/AzureAD/microsoft-authentication-library-for-js/blob/dev/lib/msal-browser/docs/caching.md' },
        { title: 'OWASP HTML5 Security — Local Storage', url: 'https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#local-storage' },
      ],
    },
  },
  analyze(ctx) {
    const t = ctx.ts;
    const found = new Map<ts.Node, RuleFinding>();
    const report = (node: ts.Node, library: string, setting: string, severity: Severity = 'high') => found.set(node, {
      node,
      message: `${library} is configured to keep tokens in localStorage (${setting}); they outlive the tab and are readable by any script running in the page.`,
      confidence: 'high',
      severity,
      evidenceKind: 'pattern',
      evidence: [`library: ${library}`, setting],
    });

    for (const o of configObjects(ctx, MSAL, ['Configuration', 'PublicClientApplication', 'PublicClientApplication.createPublicClientApplication', 'createStandardPublicClientApplication', 'createNestablePublicClientApplication'])) {
      for (const p of configProperties(ctx, o)) {
        if (p.key === 'cacheLocation' && (ctx.symbols.constantString(p.value) === 'localStorage' || memberName(ctx, p.value) === 'LocalStorage')) report(p.node, 'MSAL', "cacheLocation: 'localStorage'", 'medium');
      }
    }
    for (const o of configObjects(ctx, AUTH0, ['provideAuth0', 'AuthModule.forRoot', 'AuthConfig', 'AuthClientConfig.set', 'Auth0ClientOptions', 'createAuth0Client', 'Auth0Client'])) {
      for (const p of configProperties(ctx, o)) {
        if (p.key === 'cacheLocation' && ctx.symbols.constantString(p.value) === 'localstorage') report(p.node, 'Auth0', "cacheLocation: 'localstorage'");
        const v = strip(ctx, p.value);
        if (p.key === 'cache' && t.isNewExpression(v) && importOf(ctx, v.expression)?.name === 'LocalStorageCache') report(p.node, 'Auth0', 'cache: new LocalStorageCache()');
      }
    }
    for (const o of configObjects(ctx, OIDC_CLIENT, ['UserManager', 'UserManagerSettings'])) {
      for (const p of configProperties(ctx, o)) {
        if (p.key !== 'userStore') continue;
        const store = strip(ctx, initializerOf(ctx, strip(ctx, p.value)) ?? p.value);
        if (!t.isNewExpression(store) || importOf(ctx, store.expression)?.name !== 'WebStorageStateStore') continue;
        if (objectsOf(ctx, store).some((s) => isLocalStorage(ctx, objectProp(ctx, s, 'store')))) report(p.node, 'oidc-client-ts', 'userStore backed by localStorage');
      }
    }
    for (const call of ctx.index.calls) {
      const lib = libraryCall(ctx, call);
      if (lib?.name === 'OAuthService.setStorage' && OAUTH2_OIDC.test(lib.module) && isLocalStorage(ctx, call.arguments[0])) report(call, 'angular-oauth2-oidc', 'setStorage(localStorage)');
    }
    for (const v of providedValues(ctx, OAUTH2_OIDC, 'OAuthStorage')) {
      const fn = ctx.flow.resolveFunction(v);
      if (isLocalStorage(ctx, v) || (fn && returns(ctx, fn).some((r) => isLocalStorage(ctx, r)))) report(v.parent, 'angular-oauth2-oidc', 'OAuthStorage provided as localStorage');
    }
    for (const v of providedValues(ctx, AUTH_OIDC, 'AbstractSecurityStorage')) {
      if (importOf(ctx, strip(ctx, v))?.name === 'DefaultLocalStorageService') report(v.parent, 'angular-auth-oidc-client', 'DefaultLocalStorageService');
    }
    return [...found.values()];
  },
});
