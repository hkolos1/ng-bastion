import { describe, expect, it } from 'vitest';
import { one } from './helpers.js';

describe('NGB113 auth library attaches tokens to any origin', () => {
  it('reports angular-oauth2-oidc sendAccessToken without a usable allowlist', async () => {
    const res = await one('NGB113', `import { OAuthModule, provideOAuthClient } from 'angular-oauth2-oidc';
export const a = provideOAuthClient({ resourceServer: { sendAccessToken: true } });
export const b = OAuthModule.forRoot({ resourceServer: { allowedUrls: ['https://'], sendAccessToken: true } });`);
    expect(res).toHaveLength(2);
    expect(res[0]).toMatchObject({ severity: 'high', confidence: 'high' });
  });

  it('reports Auth0 and angular-auth-oidc-client wildcards', async () => {
    const res = await one('NGB113', `import { provideAuth0 } from '@auth0/auth0-angular';
import { provideAuth } from 'angular-auth-oidc-client';
export const a = provideAuth0({ httpInterceptor: { allowedList: ['*', { uri: 'https://*', tokenOptions: {} }, { uriMatcher: () => true }] } });
export const b = provideAuth({ config: { authority: 'x', secureRoutes: ['https://'] } });`);
    expect(res).toHaveLength(4);
  });

  it('reports permissive and unanchored @auth0/angular-jwt expressions', async () => {
    const res = await one('NGB113', `import { JwtModule, JWT_OPTIONS } from '@auth0/angular-jwt';
export const a = JwtModule.forRoot({ config: { allowedDomains: [/.*/, /api\\.example\\.com/] } });
export function options() { return { allowedDomains: [new RegExp('example\\\\.com$')] }; }
export const b = { provide: JWT_OPTIONS, useFactory: options };`);
    expect(res.map((f) => `${f.severity}/${f.confidence}`).sort()).toEqual(['high/high', 'medium/medium', 'medium/medium']);
  });

  it('reports MSAL host wildcards, with high confidence for legacy matching', async () => {
    const code = (extra: string) => `import { MsalInterceptorConfiguration } from '@azure/msal-angular';
export function factory(): MsalInterceptorConfiguration {
  const protectedResourceMap = new Map<string, string[] | null>([['https://graph.microsoft.com/v1.0/me', ['user.read']]]);
  protectedResourceMap.set('https://*/', ['api.read']);
  protectedResourceMap.set('https://*/public', null);
  return { interactionType: 'redirect' as never, protectedResourceMap${extra} };
}`;
    const strict = await one('NGB113', code(''));
    expect(strict).toHaveLength(1);
    expect(strict[0]!.confidence).toBe('medium');
    expect((await one('NGB113', code(', strictMatching: false')))[0]!.confidence).toBe('high');
  });

  it('safe: explicit origins, anchored expressions and custom validation', async () => {
    expect(await one('NGB113', `import { provideOAuthClient } from 'angular-oauth2-oidc';
import { provideAuth0 } from '@auth0/auth0-angular';
import { JwtModule } from '@auth0/angular-jwt';
import { provideAuth } from 'angular-auth-oidc-client';
import { MsalInterceptorConfiguration } from '@azure/msal-angular';
export const a = provideOAuthClient({ resourceServer: { sendAccessToken: true, allowedUrls: ['https://api.example.com/'] } });
export const a2 = provideOAuthClient({ resourceServer: { sendAccessToken: true, customUrlValidation: (u) => u.startsWith('https://api.example.com/') } });
export const a3 = provideOAuthClient({ resourceServer: { sendAccessToken: false } });
export const b = provideAuth0({ httpInterceptor: { allowedList: ['/api/*', 'https://api.example.com/*'] } });
export const c = JwtModule.forRoot({ config: { allowedDomains: ['api.example.com', /^api\\.example\\.com$/, /(^|\\.)example\\.com$/, /\\.example\\.com$/] } });
export const d = provideAuth({ config: { secureRoutes: ['https://api.example.com/', 'https://*.example.com/*'] } });
export const e: MsalInterceptorConfiguration = { protectedResourceMap: new Map([['https://*.contoso.com/api/*', ['x']]]) } as never;`)).toEqual([]);
  });

  it('false-positive regression: other libraries with the same option names', async () => {
    expect(await one('NGB113', `import { configure } from './cors';
configure({ allowedList: ['*'], allowedDomains: [/.*/], sendAccessToken: true, secureRoutes: ['*'] });`)).toEqual([]);
  });
});
