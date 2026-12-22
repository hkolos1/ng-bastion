import { describe, expect, it } from 'vitest';
import { findings, one } from './helpers.js';

describe('NGB112 auth library persists tokens in localStorage', () => {
  it('reports MSAL cacheLocation (string and enum) with medium severity', async () => {
    const res = await one('NGB112', `import { BrowserCacheLocation, Configuration, PublicClientApplication } from '@azure/msal-browser';
export const config: Configuration = { auth: { clientId: 'x' }, cache: { cacheLocation: BrowserCacheLocation.LocalStorage } };
export const app = new PublicClientApplication({ auth: { clientId: 'x' }, cache: { cacheLocation: 'localStorage' } });`);
    expect(res).toHaveLength(2);
    expect(res[0]).toMatchObject({ severity: 'medium', confidence: 'high' });
  });

  it('reports Auth0 cacheLocation and LocalStorageCache', async () => {
    const res = await one('NGB112', `import { provideAuth0 } from '@auth0/auth0-angular';
import { createAuth0Client, LocalStorageCache } from '@auth0/auth0-spa-js';
export const p = provideAuth0({ domain: 'd', clientId: 'c', cacheLocation: 'localstorage' });
export const c = createAuth0Client({ domain: 'd', clientId: 'c', cache: new LocalStorageCache() });`);
    expect(res).toHaveLength(2);
    expect(res.every((f) => f.severity === 'high' && f.confidence === 'high')).toBe(true);
  });

  it('reports oidc-client-ts userStore, angular-oauth2-oidc storage and DefaultLocalStorageService', async () => {
    const res = await one('NGB112', `import { UserManager, WebStorageStateStore } from 'oidc-client-ts';
import { OAuthService, OAuthStorage } from 'angular-oauth2-oidc';
import { AbstractSecurityStorage, DefaultLocalStorageService } from 'angular-auth-oidc-client';
import { inject } from '@angular/core';
export const um = new UserManager({ authority: 'a', userStore: new WebStorageStateStore({ store: window.localStorage }) });
export function storageFactory() { return localStorage; }
export const providers = [
  { provide: OAuthStorage, useFactory: storageFactory },
  { provide: AbstractSecurityStorage, useClass: DefaultLocalStorageService },
];
export class Auth { private oauth = inject(OAuthService); init() { this.oauth.setStorage(localStorage); } }`);
    expect(res).toHaveLength(4);
  });

  it('follows configuration defined in another file once', async () => {
    const res = await findings('NGB112', {
      'src/env.ts': `export const environment = { auth0: { domain: 'd', clientId: 'c', cacheLocation: 'localstorage' } };`,
      'src/main.ts': `import { provideAuth0 } from '@auth0/auth0-angular';\nimport { environment } from './env';\nexport const p = provideAuth0(environment.auth0);\nexport const q = provideAuth0({ ...environment.auth0 });`,
    });
    expect(res).toHaveLength(1);
    expect(res[0]!.location.file).toContain('env.ts');
  });

  it('safe: defaults, memory and sessionStorage', async () => {
    expect(await one('NGB112', `import { provideAuth0 } from '@auth0/auth0-angular';
import { PublicClientApplication } from '@azure/msal-browser';
import { UserManager, WebStorageStateStore } from 'oidc-client-ts';
import { OAuthStorage } from 'angular-oauth2-oidc';
export const a = provideAuth0({ domain: 'd', clientId: 'c', cacheLocation: 'memory' });
export const b = new PublicClientApplication({ auth: { clientId: 'x' }, cache: { cacheLocation: 'sessionStorage' } });
export const c = new UserManager({ userStore: new WebStorageStateStore({ store: sessionStorage }), stateStore: new WebStorageStateStore({ store: localStorage }) });
export const d = { provide: OAuthStorage, useFactory: () => sessionStorage };`)).toEqual([]);
  });

  it('false-positive regression: same option names in other libraries and local symbols', async () => {
    expect(await one('NGB112', `import { provideCache } from './cache';
export const a = provideCache({ cacheLocation: 'localStorage' });
class OAuthService { setStorage(s: Storage) {} }
new OAuthService().setStorage(localStorage);`)).toEqual([]);
  });
});
