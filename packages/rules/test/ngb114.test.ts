import { describe, expect, it } from 'vitest';
import { findings, NG, one } from './helpers.js';

describe('NGB114 password grant from the browser', () => {
  it('reports grant_type=password in objects, HttpParams and strings', async () => {
    const res = await one('NGB114', `${NG}import { HttpParams } from '@angular/common/http';
export class Login { http = inject(HttpClient);
  a(u: string, p: string) { return this.http.post('/token', { grant_type: 'password', username: u, password: p }); }
  b(u: string) { return this.http.post('/token', new HttpParams().set('grant_type', 'password').set('username', u)); }
  c(u: string) { return this.http.post('/token', \`grant_type=password&username=\${u}\`); }
}`);
    expect(res).toHaveLength(3);
    expect(res[0]).toMatchObject({ severity: 'medium', confidence: 'high' });
  });

  it('reports the library methods', async () => {
    const res = await one('NGB114', `import { inject } from '@angular/core';
import { OAuthService } from 'angular-oauth2-oidc';
import { UserManager } from 'oidc-client-ts';
export class Login { oauth = inject(OAuthService); constructor(private um: UserManager) {}
  a(u: string, p: string) { return this.oauth.fetchTokenUsingPasswordFlowAndLoadUserProfile(u, p); }
  b(username: string, password: string) { return this.um.signinResourceOwnerCredentials({ username, password }); }
}`);
    expect(res).toHaveLength(2);
  });

  it('safe: other grants', async () => {
    expect(await one('NGB114', `export const a = { grant_type: 'authorization_code', code: 'x' };
export const b = 'grant_type=refresh_token';
export const c = { grant_type: 'http://auth0.com/oauth/grant-type/password-realm' };`)).toEqual([]);
  });

  it('false-positive regression: look-alike service, form field types and server code', async () => {
    expect(await findings('NGB114', {
      'src/app/a.ts': `class OAuthService { fetchTokenUsingPasswordFlow(u: string, p: string) {} }
new OAuthService().fetchTokenUsingPasswordFlow('a', 'b');
export const field = { type: 'password' };
export const q = 'my_grant_type=password';`,
      'src/server/token.ts': `export const body = { grant_type: 'password' };`,
    })).toEqual([]);
  });
});
