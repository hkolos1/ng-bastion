import { describe, expect, it } from 'vitest';
import { findings, one, scanFiles } from './helpers.js';

/** Secret-shaped value assembled at runtime. */
const SECRET = ['q7Zp', '2mXw', '9KfR', 't4Lb'].join('');

describe('NGB115 client secret in browser code', () => {
  it('reports client_secret next to grant_type (object, params, string), including values from other files', async () => {
    const res = await findings('NGB115', {
      'src/env.ts': `export const env = { clientId: 'spa', clientSecret: 'dev' };`,
      'src/auth.ts': `import { HttpParams } from '@angular/common/http';
import { env } from './env';
export const a = (code: string) => ({ grant_type: 'authorization_code', code, client_secret: env.clientSecret });
export const b = () => new HttpParams().set('grant_type', 'client_credentials').set('client_secret', env.clientSecret);
export const c = () => \`grant_type=client_credentials&client_secret=\${env.clientSecret}\`;`,
    });
    expect(res).toHaveLength(3);
    expect(res[0]).toMatchObject({ severity: 'high', confidence: 'high' });
  });

  it('reports library options', async () => {
    const res = await one('NGB115', `import { UserManager } from 'oidc-client-ts';
import { AuthConfig } from 'angular-oauth2-oidc';
declare const s: string;
export const um = new UserManager({ authority: 'a', client_id: 'c', client_secret: s });
export const cfg: AuthConfig = { clientId: 'c', dummyClientSecret: s };`);
    expect(res.map((f) => f.severity).sort()).toEqual(['high', 'medium']);
  });

  it('does not repeat a literal that NGB018 reports in the same place', async () => {
    const r = await scanFiles({ 'src/a.ts': `export const b = { grant_type: 'client_credentials', client_secret: '${SECRET}' };` }, ['NGB018', 'NGB115']);
    expect(r.findings.map((f) => f.ruleId)).toEqual(['NGB018']);
  });

  it('safe: PKCE, empty secrets', async () => {
    expect(await one('NGB115', `import { AuthConfig } from 'angular-oauth2-oidc';
export const a = { grant_type: 'authorization_code', code_verifier: 'v' };
export const b = { grant_type: 'authorization_code', client_secret: '' };
export const c: AuthConfig = { clientId: 'c', dummyClientSecret: undefined };
export const d = 'grant_type=authorization_code&client_secret=';`)).toEqual([]);
  });

  it('false-positive regression: client administration forms, server code and unrelated config types', async () => {
    expect(await findings('NGB115', {
      'src/app/admin.ts': `declare const form: { secret: string };
export const register = { client_id: 'x', client_secret: form.secret, name: 'Partner' };
interface AuthConfig { dummyClientSecret: string }
export const c: AuthConfig = { dummyClientSecret: form.secret };`,
      'src/server/token.ts': `export const body = { grant_type: 'client_credentials', client_secret: process.env['S'] };`,
    })).toEqual([]);
  });
});
