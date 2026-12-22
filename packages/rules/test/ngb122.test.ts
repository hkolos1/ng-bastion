import { describe, expect, it } from 'vitest';
import { findings, one } from './helpers.js';

const BOOT = `import { bootstrapApplication } from '@angular/platform-browser';\n`;
const jwt = (role: string) => [{ alg: 'HS256' }, { iss: 'supabase', role }].map((x) => btoa(JSON.stringify(x)).replace(/=/g, '')).join('.') + '.c2lnbmF0dXJl';
const SECRET = ['sb', 'secret', 'A1b2C3d4E5f6G7h8'].join('_');

describe('NGB122 admin credentials in browser code', () => {
  it('reports the Firebase Admin SDK reachable from the bootstrap (cross-file, high confidence)', async () => {
    const res = await findings('NGB122', {
      'src/main.ts': `${BOOT}import { Root } from './app/root';\nbootstrapApplication(Root);`,
      'src/app/root.ts': `export class Root { load() { return import('./admin'); } }`,
      'src/app/admin.ts': `import { getFirestore } from 'firebase-admin/firestore';\nexport const db = getFirestore();`,
    });
    expect(res).toHaveLength(1);
    expect(res[0]).toMatchObject({ severity: 'critical', confidence: 'high', location: { file: 'src/app/admin.ts', line: 1 } });
  });

  it('reports Supabase clients with service_role or secret keys, redacted', async () => {
    const res = await one('NGB122', `import { createClient } from '@supabase/supabase-js';
const KEY = '${jwt('service_role')}';
export const a = createClient('https://x.supabase.co', KEY);
export const b = createClient('https://x.supabase.co', '${SECRET}');
export const c = createClient('https://x.supabase.co', environment.supabaseServiceRoleKey);
declare const environment: { supabaseServiceRoleKey: string };`);
    expect(res.map((f) => [f.location.line, f.confidence, f.evidenceKind])).toEqual([[3, 'medium', 'pattern'], [4, 'medium', 'pattern'], [5, 'medium', 'heuristic']]);
    expect(JSON.stringify(res)).not.toContain(SECRET);
  });

  it('reports a secret key literal outside a client call', async () => {
    expect(await one('NGB122', `export const environment = { supabase: '${SECRET}' };`)).toHaveLength(1);
  });

  it('treats src/app/api and app.config.ts as browser code', async () => {
    const admin = `import { getAuth } from 'firebase-admin/auth';\nexport const auth = getAuth();`;
    expect(await findings('NGB122', { 'src/app/api/auth.ts': admin, 'src/app/app.config.ts': admin, 'src/app.config.ts': admin, 'api/index.ts': admin })).toHaveLength(3);
  });

  it('safe: anon and publishable keys, the Firebase web SDK, type-only imports', async () => {
    expect(await one('NGB122', `import { createClient } from '@supabase/supabase-js';
import { getFirestore } from 'firebase/firestore';
import type { App } from 'firebase-admin/app';
import { type Auth } from 'firebase-admin/auth';
const serviceRoleKey = '${jwt('anon')}';
export const a = createClient('https://x.supabase.co', serviceRoleKey);
export const b = createClient('https://x.supabase.co', 'sb_publishable_A1b2C3d4E5f6');
export const db = getFirestore();
export let app: App; export let auth: Auth;`)).toEqual([]);
  });

  it('false-positive regression: server code, Cloud Functions, files used only by the server, look-alikes', async () => {
    const admin = `import { getFirestore } from 'firebase-admin/firestore';\nexport const db = getFirestore();`;
    expect(await findings('NGB122', {
      'src/main.ts': `${BOOT}bootstrapApplication(class {});`,
      'src/server.ts': `import { db } from './data/admin';\nexport const x = db;`,
      'src/data/admin.ts': admin,
      'functions/src/index.ts': admin,
      'src/app/user.server.ts': admin,
      'src/app/local.ts': `function createClient(url: string, serviceRoleKey: string) { return url + serviceRoleKey; }
declare const serviceRoleKey: string;
export const c = createClient('https://x', serviceRoleKey);`,
    })).toEqual([]);
  });
});
