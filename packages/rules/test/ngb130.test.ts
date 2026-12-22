import { describe, expect, it } from 'vitest';
import { findings } from './helpers.js';

const MAIN = { 'src/main.ts': 'export {};' };
const firebase = (...headers: [string, string][]) => ({ ...MAIN, 'firebase.json': JSON.stringify({ hosting: { headers: [{ source: '**', headers: headers.map(([key, value]) => ({ key, value })) }] } }, null, 2) });

describe('NGB130 missing clickjacking protection', () => {
  it('reports security headers without frame protection', async () => {
    const res = await findings('NGB130', firebase(['X-Content-Type-Options', 'nosniff'], ['Content-Security-Policy', "default-src 'self'"]));
    expect(res).toHaveLength(1);
    expect(res[0]).toMatchObject({ severity: 'medium', confidence: 'medium', location: { file: 'firebase.json', line: 9 } });
  });

  it('reports values that browsers ignore or that allow everyone (high confidence)', async () => {
    for (const h of [['X-Frame-Options', 'ALLOW-FROM https://a.example'], ['Content-Security-Policy', "default-src 'self'; frame-ancestors *"]] as [string, string][]) {
      const res = await findings('NGB130', firebase(h));
      expect(res.map((f) => f.confidence), h[1]).toEqual(['high']);
    }
  });

  it('reports nginx and _headers files', async () => {
    expect(await findings('NGB130', { ...MAIN, 'nginx.conf': 'server {\n  add_header X-Content-Type-Options nosniff always;\n}' })).toHaveLength(1);
    expect(await findings('NGB130', { ...MAIN, 'public/_headers': '/*\n  Referrer-Policy: no-referrer\n' })).toHaveLength(1);
  });

  it('safe: frame-ancestors, X-Frame-Options, protection in another file or in server code', async () => {
    expect(await findings('NGB130', firebase(['Referrer-Policy', 'no-referrer'], ['X-Frame-Options', 'deny']))).toEqual([]);
    expect(await findings('NGB130', firebase(['Content-Security-Policy', "frame-ancestors 'self' https://partner.example"]))).toEqual([]);
    expect(await findings('NGB130', { ...firebase(['Referrer-Policy', 'no-referrer']), 'nginx/security.conf': 'server { }\nadd_header X-Frame-Options "SAMEORIGIN" always;' })).toEqual([]);
    expect(await findings('NGB130', { ...firebase(['Referrer-Policy', 'no-referrer']), 'src/server.ts': `import type { Request, Response } from 'express';\nexport const h = (req: Request, res: Response) => res.setHeader('X-Frame-Options', 'DENY');` })).toEqual([]);
  });

  it('false-positive regression: configs without security headers', async () => {
    expect(await findings('NGB130', firebase(['Cache-Control', 'no-cache']))).toEqual([]);
    expect(await findings('NGB130', { ...MAIN, 'nginx.conf': 'server {\n  # add_header X-Content-Type-Options nosniff;\n  add_header Cache-Control no-store;\n}' })).toEqual([]);
  });

  it('helmet protects unless both of its framing headers are switched off', async () => {
    const run = (options: string) => findings('NGB130', { ...firebase(['Referrer-Policy', 'no-referrer']), 'src/server.ts': `import helmet from 'helmet';\nexport const h = helmet(${options});` });
    for (const options of ['', '{ noSniff: false }', '{ frameguard: false }', '{ contentSecurityPolicy: false }']) expect(await run(options), options).toEqual([]);
    for (const options of ['{ contentSecurityPolicy: false, frameguard: false }', '{ contentSecurityPolicy: false, xFrameOptions: false }']) expect(await run(options), options).toHaveLength(1);
  });
});
