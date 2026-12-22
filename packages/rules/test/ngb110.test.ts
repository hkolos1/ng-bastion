import { describe, expect, it } from 'vitest';
import { findings, one } from './helpers.js';

const main = { 'src/main.ts': `export const app = 1;` };

describe('NGB110 static CSP nonce', () => {
  it('reports a literal ngCspNonce once per value, at its first location', async () => {
    const res = await findings('NGB110', { ...main, 'src/index.html': `<!doctype html>
<!-- <app-root ngCspNonce="b2xk"></app-root> -->
<script nonce="d29ybGQ=">init();</script>
<app-root ngCspNonce="d29ybGQ="></app-root>` });
    expect(res.map((f) => [f.severity, f.confidence, f.location.line])).toEqual([['medium', 'medium', 3]]);
    expect(res[0]!.evidence!.join()).toContain('ngCspNonce attribute of <app-root>');
  });

  it('the same nonce in a hosting header raises confidence', async () => {
    const res = await findings('NGB110', {
      ...main,
      'src/index.html': `<app-root ngCspNonce='d29ybGQ='></app-root>`,
      'firebase.json': JSON.stringify({ hosting: { headers: [{ source: '**', headers: [{ key: 'Content-Security-Policy', value: "script-src 'nonce-d29ybGQ='" }] }] } }, null, 2),
    });
    expect(res.map((f) => [f.location.file, f.confidence]).sort()).toEqual([['firebase.json', 'high'], ['src/index.html', 'high']]);
  });

  it('reports constant CSP_NONCE providers and policies in code', async () => {
    const res = await findings('NGB110', {
      'src/app/app.config.ts': `import { CSP_NONCE } from '@angular/core';
export const NONCE = 'c3RhdGlj';
export const providers = [{ provide: CSP_NONCE, useValue: NONCE }, { provide: CSP_NONCE, useFactory: () => 'Zml4ZWQ=' }];`,
      'src/server.ts': `import express from 'express';
import helmet from 'helmet';
import { NONCE } from './app/app.config';
const app = express();
app.use((_req, res, next) => { res.setHeader('Content-Security-Policy', \`script-src 'nonce-\${NONCE}'\`); next(); });
app.use(helmet({ contentSecurityPolicy: { directives: { scriptSrc: ["'self'", "'nonce-aGVsbWV0'"] } } }));`,
    });
    expect(res.map((f) => f.confidence)).toEqual(Array(4).fill('high'));
  });

  it('safe: placeholders and per-request nonces', async () => {
    for (const v of ['__CSP_NONCE__', '{{ nonce }}', '<%= n %>', '${N}', 'randomNonceGoesHere', '$request_id', '']) {
      expect(await findings('NGB110', { ...main, 'src/index.html': `<app-root ngCspNonce="${v}"></app-root>` }), v).toEqual([]);
    }
    expect(await one('NGB110', `import { CSP_NONCE } from '@angular/core';
declare const window: { nonceValue: string };
export const providers = [{ provide: CSP_NONCE, useValue: window.nonceValue }, { provide: CSP_NONCE, useFactory: () => window.nonceValue }];
export const header = (n: string) => ({ 'Content-Security-Policy': \`script-src 'nonce-\${n}'\` });`)).toEqual([]);
  });

  it('false-positive regression: other tokens, documentation strings, report-only meta', async () => {
    expect(await findings('NGB110', {
      'src/app/a.ts': `import { CSP_NONCE } from './tokens';
export const p = { provide: CSP_NONCE, useValue: 'd29ybGQ=' };
export const help = "Example: 'nonce-d29ybGQ=' is a nonce source";`,
      'src/index.html': `<meta http-equiv="Content-Security-Policy-Report-Only" content="script-src 'nonce-d29ybGQ='">`,
    })).toEqual([]);
  });

  it('false-positive regression: policies quoted in imported JSON data', async () => {
    expect(await findings('NGB110', {
      'tsconfig.json': JSON.stringify({ compilerOptions: { module: 'ESNext', moduleResolution: 'bundler', resolveJsonModule: true }, include: ['src'] }),
      'src/main.ts': "import docs from './docs.json';\nexport const text = docs;",
      'src/docs.json': JSON.stringify({ 'Content-Security-Policy': "script-src 'self' 'nonce-d29ybGQ='" }),
    })).toEqual([]);
  });
});
