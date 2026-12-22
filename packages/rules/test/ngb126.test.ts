import { describe, expect, it } from 'vitest';
import { findings, one } from './helpers.js';

const MAIN = { 'src/main.ts': 'export {};' };
const angular = (build: object) => ({ ...MAIN, 'angular.json': JSON.stringify({ projects: { shop: { architect: { build } } } }, null, 2) });

describe('NGB126 Angular SSR host allowlist disabled', () => {
  it('reports wildcard hosts in the build options and production configurations', async () => {
    const res = await findings('NGB126', angular({ options: { security: { allowedHosts: ['*'] } }, configurations: { production: { security: { allowedHosts: ['a.example', '*:8080'] } }, development: { security: { allowedHosts: ['*'] } } } }));
    expect(res.map((f) => [f.severity, f.confidence])).toEqual([['high', 'high'], ['high', 'high']]);
    expect(res[0]!.location).toMatchObject({ file: 'angular.json', line: 9 });
  });

  it('reports server engines, fallbacks and trusted proxy headers', async () => {
    const res = await one('NGB126', `import { AngularNodeAppEngine, CommonEngine as Engine } from '@angular/ssr/node';
import { AngularAppEngine } from '@angular/ssr';
const hosts = process.env['HOSTS']?.split(',') ?? ['*'];
export const a = new AngularNodeAppEngine({ allowedHosts: ['*'] });
export const b = new Engine({ allowedHosts: hosts });
export const c = new AngularAppEngine({ allowedHosts: ['www.example.com'], trustProxyHeaders: true });`);
    expect(res.map((f) => [f.location.line, f.severity])).toEqual([[3, 'high'], [4, 'high'], [6, 'low']]);
  });

  it('reports NG_ALLOWED_HOSTS=* in env files, Dockerfiles, scripts and code', async () => {
    const res = await findings('NGB126', {
      'src/server.ts': `process.env['NG_ALLOWED_HOSTS'] = '*';`,
      '.env.production': '# hosts\nNG_ALLOWED_HOSTS="*"\n',
      Dockerfile: 'FROM node:24\nENV NG_ALLOWED_HOSTS=*\n',
      'package.json': JSON.stringify({ scripts: { serve: "NG_ALLOWED_HOSTS='*' node server.mjs" } }),
    });
    expect(res.map((f) => f.location.file).sort()).toEqual(['.env.production', 'Dockerfile', 'package.json', 'src/server.ts']);
  });

  it('safe: explicit hosts, wildcard subdomains, listed proxy headers', async () => {
    expect(await findings('NGB126', {
      ...angular({ options: { security: { allowedHosts: ['example.com', '*.example.com'] } } }),
      'src/server.ts': `import { AngularNodeAppEngine } from '@angular/ssr/node';
export const a = new AngularNodeAppEngine({ allowedHosts: ['*.example.com', 'localhost:*'], trustProxyHeaders: ['x-forwarded-host'] });`,
      '.env': 'NG_ALLOWED_HOSTS=example.com,*.example.com\n#NG_ALLOWED_HOSTS=*\n',
    })).toEqual([]);
  });

  it('false-positive regression: dev server option (NGB096) and look-alike classes', async () => {
    expect(await findings('NGB126', {
      'src/main.ts': `class AngularNodeAppEngine { constructor(readonly o: object) {} }\nexport const a = new AngularNodeAppEngine({ allowedHosts: ['*'], trustProxyHeaders: true });`,
      'angular.json': JSON.stringify({ projects: { shop: { architect: { serve: { options: { allowedHosts: ['*'] } } } } } }),
    })).toEqual([]);
  });
});
