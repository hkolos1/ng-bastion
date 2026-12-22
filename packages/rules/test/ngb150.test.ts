import { describe, expect, it } from 'vitest';
import { findings } from './helpers.js';

const EXPRESS = `import type { Request, Response, NextFunction } from 'express';\n`;
const lines = (res: { location: { line: number } }[]) => res.map((r) => r.location.line).sort((a, b) => a - b);

describe('NGB150 untrusted reverse-proxy target', () => {
  it('http-proxy-middleware: target and router', async () => {
    const res = await findings('NGB150', {
      'src/server.ts': `${EXPRESS}import { createProxyMiddleware } from 'http-proxy-middleware';
export const a = (req: Request, res: Response, next: NextFunction) => createProxyMiddleware({ target: req.query.target as string })(req, res, next);
export const b = createProxyMiddleware({ target: 'https://api.example.com', router: (req) => req.headers['x-target'] as string });
export const c = createProxyMiddleware('/api', { target: 'https://api.example.com', router: async function (req) { const { host } = req.query; return { protocol: 'https:', host, port: 443 }; } });
export const d = createProxyMiddleware({ router(req) { return \`http://\${req.query.region}.internal/\`; } });`,
    });
    expect(lines(res)).toEqual([3, 4, 5, 6]);
    expect(new Set(res.map((r) => `${r.severity}/${r.confidence}`))).toEqual(new Set(['high/high']));
    expect(res[0]!.trace?.map((s) => s.kind)).toEqual(['source', 'sink']);
  });

  it('http-proxy, express-http-proxy and @fastify/http-proxy', async () => {
    const res = await findings('NGB150', {
      'src/server.ts': `${EXPRESS}import httpProxy from 'http-proxy';
import proxy from 'express-http-proxy';
import fastifyProxy from '@fastify/http-proxy';
import Fastify from 'fastify';
const upstream = httpProxy.createProxyServer({});
export function h(req: Request, res: Response) { upstream.web(req, res, { target: req.get('x-upstream') }); }
export const p = proxy((req) => req.query.host as string);
Fastify().register(fastifyProxy, { upstream: '', replyOptions: { getUpstream: (request) => request.headers['x-up'] } });`,
    });
    expect(lines(res)).toEqual([7, 8, 9]);
  });

  it('follows the target through a function in another file', async () => {
    const res = await findings('NGB150', {
      'src/forward.ts': `import httpProxy from 'http-proxy';\nconst proxy = httpProxy.createProxyServer();\nexport const forward = (req: never, res: never, url: string) => proxy.web(req, res, { target: url });`,
      'src/server.ts': `${EXPRESS}import { forward } from './forward';\nexport const h = (req: Request, res: Response) => forward(req as never, res as never, req.query.url as string);`,
    });
    expect(res).toHaveLength(1);
    expect(res[0]!.location.file).toMatch(/forward\.ts$/);
  });

  it('recognizes requests typed by installed @types packages', async () => {
    const res = await findings('NGB150', {
      'node_modules/@types/express/index.d.ts': `declare module 'express' { export interface Request { query: Record<string, string>; headers: Record<string, string>; } export interface Response { end(): void; } }`,
      'src/server.ts': `import type { Request, Response } from 'express';
import httpProxy from 'http-proxy';
/// <reference types="express" />
const proxy = httpProxy.createProxyServer();
export const h = (request: Request, out: Response) => proxy.web(request, out, { target: request.query['url'] });`,
    });
    expect(lines(res)).toEqual([5]);
  });

  it('safe: fixed targets, lookup tables, allowlists, fixed host with dynamic path', async () => {
    expect(await findings('NGB150', {
      'src/server.ts': `${EXPRESS}import { createProxyMiddleware } from 'http-proxy-middleware';
const TARGETS: Record<string, string> = { eu: 'https://eu.example.com' };
const ALLOWED = new Set(['https://a.example.com']);
export const a = createProxyMiddleware({ target: 'https://api.example.com', router: { '/rest': 'http://127.0.0.1:8004' } });
export const b = createProxyMiddleware({ router: (req) => TARGETS[req.headers['x-region'] as string] ?? TARGETS['eu'] });
export const c = createProxyMiddleware({ router: (req) => {
  const target = req.headers['x-target'] as string;
  if (!ALLOWED.has(target)) return 'https://a.example.com';
  return target;
} });
export const d = createProxyMiddleware({ router: (req) => \`https://api.example.com/\${req.query.version}\` });
export const f = (req: Request, res: Response) => {
  const target = \`https://api.example.com/\${req.query.version}\`;
  const upstream = req.query.upstream as string;
  if (!ALLOWED.has(upstream)) return;
  createProxyMiddleware({ target })(req, res);
  createProxyMiddleware({ target: upstream })(req, res);
};
export const e = createProxyMiddleware({ target: process.env['API_URL'], pathRewrite: (path, req) => path + req.url });`,
    })).toEqual([]);
  });

  it('an inverted allowlist check does not count', async () => {
    expect(await findings('NGB150', {
      'src/server.ts': `import { createProxyMiddleware } from 'http-proxy-middleware';
const BLOCKED = new Set(['http://169.254.169.254']);
export const c = createProxyMiddleware({ router: (req) => {
  const target = req.headers['x-target'] as string;
  if (BLOCKED.has(target)) return 'https://a.example.com';
  return target;
} });`,
    })).toHaveLength(1);
  });

  it('false-positive regression: other web() / target APIs', async () => {
    expect(await findings('NGB150', {
      'src/server.ts': `${EXPRESS}class Router { web(a: unknown, b: unknown, o: { target: unknown }) { return o; } }
const createProxyMiddleware = (o: object) => o;
export function h(req: Request, res: Response) {
  new Router().web(req, res, { target: req.query.url });
  createProxyMiddleware({ target: req.query.url });
}`,
    })).toEqual([]);
  });
});
