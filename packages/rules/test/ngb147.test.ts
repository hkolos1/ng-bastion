import { describe, expect, it } from 'vitest';
import { findings } from './helpers.js';

const IMPORTS = `import express from 'express';
import path, { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
const app = express();
`;
const summary = (res: { location: { line: number }; severity: string; confidence: string }[]) => res.map((r) => [r.location.line, r.severity, r.confidence]);

describe('NGB147 static files expose project files', () => {
  it('high: working directory, project root, parents, file system root', async () => {
    const res = await findings('NGB147', {
      'src/server.ts': `${IMPORTS}app.use(express.static('.'));
app.use(express.static(process.cwd()));
app.use('/files', express.static('/'));
app.use(express.static(path.join(__dirname, '..')));
app.use(express.static(resolve(dirname(fileURLToPath(import.meta.url)), '../public', '..')));
app.use(express.static(\`\${__dirname}/../\`));`,
    });
    expect(summary(res)).toEqual([5, 6, 7, 8, 9, 10].map((l) => [l, 'high', 'high']));
  });

  it('medium: the folder with the server code', async () => {
    const res = await findings('NGB147', { 'src/server/main.ts': `${IMPORTS}const here = import.meta.dirname;\napp.use(express.static(here));` });
    expect(summary(res)).toEqual([[6, 'medium', 'medium']]);
  });

  it('serve-static, serve-index, @fastify/static and require()', async () => {
    const res = await findings('NGB147', {
      'src/server.ts': `import serveStatic from 'serve-static';
import fastifyStatic from '@fastify/static';
import Fastify from 'fastify';
const serveIndex = require('serve-index');
const app = Fastify();
export const a = serveStatic('./');
export const b = serveIndex(process.cwd());
app.register(fastifyStatic, { root: process.cwd() });`,
    });
    expect(res.map((r) => r.location.line)).toEqual([6, 7, 8]);
  });

  it("low: dotfiles: 'allow' for a named folder, except .well-known", async () => {
    const res = await findings('NGB147', {
      'src/server.ts': `${IMPORTS}app.use(express.static('public', { dotfiles: 'allow' }));
app.use('/.well-known', express.static('acme', { dotfiles: 'allow' }));
app.use(express.static('public', { dotfiles: 'ignore' }));`,
    });
    expect(summary(res)).toEqual([[5, 'low', 'medium']]);
  });

  it('safe: the Angular SSR server template and other named folders', async () => {
    expect(await findings('NGB147', {
      'src/server.ts': `${IMPORTS}declare const config: { dir: string };
const serverDistFolder = dirname(fileURLToPath(import.meta.url));
const browserDistFolder = resolve(serverDistFolder, '../browser');
app.use(express.static(browserDistFolder, { maxAge: '1y', index: false, redirect: false }));
app.use(express.static(join(import.meta.dirname, '../browser')));
app.use(express.static('public'));
app.use(express.static(__dirname + '/public'));
app.use(express.static(config.dir));
app.use(express.static(path.join(__dirname, config.dir)));`,
    })).toEqual([]);
  });

  it('false-positive regression: other static() functions', async () => {
    expect(await findings('NGB147', {
      'src/server.ts': `import { serveStatic } from 'hono/node-server';
const express = { static: (dir: string) => dir };
export const a = express.static('.');
export const b = serveStatic('.' as never);`,
    })).toEqual([]);
  });
});
