import { describe, expect, it } from 'vitest';
import { scanFiles } from './helpers.js';

/** Minimal copies of how `@types/node` and `@types/express` declare the APIs below. */
const TYPINGS = {
  'node_modules/@types/node/package.json': '{ "name": "@types/node", "version": "24.0.0", "types": "index.d.ts" }',
  'node_modules/@types/node/index.d.ts': `declare module 'fs' { export function readFileSync(path: string): string; }
declare module 'node:fs' { export * from 'fs'; }
declare module 'child_process' { export function exec(command: string): void; }
declare module 'http' { export class IncomingMessage { url?: string; } export class ServerResponse { end(v?: string): void; } }
declare module 'https' { export function get(url: string): void; }`,
  'node_modules/@types/express-serve-static-core/package.json': '{ "name": "@types/express-serve-static-core", "version": "5.0.0", "types": "index.d.ts" }',
  'node_modules/@types/express-serve-static-core/index.d.ts': `/// <reference types="node" />
import * as http from 'http';
export interface Request extends http.IncomingMessage { query: Record<string, string>; }
export interface Response extends http.ServerResponse { send(v: unknown): void; redirect(v: string): void; }
export interface Application { get(path: string, handler: (req: Request, res: Response) => void): void; }`,
  'node_modules/@types/express/package.json': '{ "name": "@types/express", "version": "5.0.0", "types": "index.d.ts" }',
  'node_modules/@types/express/index.d.ts': `import * as core from 'express-serve-static-core';
declare function e(): core.Application;
declare namespace e { interface Request extends core.Request {} interface Response extends core.Response {} }
export = e;`,
};
const SERVER = `import express, { type Request, type Response } from 'express';
import fs from 'node:fs';
import * as cp from 'child_process';
import { get } from 'https';
const app = express();
app.get('/a', (req, res) => { fs.readFileSync('/data/' + req.query.f); res.end(); });
app.get('/b', (req, res) => { cp.exec('ls ' + req.query.d); res.end(); });
app.get('/c', (request, response) => { get(request.query.url); response.end(); });
app.get('/d', (req: Request, res: Response) => { res.send(\`<p>\${req.query.q}</p>\`); });
app.get('/e', (r, s) => { s.redirect(r.query.next); });
`;
const TSCONFIG = JSON.stringify({ compilerOptions: { target: 'ES2022', module: 'ESNext', moduleResolution: 'bundler', strict: true, esModuleInterop: true, types: ['node'] }, include: ['src'] });
const RULES = ['NGB061', 'NGB069', 'NGB076', 'NGB077', 'NGB078'];

describe('server rules with @types packages installed', () => {
  it('find what they find without typings', async () => {
    const res = await scanFiles({ 'tsconfig.json': TSCONFIG, 'src/server.ts': SERVER, ...TYPINGS }, RULES);
    // `(r, s)` handlers are recognized by type only, which proves that the typings above were resolved.
    expect(res.findings.map((f) => `${f.ruleId}:${f.location.line}`).sort()).toEqual(['NGB061:10', 'NGB069:9', 'NGB076:8', 'NGB077:6', 'NGB078:7']);
  });

  it('do not match project functions with the same names', async () => {
    const res = await scanFiles({
      'tsconfig.json': TSCONFIG, ...TYPINGS,
      'src/fs.ts': 'export const readFileSync = (p: string) => p;\nexport const exec = (c: string) => c;',
      'src/server.ts': `import express from 'express';\nimport { readFileSync, exec } from './fs';\nexpress().get('/a', (req, res) => { readFileSync(req.query.f); exec(req.query.d); res.end(); });`,
    }, RULES);
    expect(res.findings).toEqual([]);
  });
});
