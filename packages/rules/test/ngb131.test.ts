import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { resolveConfig } from '@ngbastion/config';
import { scan } from '@ngbastion/core';
import { builtinRules } from '../src/index.js';
import { findings, one } from './helpers.js';

const MAIN = { 'src/main.ts': 'export {};' };
const win = (prefs: string, extra = '') => `import { app, BrowserWindow } from 'electron';\n${extra}\nexport const win = new BrowserWindow({ width: 800, webPreferences: ${prefs} });`;

describe('NGB131 Electron renderer isolation weakened', () => {
  it('rates the option combination', async () => {
    const both = await one('NGB131', win('{ nodeIntegration: true, contextIsolation: false, sandbox: false }'));
    expect(both).toHaveLength(1);
    expect(both[0]).toMatchObject({ severity: 'high', confidence: 'high' });
    expect(both[0]!.evidence).toEqual(['nodeIntegration: true', 'contextIsolation: false', 'sandbox: false']);
    expect((await one('NGB131', win('{ contextIsolation: false }'))).map((f) => f.severity)).toEqual(['medium']);
    expect((await one('NGB131', win('{ nodeIntegration: true }'))).map((f) => f.severity)).toEqual(['medium']);
    expect((await one('NGB131', win('{ sandbox: false }'))).map((f) => f.severity)).toEqual(['low']);
  });

  it('follows constants, spreads, namespace imports and window-open overrides', async () => {
    const res = await one('NGB131', `import * as electron from 'electron';
const OFF = false;
const base = { contextIsolation: OFF };
const options = { webPreferences: { ...base, nodeIntegration: true } };
const win = new electron.BrowserWindow(options);
win.webContents.setWindowOpenHandler(() => ({ action: 'allow', overrideBrowserWindowOptions: { webPreferences: { nodeIntegration: true } } }));
electron.app.commandLine.appendSwitch('--no-sandbox');`);
    expect(res.map((f) => [f.location.line, f.severity])).toEqual([[4, 'high'], [6, 'medium'], [7, 'medium']]);
  });

  it('reads CommonJS main files outside the Angular program', async () => {
    const js = `const { app, BrowserWindow } = require('electron');
let win;
app.whenReady().then(() => {
  win = new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false } });
});`;
    const withDependency = await findings('NGB131', { ...MAIN, 'package.json': '{ "devDependencies": { "electron": "^39.0.0" } }', 'main.js': js });
    expect(withDependency).toHaveLength(1);
    expect(withDependency[0]).toMatchObject({ severity: 'high', location: { file: 'main.js', line: 4 } });
    expect(await findings('NGB131', { ...MAIN, 'electron/main.js': js })).toHaveLength(1);
    // Generated copies and bundles are skipped.
    expect(await findings('NGB131', { ...MAIN, 'package.json': '{ "devDependencies": { "electron": "^39.0.0" } }', 'release/main.js': js, 'www/main.js': js, 'node_modules/x/electron.js': js })).toEqual([]);
  });

  it('reports <webview> tags in templates', async () => {
    const res = await one('NGB131', `import { Component } from '@angular/core';
@Component({ selector: 'a', template: '<webview src="https://x.test" nodeintegration webpreferences="contextIsolation=no"></webview><webview src="https://x.test" webpreferences="contextIsolation=yes"></webview>' })
export class A {}`);
    expect(res.map((f) => f.severity)).toEqual(['high']);
  });

  it('safe: defaults, explicit safe values, development-only and overridden options', async () => {
    expect(await one('NGB131', win(`{ preload: 'preload.js' }`))).toEqual([]);
    expect(await one('NGB131', win('{ nodeIntegration: false, contextIsolation: true, sandbox: true }'))).toEqual([]);
    expect(await one('NGB131', win('{ ...base, contextIsolation: true }', 'const base = { contextIsolation: false };'))).toEqual([]);
    expect(await one('NGB131', `import { app, BrowserWindow } from 'electron';
if (!app.isPackaged) new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false } });
if (process.env.NODE_ENV !== 'production') app.commandLine.appendSwitch('no-sandbox');`)).toEqual([]);
    expect(await one('NGB131', `import { app, BrowserWindow } from 'electron';
if (app.isPackaged) new BrowserWindow({ webPreferences: { contextIsolation: false } });`)).toHaveLength(1);
  });

  it('false-positive regression: look-alike classes and comments', async () => {
    expect(await one('NGB131', `// inspired by electron
class BrowserWindow { constructor(readonly o: unknown) {} }
export const a = new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false } });`)).toEqual([]);
    expect(await one('NGB131', `import { BrowserWindow } from 'not-electron';
export const a = new BrowserWindow({ webPreferences: { nodeIntegration: true } });`)).toEqual([]);
  });
});

describe('Electron files on disk outside the Angular tsconfig', () => {
  let dir = '';
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it('finds electron/main.ts next to an Angular CLI project', async () => {
    dir = mkdtempSync(path.join(tmpdir(), 'ngbastion-electron-'));
    const write = (f: string, text: string) => {
      mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
      writeFileSync(path.join(dir, f), text);
    };
    write('angular.json', JSON.stringify({ version: 1, projects: { app: { root: '', sourceRoot: 'src', architect: { build: { options: { tsConfig: 'tsconfig.app.json' } } } } } }));
    write('tsconfig.app.json', JSON.stringify({ files: ['src/main.ts'] }));
    write('package.json', JSON.stringify({ devDependencies: { electron: '^39.0.0' } }));
    write('src/main.ts', 'export {};');
    write('electron/main.ts', `import { BrowserWindow, app, shell, session } from 'electron';
import { helper } from './helper';
let win: BrowserWindow | null = null;
class Shell { private readonly view = new BrowserWindow({ webPreferences: { contextIsolation: false } }); open(): void { this.view.webContents.setWindowOpenHandler(({ url }) => { shell.openExternal(url); return { action: 'deny' }; }); } }
export function create(): void { win = new BrowserWindow({ webPreferences: { webSecurity: false } }); helper(new Shell()); }
app.on('certificate-error', (event, _wc, _url, _error, _cert, callback) => { event.preventDefault(); callback(true); });
win!.webContents.session.setPermissionRequestHandler((_wc, _permission, callback) => { callback(true); });
session.defaultSession.setPermissionCheckHandler(() => true);`);
    // Compiled output next to its source is ignored.
    write('electron/main.js', `const { BrowserWindow } = require('electron');\nnew BrowserWindow({ webPreferences: { webSecurity: false } });`);
    const ids = ['NGB131', 'NGB132', 'NGB133', 'NGB135', 'NGB136'];
    const config = await resolveConfig({ extends: [], rules: Object.fromEntries(ids.map((id) => [id, 'error' as const])), minConfidence: 'low', failOn: 'none' }, { cwd: dir });
    const res = await scan({ cwd: dir, config, rules: builtinRules });
    expect(res.diagnostics.filter((d) => d.code === 'rule-failed')).toEqual([]);
    expect(res.findings.map((f) => [f.ruleId, f.location.file, f.location.line]).sort()).toEqual([
      ['NGB131', 'electron/main.ts', 4], ['NGB132', 'electron/main.ts', 5], ['NGB133', 'electron/main.ts', 4],
      ['NGB135', 'electron/main.ts', 7], ['NGB135', 'electron/main.ts', 8], ['NGB136', 'electron/main.ts', 6],
    ]);
  });
});
