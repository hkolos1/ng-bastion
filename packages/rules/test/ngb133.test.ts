import { describe, expect, it } from 'vitest';
import { findings, one } from './helpers.js';

const handler = (body: string) => `import { BrowserWindow, shell } from 'electron';
const win = new BrowserWindow({});
win.webContents.setWindowOpenHandler(({ url }) => { ${body} return { action: 'deny' }; });`;

describe('NGB133 untrusted URL opened with shell.openExternal', () => {
  it('reports page-controlled URLs from window-open, navigation and IPC callbacks', async () => {
    const res = await one('NGB133', `import { app, BrowserWindow, ipcMain, shell } from 'electron';
const win = new BrowserWindow({});
win.webContents.setWindowOpenHandler((details) => { shell.openExternal(details.url); return { action: 'deny' }; });
win.webContents.on('will-navigate', (event, target) => { event.preventDefault(); void shell.openExternal(target); });
ipcMain.handle('open', (_event, link: string) => openLink(link));
function openLink(link: string) { const href = link.trim(); return shell.openExternal(href); }
app.on('web-contents-created', (_e, contents) => { contents.setWindowOpenHandler(({ url }) => { shell.openExternal(url); return { action: 'deny' }; }); });`);
    expect(res.map((f) => f.location.line)).toEqual([3, 4, 6, 7]);
    expect(res.every((f) => f.severity === 'high' && f.confidence === 'high' && f.evidenceKind === 'dataflow')).toBe(true);
    expect(res[2]!.message).toMatch(/IPC argument sent by the page on 'open'/);
  });

  it('reports preload functions exposed to the page (outside the program)', async () => {
    const res = await findings('NGB133', { 'src/main.ts': 'export {};', 'electron/preload.js': `const { contextBridge, shell } = require('electron');
contextBridge.exposeInMainWorld('links', { open: (url) => shell.openExternal(url) });` });
    expect(res.map((f) => [f.location.file, f.location.line, f.confidence])).toEqual([['electron/preload.js', 2, 'high']]);
  });

  it('follows windows from factory functions and destructured webContents', async () => {
    const res = await findings('NGB133', { 'src/main.ts': 'export {};', 'electron/main.js': `const { BrowserWindow, shell } = require('electron');
function createWindow() { const win = new BrowserWindow({}); return win; }
let main;
main = createWindow();
const { webContents } = main;
webContents.on('will-navigate', (event, url) => { event.preventDefault(); shell.openExternal(url); });` });
    expect(res.map((f) => f.location.line)).toEqual([6]);
  });

  it('cross-file: traces Angular sources through an Electron service', async () => {
    const res = await findings('NGB133', {
      'src/electron.service.ts': `import { shell } from 'electron';
export class ElectronService { readonly shell: typeof shell = (window as any).require('electron').shell; open(url: string) { return this.shell.openExternal(url); } }`,
      'src/page.ts': `import { inject } from '@angular/core';
import { ActivatedRoute } from '@angular/router';
import { ElectronService } from './electron.service';
export class Page { private route = inject(ActivatedRoute); private e = inject(ElectronService); go() { this.e.open(this.route.snapshot.queryParams['next']); } }`,
    });
    expect(res).toHaveLength(1);
    expect(res[0]).toMatchObject({ severity: 'high', location: { file: 'src/electron.service.ts' } });
    expect(res[0]!.trace!.length).toBeGreaterThan(2);
  });

  it('works with installed electron types', async () => {
    const res = await findings('NGB133', {
      'node_modules/electron/index.d.ts': `export interface Shell { openExternal(url: string): Promise<void> }
export interface WebContents { setWindowOpenHandler(h: (d: { url: string }) => { action: 'deny' }): void }
export class BrowserWindow { webContents: WebContents }
export const shell: Shell;`,
      'src/window.ts': `import type { BrowserWindow } from 'electron';\nimport { shell } from 'electron';
export function harden(w: BrowserWindow) { w.webContents.setWindowOpenHandler(({ url }) => { shell.openExternal(url); return { action: 'deny' }; }); }`,
    });
    expect(res.map((f) => f.location.line)).toEqual([3]);
  });

  it.each([
    [`if (new URL(url).protocol === 'https:') shell.openExternal(url);`],
    [`const u = new URL(url); if (['https:', 'mailto:'].includes(u.protocol)) shell.openExternal(url);`],
    [`const { protocol } = new URL(url); if (protocol === 'https:' || protocol === 'http:') shell.openExternal(url);`],
    [`if (url.startsWith('https://')) shell.openExternal(url);`],
    [`if (url.startsWith('http')) shell.openExternal(url);`],
    [`const ALLOWED = new Set(['https://docs.example.com']); const u = new URL(url); if (!ALLOWED.has(u.origin)) return { action: 'deny' }; shell.openExternal(url);`],
    ['shell.openExternal(`https://docs.example.com/search?q=${encodeURIComponent(url)}`);'],
    [`shell.openExternal('https://docs.example.com');`],
  ])('safe: %s', async (body) => {
    expect(await one('NGB133', handler(body))).toEqual([]);
  });

  it('weak checks still count, custom validators lower the confidence', async () => {
    expect((await one('NGB133', handler(`if (url.includes('example.com')) shell.openExternal(url);`))).map((f) => f.confidence)).toEqual(['high']);
    expect((await one('NGB133', handler(`const u = new URL(url); if (u.protocol === 'file:') return { action: 'deny' }; shell.openExternal(url);`))).map((f) => f.confidence)).toEqual(['high']);
    expect((await one('NGB133', `${handler('if (isSafe(url)) shell.openExternal(url);')}\nfunction isSafe(u: string) { return u.length > 3; }`)).map((f) => f.confidence)).toEqual(['low']);
  });

  it('false-positive regression: other openExternal methods and unknown origins', async () => {
    expect(await one('NGB133', `// electron-like
const shell = { openExternal(_u: string) {} };
export const go = () => shell.openExternal(new URLSearchParams(location.search).get('u')!);`)).toEqual([]);
    expect(await one('NGB133', `import { shell } from 'electron';
export function open(url: string) { return shell.openExternal(url); }`)).toEqual([]);
  });
});
