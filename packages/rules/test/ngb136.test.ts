import { describe, expect, it } from 'vitest';
import { findings, one } from './helpers.js';

describe('NGB136 Electron certificate validation bypassed', () => {
  it('reports accepting handlers, verify procs and the switch', async () => {
    const res = await one('NGB136', `import { app, BrowserWindow, session } from 'electron';
const win = new BrowserWindow({});
app.on('certificate-error', (event, _wc, _url, _error, _cert, callback) => { event.preventDefault(); callback(true); });
win.webContents.on('certificate-error', (event, _url, _error, _cert, callback) => { event.preventDefault(); callback(true); });
session.defaultSession.setCertificateVerifyProc((_request, callback) => callback(0));
app.commandLine.appendSwitch('ignore-certificate-errors', 'true');`);
    expect(res.map((f) => f.location.line)).toEqual([3, 4, 5, 6]);
    expect(res.every((f) => f.severity === 'high' && f.confidence === 'high')).toBe(true);
  });

  it('reads main files outside the program', async () => {
    const res = await findings('NGB136', { 'src/main.ts': 'export {};', 'electron/main.mjs': `import { app } from 'electron';
app.on('certificate-error', (event, wc, url, error, cert, callback) => { event.preventDefault(); callback(true); });` });
    expect(res.map((f) => [f.location.file, f.location.line])).toEqual([['electron/main.mjs', 2]]);
  });

  it('safe: pinned, delegated to Chromium, development only', async () => {
    expect(await one('NGB136', `import { app, session } from 'electron';
app.on('certificate-error', (event, _wc, url, _error, cert, callback) => {
  if (cert.fingerprint === 'sha256/abc') { event.preventDefault(); callback(true); } else { callback(false); }
});
session.defaultSession.setCertificateVerifyProc((_request, callback) => callback(-3));
if (!app.isPackaged) app.commandLine.appendSwitch('ignore-certificate-errors');
if (!app.isPackaged) app.on('certificate-error', (_e, _wc, _u, _er, _c, callback) => callback(true));`)).toEqual([]);
  });

  it('false-positive regression: other emitters and events', async () => {
    expect(await one('NGB136', `import { app } from 'electron';
const bus = { on(_n: string, _h: (...a: any[]) => void) {} };
bus.on('certificate-error', (_a, _b, _c, _d, _e, callback) => callback(true));
app.on('login', (_event, _wc, _d, _a, _x, callback) => callback(true));`)).toEqual([]);
  });
});
