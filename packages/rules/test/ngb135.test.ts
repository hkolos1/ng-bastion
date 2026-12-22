import { describe, expect, it } from 'vitest';
import { findings, one } from './helpers.js';

describe('NGB135 Electron permission handler grants everything', () => {
  it('reports unconditional grants', async () => {
    const res = await one('NGB135', `import { BrowserWindow, session } from 'electron';
const ses = session.fromPartition('persist:main');
const win = new BrowserWindow({});
ses.setPermissionRequestHandler((_wc, _permission, callback) => callback(true));
win.webContents.session.setPermissionCheckHandler(() => true);
session.defaultSession.setDevicePermissionHandler(() => { return true; });
session.defaultSession.setPermissionRequestHandler(allow);
function allow(_wc: unknown, _p: string, cb: (ok: boolean) => void) { console.log(_p); cb(true); }`);
    expect(res.map((f) => [f.location.line, f.severity, f.confidence]).sort()).toEqual([[4, 'medium', 'high'], [5, 'medium', 'high'], [6, 'high', 'high'], [7, 'medium', 'high']]);
  });

  it('reads main files outside the program', async () => {
    const res = await findings('NGB135', { 'src/main.ts': 'export {};', 'electron/main.js': `const { app, session } = require('electron');
app.whenReady().then(() => session.defaultSession.setPermissionRequestHandler((wc, permission, callback) => { callback(true); }));` });
    expect(res.map((f) => f.location.file)).toEqual(['electron/main.js']);
  });

  it('safe: decisions based on permission or origin', async () => {
    expect(await one('NGB135', `import { session } from 'electron';
session.defaultSession.setPermissionRequestHandler((_wc, permission, callback) => callback(permission === 'notifications'));
session.defaultSession.setPermissionRequestHandler((_wc, permission, callback) => { if (permission !== 'media') return callback(false); callback(true); });
session.defaultSession.setPermissionRequestHandler((_wc, _p, callback) => callback(false));
session.defaultSession.setPermissionCheckHandler((_wc, permission) => { if (permission === 'media') return true; return false; });
session.defaultSession.setPermissionRequestHandler(null);`)).toEqual([]);
  });

  it('false-positive regression: same method on a local class', async () => {
    expect(await one('NGB135', `// electron docs
class Session { setPermissionRequestHandler(_h: (a: unknown, b: string, cb: (ok: boolean) => void) => void) {} }
new Session().setPermissionRequestHandler((_a, _b, cb) => cb(true));`)).toEqual([]);
  });
});
