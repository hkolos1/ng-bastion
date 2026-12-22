import { describe, expect, it } from 'vitest';
import { findings, one } from './helpers.js';

describe('NGB132 Electron web security disabled', () => {
  it('reports webSecurity: false (high) and insecure content (medium)', async () => {
    const res = await one('NGB132', `import { BrowserWindow, BrowserView, app } from 'electron';
new BrowserWindow({ webPreferences: { webSecurity: false, allowRunningInsecureContent: true } });
new BrowserView({ webPreferences: { allowRunningInsecureContent: true } });
app.commandLine.appendSwitch('disable-web-security');`);
    expect(res.map((f) => [f.location.line, f.severity, f.confidence]).sort()).toEqual([[2, 'high', 'high'], [3, 'medium', 'high'], [4, 'high', 'high']]);
  });

  it('reports main files outside the program and <webview disablewebsecurity>', async () => {
    const res = await findings('NGB132', {
      'src/a.ts': `import { Component } from '@angular/core';
@Component({ selector: 'a', template: '<webview src="https://x.test" disablewebsecurity></webview><webview webpreferences="allowRunningInsecureContent"></webview>' })
export class A {}`,
      'electron/main.cjs': `const electron = require('electron');\nnew electron.BrowserWindow({ webPreferences: { webSecurity: false } });`,
    });
    expect(res.map((f) => [f.location.file, f.severity]).sort()).toEqual([['electron/main.cjs', 'high'], ['src/a.ts', 'high'], ['src/a.ts', 'medium']]);
  });

  it('safe: defaults, computed development values, development branches', async () => {
    expect(await one('NGB132', `import { BrowserWindow, app } from 'electron';
const isDev = !app.isPackaged;
new BrowserWindow({ webPreferences: { webSecurity: true, allowRunningInsecureContent: false } });
new BrowserWindow({ webPreferences: { webSecurity: !isDev } });
if (isDev) app.commandLine.appendSwitch('disable-web-security');`)).toEqual([]);
  });

  it('false-positive regression: local look-alikes with the same option and method names', async () => {
    expect(await one('NGB132', `// electron
class BrowserWindow { constructor(readonly o: unknown) {} }
const app = { commandLine: { appendSwitch(_s: string) {} } };
new BrowserWindow({ webPreferences: { webSecurity: false } });
app.commandLine.appendSwitch('disable-web-security');
export const settings = { webPreferences: { webSecurity: false } };`)).toEqual([]);
  });
});
