import { describe, expect, it } from 'vitest';
import { findings, one } from './helpers.js';

const MAIN = { 'src/main.ts': 'export {};' };

describe('NGB140 web view debugging enabled in release builds', () => {
  it('reports Capacitor, Cordova and Android manifest settings', async () => {
    const res = await findings('NGB140', {
      ...MAIN,
      'capacitor.config.ts': `const config = {\n  android: { webContentsDebuggingEnabled: true },\n  ios: { webContentsDebuggingEnabled: true },\n} satisfies object;\nexport default config;`,
      'config.xml': '<widget>\n<preference name="InspectableWebview" value="true" />\n</widget>',
      'android/app/src/main/AndroidManifest.xml': '<manifest>\n<application android:debuggable="true"></application></manifest>',
    });
    expect(res.map((f) => [f.location.file, f.location.line]).sort()).toEqual([
      ['android/app/src/main/AndroidManifest.xml', 2], ['capacitor.config.ts', 2], ['capacitor.config.ts', 3], ['config.xml', 2],
    ]);
    expect(res.every((f) => f.severity === 'medium' && f.confidence === 'high')).toBe(true);
  });

  it('reports the Electron remote debugging port', async () => {
    const res = await findings('NGB140', { ...MAIN, 'electron/main.js': `const { app } = require('electron');\napp.commandLine.appendSwitch('remote-debugging-port', '9222');` });
    expect(res.map((f) => f.location.line)).toEqual([2]);
  });

  it('safe: off, conditional, environment-driven', async () => {
    expect(await findings('NGB140', {
      ...MAIN,
      'capacitor.config.ts': `const qa = process.env.QA === '1';
export default { android: { webContentsDebuggingEnabled: qa }, ios: { webContentsDebuggingEnabled: false }, ...(qa ? { android: { webContentsDebuggingEnabled: true } } : {}) };`,
      'config.xml': '<widget><preference name="InspectableWebview" value="false" /></widget>',
    })).toEqual([]);
    expect(await one('NGB140', `import { app } from 'electron';
if (process.env.NODE_ENV === 'development') app.commandLine.appendSwitch('remote-debugging-port', '9222');`)).toEqual([]);
  });

  it('false-positive regression: debug manifest, same key elsewhere, look-alike API', async () => {
    expect(await findings('NGB140', {
      'src/main.ts': `// electron\nconst app = { commandLine: { appendSwitch(..._a: string[]) {} } };\napp.commandLine.appendSwitch('remote-debugging-port', '9222');\nexport const x = { webContentsDebuggingEnabled: true };`,
      'capacitor.config.json': '{ "plugins": { "X": { "webContentsDebuggingEnabled": true } } }',
      'android/app/src/debug/AndroidManifest.xml': '<manifest><application android:debuggable="true"/></manifest>',
    })).toEqual([]);
  });
});
