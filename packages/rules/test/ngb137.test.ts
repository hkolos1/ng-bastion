import { describe, expect, it } from 'vitest';
import { findings } from './helpers.js';

const MAIN = { 'src/main.ts': 'export {};' };
const cap = (body: string) => ({ ...MAIN, 'capacitor.config.ts': `import type { CapacitorConfig } from '@capacitor/cli';\n${body}` });

describe('NGB137 mobile app allows cleartext or mixed content', () => {
  it('reports the TypeScript configuration with exact lines', async () => {
    const res = await findings('NGB137', cap(`const LIVE = 'http://192.168.1.20:4200';
const config: CapacitorConfig = {
  appId: 'com.example.app',
  server: {
    url: LIVE,
    cleartext: true,
  },
  android: { allowMixedContent: true },
};
export default config;`));
    expect(res.map((f) => [f.location.line, f.severity, f.confidence]).sort()).toEqual([[2, 'medium', 'high'], [7, 'medium', 'high'], [9, 'medium', 'high']]);
  });

  it('reports JSON (with comments) and module.exports; remote HTTP is high', async () => {
    const json = await findings('NGB137', { ...MAIN, 'capacitor.config.json': '{\n  // live\n  "server": {\n    "url": "http://app.example.com",\n    "cleartext": true\n  }\n}' });
    expect(json.map((f) => [f.location.line, f.severity])).toEqual([[4, 'high'], [5, 'medium']]);
    expect(await findings('NGB137', { ...MAIN, 'capacitor.config.js': `const config = {};\nconfig.server = { cleartext: true };\nmodule.exports = config;` })).toHaveLength(1);
  });

  it('reports the release Android manifest and Cordova edit-config', async () => {
    const res = await findings('NGB137', {
      ...MAIN,
      'android/app/src/main/AndroidManifest.xml': '<manifest>\n  <application\n    android:label="x"\n    android:usesCleartextTraffic="true">\n  </application>\n</manifest>',
      'android/app/src/debug/AndroidManifest.xml': '<manifest><application android:usesCleartextTraffic="true"/></manifest>',
      'config.xml': '<widget id="x"><edit-config mode="merge" target="/manifest/application"><application android:usesCleartextTraffic="true" /></edit-config></widget>',
    });
    expect(res.map((f) => [f.location.file, f.location.line]).sort()).toEqual([['android/app/src/main/AndroidManifest.xml', 2], ['config.xml', 1]]);
  });

  it('safe: HTTPS, conditional live reload, environment values', async () => {
    expect(await findings('NGB137', cap(`const live = process.env.LIVE_RELOAD;
let config: CapacitorConfig = {
  server: { url: 'https://app.example.com', cleartext: false },
  ...(live && { server: { url: live, cleartext: true } }),
  ...(live ? { android: { allowMixedContent: true } } : {}),
};
if (live) config = { server: { cleartext: true } };
export default config;`))).toEqual([]);
  });

  it('false-positive regression: comments, generated copies, unrelated files', async () => {
    expect(await findings('NGB137', {
      'src/main.ts': 'export const server = { cleartext: true, url: "http://x.test" };',
      'capacitor.config.ts': '// server: { cleartext: true }\nexport default { appId: "x", plugins: { X: { cleartext: true } } };',
      'android/app/src/main/assets/capacitor.config.json': '{ "server": { "cleartext": true } }',
      'android/app/src/main/AndroidManifest.xml': '<manifest><!-- <application android:usesCleartextTraffic="true"> --><application android:label="x"/></manifest>',
    })).toEqual([]);
  });
});
