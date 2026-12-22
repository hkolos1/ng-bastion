import { describe, expect, it } from 'vitest';
import { findings } from './helpers.js';

const MAIN = { 'src/main.ts': 'export {};' };

describe('NGB138 mobile web view allows navigation to any site', () => {
  it('reports Capacitor wildcards', async () => {
    const res = await findings('NGB138', { ...MAIN, 'capacitor.config.ts': `export default {
  server: { allowNavigation: [
    '*',
    'https://*',
    '*.com',
    '*.example.com',
    'login.example.com',
  ] },
};` });
    expect(res.map((f) => [f.location.line, f.severity, f.confidence])).toEqual([[3, 'high', 'high'], [4, 'high', 'high'], [5, 'medium', 'high']]);
  });

  it('reports Cordova wildcards with severity per tag', async () => {
    const res = await findings('NGB138', { ...MAIN, 'config.xml': `<?xml version='1.0'?>
<widget id="com.example.app">
  <access origin="*" />
  <allow-navigation href="*" />
  <allow-navigation href="https://*/*" />
  <allow-intent href="*" />
</widget>` });
    expect(res.map((f) => [f.location.line, f.severity]).sort()).toEqual([[3, 'low'], [4, 'high'], [5, 'high'], [6, 'medium']]);
  });

  it('safe: exact hosts, sub-domains, template intents', async () => {
    expect(await findings('NGB138', {
      ...MAIN,
      'capacitor.config.json': '{ "server": { "allowNavigation": ["login.example.com", "*.example.com"] } }',
      'config.xml': '<widget><access origin="https://api.example.com" /><allow-navigation href="https://*.example.com/*" /><allow-intent href="http://*/*" /><allow-intent href="tel:*" /></widget>',
    })).toEqual([]);
  });

  it('false-positive regression: comments, generated copies, other config.xml files', async () => {
    expect(await findings('NGB138', {
      ...MAIN,
      'config.xml': '<widget><!-- <allow-navigation href="*" /> --></widget>',
      'android/app/src/main/res/xml/config.xml': '<widget><access origin="*" /></widget>',
      'platforms/ios/App/config.xml': '<widget><allow-navigation href="*" /></widget>',
      'tools/config.xml': '<settings><access origin="*" /></settings>',
    })).toEqual([]);
  });
});
