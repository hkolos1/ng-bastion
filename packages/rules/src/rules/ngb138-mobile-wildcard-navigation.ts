import { defineRule, type RuleFinding } from '@ngbastion/plugin-api';
import { relative } from '../shared/common.js';
import { capacitorConfig, cordovaConfigs } from '../shared/desktop-mobile.js';
import { htmlTags } from '../shared/files.js';

/** `any`: every host. `tld`: every host below a top-level domain (`*.com`). */
function wildcard(pattern: string): 'any' | 'tld' | undefined {
  const p = pattern.trim();
  if (p === '*') return 'any';
  const host = p.replace(/^[\w*+.-]+:\/\//, '').replace(/[/?#].*$/, '').replace(/:[\d*]+$/, '');
  if (/^\*(\.\*)*$/.test(host)) return 'any';
  return /^\*\.[a-z]{2,6}$/i.test(host) && !/\.(local|lan|test)$/i.test(host) ? 'tld' : undefined;
}

export const ngb138 = defineRule({
  meta: {
    id: 'NGB138',
    name: 'Mobile web view allows navigation to any site',
    category: 'security-config',
    defaultSeverity: 'high',
    cwe: ['CWE-183', 'CWE-749'],
    docs: {
      description:
        'Reports Capacitor and Cordova allowlists that match every host: `server.allowNavigation: ["*"]` in the Capacitor configuration and `<allow-navigation>`, `<allow-intent>` or `<access>` wildcards in Cordova `config.xml`.',
      rationale:
        'The web view of a hybrid app carries a bridge to native plugins (camera, files, contacts, secure storage). The navigation allowlist decides which pages may load in that privileged view. With a wildcard, one manipulated link, redirect or ad opens an attacker\'s page inside the app, with the app\'s look and possibly its native capabilities.',
      patterns: [
        '`allowNavigation` entries `*`, `*.*`, `https://*` and `*://*` (high); `*.com`-style entries that cover a whole top-level domain (medium)',
        '`<allow-navigation href="*">`, `http://*/*`, `https://*/*` in a Cordova `config.xml` (high)',
        '`<allow-intent href="*">`: any URL scheme can start another app (medium)',
        '`<access origin="*">`: network requests to any host (low)',
        'Not reported: subdomain wildcards such as `*.example.com`, and `<allow-intent href="https://*/*">`, which only opens web links in the browser',
      ],
      limitations: [
        'Capacitor entries inside a condition or built at runtime are not reported.',
        'Multi-part public suffixes such as `*.co.uk` are not recognized as too broad.',
        'Generated copies under `platforms/`, `android/` and `ios/` are skipped.',
        'Whether a Content-Security-Policy narrows network access is not considered.',
      ],
      falsePositives: ['`<access origin="*">` was part of older Cordova templates and is acceptable when a strict Content-Security-Policy limits requests.'],
      remediation:
        'List the exact hosts the app must show in its own web view and leave the rest to the system browser (Capacitor `Browser` plugin, Cordova InAppBrowser). In Cordova, limit `<access>` to your API hosts.',
      example: {
        unsafe: `server: { allowNavigation: ['*'] }`,
        safe: `server: { allowNavigation: ['login.example.com'] }`,
      },
      references: [
        { title: 'Capacitor — Configuration (server.allowNavigation)', url: 'https://capacitorjs.com/docs/config' },
        { title: 'Apache Cordova — Allow List Guide', url: 'https://cordova.apache.org/docs/en/latest/guide/appdev/allowlist/index.html' },
      ],
    },
  },
  analyze(ctx) {
    const t = ctx.ts;
    const findings: RuleFinding[] = [];
    for (const v of capacitorConfig(ctx)) {
      if (v.path !== 'server.allowNavigation' || !t.isArrayLiteralExpression(v.node)) continue;
      for (const e of v.node.elements) {
        const scope = t.isStringLiteralLike(e) ? wildcard(e.text) : undefined;
        if (!scope || !t.isStringLiteralLike(e)) continue;
        findings.push({
          node: e,
          message: `${relative(ctx, v.file)} lets the web view navigate to '${e.text}'; ${scope === 'any' ? 'any website' : 'every site of that top-level domain'} can load inside the app next to its native plugins.`,
          confidence: 'high',
          severity: scope === 'any' ? 'high' : 'medium',
          evidenceKind: 'pattern',
          evidence: [`server.allowNavigation: ${e.text}`],
        });
      }
    }
    for (const { file, text } of cordovaConfigs(ctx)) {
      for (const tag of htmlTags(text, file, ['allow-navigation', 'allow-intent', 'access'])) {
        const value = tag.attrs.get(tag.name === 'access' ? 'origin' : 'href') ?? '';
        const scope = wildcard(value);
        if (!scope || (tag.name === 'allow-intent' && value.trim() !== '*')) continue;
        const effect = { 'allow-navigation': 'untrusted pages can load inside the app next to its native plugins', 'allow-intent': 'a page can start other apps through any URL scheme', access: 'the web view may send requests to any host' }[tag.name]!;
        findings.push({
          location: tag.location,
          message: `${relative(ctx, file)} contains <${tag.name} ${tag.name === 'access' ? 'origin' : 'href'}="${value}">; ${effect}.`,
          confidence: 'high',
          severity: tag.name === 'access' ? 'low' : tag.name === 'allow-intent' || scope === 'tld' ? 'medium' : 'high',
          evidenceKind: 'pattern',
          evidence: [`${tag.name}: ${value}`],
        });
      }
    }
    return findings;
  },
});
