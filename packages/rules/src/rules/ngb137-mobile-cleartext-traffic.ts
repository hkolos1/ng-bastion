import { defineRule, type RuleFinding } from '@ngbastion/plugin-api';
import { relative } from '../shared/common.js';
import { androidManifests, capacitorConfig, cordovaConfigs } from '../shared/desktop-mobile.js';
import { htmlTags } from '../shared/files.js';

/** Loopback, private-range and `.local` hosts: a forgotten live-reload server rather than a remote site. */
const LOCAL_HOST = /^http:\/\/(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|\[|[^/:]+\.local\b)/i;

export const ngb137 = defineRule({
  meta: {
    id: 'NGB137',
    name: 'Mobile app allows cleartext or mixed content',
    category: 'security-config',
    defaultSeverity: 'medium',
    cwe: ['CWE-319'],
    docs: {
      description:
        'Reports Capacitor, Cordova and Android settings that let a packaged Angular app load content over unencrypted HTTP: `server.cleartext`, an `http://` `server.url` and `android.allowMixedContent` in the Capacitor configuration, and `android:usesCleartextTraffic="true"` in the release Android manifest or in `config.xml`.',
      rationale:
        'Phones regularly join untrusted Wi-Fi networks. If the web view may use HTTP, an attacker on the same network can read API traffic and, when the page itself or a script is loaded over HTTP, inject JavaScript that calls the app\'s native plugins. The Capacitor documentation marks all three of its settings as not intended for production; they are usually left over from live reload.',
      patterns: [
        '`server: { cleartext: true }` and `android: { allowMixedContent: true }` in `capacitor.config.ts`, `.js` or `.json` (medium)',
        '`server: { url: "http://…" }`: high for a remote host, medium for localhost and private addresses (forgotten live reload)',
        '`android:usesCleartextTraffic="true"` on `<application>` in `**/src/main/AndroidManifest.xml` and in Cordova `config.xml` `<edit-config>` / `<config-file>` blocks (medium)',
        'Constants in the same file, spreads and `config.server = { … }` assignments are followed',
      ],
      limitations: [
        'Settings inside a condition (`...(process.env.LIVE_RELOAD && { server })`, `if`, `switch`) are treated as development-only and not reported.',
        'Values built from environment variables are unknown and not reported.',
        'Android network security configuration files and iOS App Transport Security (`Info.plist`) are not read.',
        'Generated copies under `android/` and `ios/` are skipped.',
      ],
      falsePositives: ['An app that must reach a device on the local network over HTTP; limit cleartext to that host with an Android network security configuration.'],
      remediation:
        'Remove the settings from the committed configuration and add them only for live reload, for example behind an environment variable. Serve every remote resource over HTTPS.',
      example: {
        unsafe: `const config: CapacitorConfig = { appId: 'com.example.app', server: { url: 'http://192.168.1.20:4200', cleartext: true } };`,
        safe: `const config: CapacitorConfig = { appId: 'com.example.app', webDir: 'dist/app/browser' };`,
      },
      references: [
        { title: 'Capacitor — Configuration', url: 'https://capacitorjs.com/docs/config' },
        { title: 'Android — Cleartext communications', url: 'https://developer.android.com/privacy-and-security/risks/cleartext-communications' },
      ],
    },
  },
  analyze(ctx) {
    const t = ctx.ts;
    const findings: RuleFinding[] = [];
    for (const v of capacitorConfig(ctx)) {
      const on = v.node.kind === t.SyntaxKind.TrueKeyword;
      const where = relative(ctx, v.file);
      if (v.path === 'server.cleartext' && on) {
        findings.push({ node: v.node.parent, message: `${where} enables server.cleartext; the web view may load pages and API responses over unencrypted HTTP.`, confidence: 'high', evidenceKind: 'pattern', evidence: ['server.cleartext: true'] });
      } else if (v.path === 'android.allowMixedContent' && on) {
        findings.push({ node: v.node.parent, message: `${where} enables android.allowMixedContent; the secure page may load scripts over HTTP that a network attacker can replace.`, confidence: 'high', evidenceKind: 'pattern', evidence: ['android.allowMixedContent: true'] });
      } else if (v.path === 'server.url') {
        const url = t.isStringLiteralLike(v.node) ? v.node.text : t.isTemplateExpression(v.node) ? v.node.head.text : '';
        if (!/^http:\/\//i.test(url)) continue;
        const local = LOCAL_HOST.test(url);
        findings.push({
          node: v.node.parent,
          message: local
            ? `${where} loads the app from the live-reload address ${url}; a release built with it runs whatever answers there over plain HTTP.`
            : `${where} loads the whole app from ${url} over plain HTTP; a network attacker can replace its code and use the native plugins.`,
          confidence: 'high',
          severity: local ? 'medium' : 'high',
          evidenceKind: 'pattern',
          evidence: [`server.url: ${url}`],
        });
      }
    }
    for (const { file, text } of [...androidManifests(ctx), ...cordovaConfigs(ctx)]) {
      for (const tag of htmlTags(text, file, ['application'])) {
        if (tag.attrs.get('android:usescleartexttraffic') !== 'true') continue;
        findings.push({ location: tag.location, message: `${relative(ctx, file)} sets android:usesCleartextTraffic="true"; the app may talk to any host over unencrypted HTTP.`, confidence: 'high', evidenceKind: 'pattern', evidence: ['android:usesCleartextTraffic="true"'] });
      }
    }
    return findings;
  },
});
