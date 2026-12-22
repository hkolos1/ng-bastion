import { defineRule, type RuleFinding } from '@ngbastion/plugin-api';
import { relative } from '../shared/common.js';
import { androidManifests, capacitorConfig, commandLineSwitches, cordovaConfigs } from '../shared/desktop-mobile.js';
import { htmlTags } from '../shared/files.js';

export const ngb140 = defineRule({
  meta: {
    id: 'NGB140',
    name: 'Web view debugging enabled in release builds',
    category: 'security-config',
    defaultSeverity: 'medium',
    cwe: ['CWE-489'],
    docs: {
      description:
        'Reports debugging of the embedded web view or app that is switched on unconditionally and therefore also in release builds: `webContentsDebuggingEnabled: true` in the Capacitor configuration, `InspectableWebview` in Cordova `config.xml`, `android:debuggable="true"` in the release Android manifest, and Electron\'s `remote-debugging-port` switch.',
      rationale:
        'A debuggable web view gives whoever connects full control of the page: reading tokens from memory and storage, running JavaScript and calling native plugins. On a phone this needs a USB or paired connection to an unlocked device; on the desktop, any local program can connect to the debugging port. Development builds enable debugging by themselves, so the explicit setting only matters for releases.',
      patterns: [
        '`android.webContentsDebuggingEnabled: true` / `ios.webContentsDebuggingEnabled: true` in `capacitor.config.ts`, `.js` or `.json`',
        '`<preference name="InspectableWebview" value="true">` in a Cordova `config.xml`',
        '`android:debuggable="true"` on `<application>` in `**/src/main/AndroidManifest.xml` or `config.xml`',
        '`app.commandLine.appendSwitch("remote-debugging-port", …)` in Electron code outside development branches',
      ],
      limitations: [
        'Settings inside a condition or computed from the environment are treated as development-only.',
        'Native code calling `WebView.setWebContentsDebuggingEnabled(true)` or `isInspectable = true` is not read.',
        'Whether a CI step changes the file before the release build is unknown.',
      ],
      falsePositives: ['A configuration used only for internal test builds; keep it in a separate, conditional configuration.'],
      remediation:
        'Remove the setting: debug builds are inspectable by default. If you need it for a special build, derive it from an environment variable that release pipelines do not set.',
      example: {
        unsafe: `const config: CapacitorConfig = { android: { webContentsDebuggingEnabled: true } };`,
        safe: `const config: CapacitorConfig = { android: { webContentsDebuggingEnabled: process.env.QA_BUILD === '1' } };`,
      },
      references: [
        { title: 'Capacitor — Configuration (webContentsDebuggingEnabled)', url: 'https://capacitorjs.com/docs/config' },
        { title: 'Android — android:debuggable', url: 'https://developer.android.com/privacy-and-security/risks/android-debuggable' },
        { title: 'Electron — Supported command line switches', url: 'https://www.electronjs.org/docs/latest/api/command-line-switches' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    const ATTACH = 'anyone who can attach a debugger to a release build can read session data and run code in the app';
    for (const v of capacitorConfig(ctx)) {
      if (!/^(android|ios)\.webContentsDebuggingEnabled$/.test(v.path) || v.node.kind !== ctx.ts.SyntaxKind.TrueKeyword) continue;
      findings.push({ node: v.node.parent, message: `${relative(ctx, v.file)} enables ${v.path} unconditionally; ${ATTACH}.`, confidence: 'high', evidenceKind: 'pattern', evidence: [`${v.path}: true`] });
    }
    for (const { file, text } of cordovaConfigs(ctx)) {
      for (const tag of htmlTags(text, file, ['preference'])) {
        if (tag.attrs.get('name')?.toLowerCase() !== 'inspectablewebview' || tag.attrs.get('value')?.toLowerCase() !== 'true') continue;
        findings.push({ location: tag.location, message: `${relative(ctx, file)} sets InspectableWebview to true; ${ATTACH}.`, confidence: 'high', evidenceKind: 'pattern', evidence: ['InspectableWebview: true'] });
      }
    }
    for (const { file, text } of [...androidManifests(ctx), ...cordovaConfigs(ctx)]) {
      for (const tag of htmlTags(text, file, ['application'])) {
        if (tag.attrs.get('android:debuggable') !== 'true') continue;
        findings.push({ location: tag.location, message: `${relative(ctx, file)} sets android:debuggable="true"; ${ATTACH}.`, confidence: 'high', evidenceKind: 'pattern', evidence: ['android:debuggable="true"'] });
      }
    }
    for (const { call, name } of commandLineSwitches(ctx, ['remote-debugging-port'])) {
      findings.push({ node: call, message: `The app always opens Chromium's '${name}'; any program on the machine can connect to it, read session data and run code in the app.`, confidence: 'high', evidenceKind: 'pattern', evidence: [`switch: ${name}`] });
    }
    return findings;
  },
});
