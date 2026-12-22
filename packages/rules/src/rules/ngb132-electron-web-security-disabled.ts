import { defineRule, type RuleFinding } from '@ngbastion/plugin-api';
import { commandLineSwitches, constantBool, effectiveProp, webPreferences, webviewTags } from '../shared/desktop-mobile.js';

export const ngb132 = defineRule({
  meta: {
    id: 'NGB132',
    name: 'Electron web security disabled',
    category: 'security-config',
    defaultSeverity: 'high',
    cwe: ['CWE-346', 'CWE-319'],
    docs: {
      description:
        'Reports Electron windows, views and `<webview>` tags that turn off the browser\'s own protections: `webSecurity: false` (same-origin policy) and `allowRunningInsecureContent: true` (mixed-content blocking) in `webPreferences`, the `disablewebsecurity` attribute and the `disable-web-security` command-line switch.',
      rationale:
        '`webSecurity: false` is usually added to silence CORS errors, but it disables the same-origin policy for everything in the window: any injected script or embedded frame can read responses from every site and local file the session can reach. It also enables insecure content, so scripts loaded over HTTP can be replaced by anyone on the network.',
      patterns: [
        '`webSecurity: false` in the `webPreferences` of `BrowserWindow`, `BrowserView`, `WebContentsView` or `overrideBrowserWindowOptions` (high)',
        '`allowRunningInsecureContent: true` on its own (medium)',
        '`<webview disablewebsecurity>` / `webpreferences="webSecurity=no"` (high), `webpreferences="allowRunningInsecureContent"` (medium) in Angular templates',
        '`app.commandLine.appendSwitch("disable-web-security")` (high)',
      ],
      limitations: [
        'Files outside the Angular program are analyzed one by one; options imported from another such file are not resolved.',
        'Computed values (`webSecurity: !isDev`) and development-only branches are not reported.',
        'CORS headers rewritten through `session.webRequest.onHeadersReceived` are not detected.',
      ],
      falsePositives: ['A window that shows only bundled content and performs no network requests gains little from the setting, but also does not need it.'],
      remediation:
        'Remove the option. Perform cross-origin API calls in the main process (`net.fetch`) behind a narrow IPC call, configure CORS on your own API, and load all content over HTTPS.',
      example: {
        unsafe: `new BrowserWindow({ webPreferences: { webSecurity: false } });`,
        safe: `new BrowserWindow({ webPreferences: { preload } });
ipcMain.handle('orders:list', () => net.fetch('https://api.example.com/orders').then((r) => r.json()));`,
      },
      references: [
        { title: 'Electron — Do not disable webSecurity', url: 'https://www.electronjs.org/docs/latest/tutorial/security#6-do-not-disable-websecurity' },
        { title: 'Electron — Do not enable allowRunningInsecureContent', url: 'https://www.electronjs.org/docs/latest/tutorial/security#8-do-not-enable-allowrunninginsecurecontent' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    const SOP = 'the same-origin policy is off, so any script in the page can read data from every origin the session can reach';
    const MIXED = 'HTTPS pages may run scripts loaded over plain HTTP, which a network attacker can replace';
    for (const { owner, prefs } of webPreferences(ctx)) {
      const web = effectiveProp(ctx, prefs, 'webSecurity');
      const mixed = effectiveProp(ctx, prefs, 'allowRunningInsecureContent');
      if (constantBool(ctx, web) === false) {
        findings.push({ node: web!.parent, message: `${owner} is created with webSecurity: false; ${SOP}.`, confidence: 'high', severity: 'high', evidenceKind: 'pattern', evidence: ['webSecurity: false', ...(constantBool(ctx, mixed) === true ? ['allowRunningInsecureContent: true'] : [])] });
      } else if (constantBool(ctx, mixed) === true) {
        findings.push({ node: mixed!.parent, message: `${owner} is created with allowRunningInsecureContent: true; ${MIXED}.`, confidence: 'high', severity: 'medium', evidenceKind: 'pattern', evidence: ['allowRunningInsecureContent: true'] });
      }
    }
    for (const w of webviewTags(ctx)) {
      if (w.attr('disablewebsecurity') || w.attr('websecurity') === false) findings.push({ location: w.location, message: `<webview> disables web security for its guest page; ${SOP}.`, confidence: 'high', severity: 'high', evidenceKind: 'pattern', evidence: ['web security disabled on <webview>'] });
      else if (w.attr('allowrunninginsecurecontent')) findings.push({ location: w.location, message: `<webview> allows insecure content; ${MIXED}.`, confidence: 'high', severity: 'medium', evidenceKind: 'pattern', evidence: ['webpreferences: allowRunningInsecureContent'] });
    }
    for (const { call, name } of commandLineSwitches(ctx, ['disable-web-security'])) {
      findings.push({ node: call, message: `The '${name}' switch applies to the whole app; ${SOP}.`, confidence: 'high', severity: 'high', evidenceKind: 'pattern', evidence: [`switch: ${name}`] });
    }
    return findings;
  },
});
