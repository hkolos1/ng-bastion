import { defineRule, type RuleFinding, type Severity } from '@ngbastion/plugin-api';
import { commandLineSwitches, constantBool, effectiveProp, webPreferences, webviewTags } from '../shared/desktop-mobile.js';

export const ngb131 = defineRule({
  meta: {
    id: 'NGB131',
    name: 'Electron renderer isolation weakened',
    category: 'security-config',
    defaultSeverity: 'high',
    cwe: ['CWE-653', 'CWE-250'],
    docs: {
      description:
        'Reports Electron windows, views and `<webview>` tags whose web content is not isolated from Node.js or the preload script: `nodeIntegration: true`, `contextIsolation: false` and `sandbox: false` in `webPreferences`, and the `no-sandbox` command-line switch. One finding per `webPreferences` object lists every weakened option; severity follows the combination.',
      rationale:
        'With `nodeIntegration: true` and `contextIsolation: false`, any script in the Angular page can call `require("child_process")`, so a single XSS bug becomes code execution on the user\'s machine. `contextIsolation: false` alone lets page scripts tamper with the globals the preload script relies on. Without the sandbox, a compromised renderer process has the full privileges of the user.',
      patterns: [
        '`new BrowserWindow | BrowserView | WebContentsView({ webPreferences })` from `electron`, inline or through a constant / spread',
        '`overrideBrowserWindowOptions.webPreferences` returned by `setWindowOpenHandler()`',
        'high: `nodeIntegration: true` together with `contextIsolation: false`',
        'medium: only one of the two (with context isolation on, `require` is not reachable from the page, but the sandbox is off); `<webview nodeintegration>` or `webpreferences="nodeIntegration, contextIsolation=no"`; `app.commandLine.appendSwitch("no-sandbox")`',
        'low: `sandbox: false` alone',
        'Main-process files outside the Angular tsconfig (`electron/main.ts`, `main.js`) are read too when a package.json depends on `electron` or the path contains `electron`',
      ],
      limitations: [
        'Files outside the Angular program are analyzed one by one: options imported from another such file, and subclasses calling `super({ webPreferences })`, are not resolved.',
        'Compiled or generated folders (`dist`, `build`, `out`, `release`, `www`) are skipped.',
        'Defaults of old Electron versions (context isolation off before 12, sandbox off before 20) are not reported; only explicit settings are.',
        'Options set only in development branches (`if (isDev)`, `!app.isPackaged`) and computed values are not reported.',
        '`nodeIntegrationInWorker` and `nodeIntegrationInSubFrames` are not evaluated.',
      ],
      falsePositives: [
        'A window that only ever shows bundled local content without user data is harder to attack; the setting still removes the second line of defence.',
        '`sandbox: false` may be needed for a preload script that uses Node modules.',
      ],
      remediation:
        'Keep the defaults (`nodeIntegration: false`, `contextIsolation: true`, `sandbox: true`) and give the page only the operations it needs through `contextBridge.exposeInMainWorld()` in a preload script.',
      example: {
        unsafe: `new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false } });`,
        safe: `new BrowserWindow({ webPreferences: { preload: path.join(__dirname, 'preload.js') } });`,
      },
      references: [
        { title: 'Electron — Security: Node.js integration, context isolation, sandboxing', url: 'https://www.electronjs.org/docs/latest/tutorial/security#2-do-not-enable-nodejs-integration-for-remote-content' },
        { title: 'Electron — WebPreferences', url: 'https://www.electronjs.org/docs/latest/api/structures/web-preferences' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    const assess = (node: boolean, isolationOff: boolean, sandboxOff: boolean): { severity: Severity; effect: string } | undefined => {
      if (node && isolationOff) return { severity: 'high', effect: 'any script in the page can use Node.js, so an XSS bug becomes code execution on the machine' };
      if (isolationOff) return { severity: 'medium', effect: 'page scripts share globals with the preload script and can tamper with its privileged code' };
      if (node) return { severity: 'medium', effect: 'the renderer runs unsandboxed with Node.js, protected only by context isolation' };
      return sandboxOff ? { severity: 'low', effect: 'a compromised renderer process runs with the full privileges of the user' } : undefined;
    };
    for (const { owner, prefs } of webPreferences(ctx)) {
      const prop = (name: string, bad: boolean) => {
        const e = effectiveProp(ctx, prefs, name);
        return e && constantBool(ctx, e) === bad ? { e, text: `${name}: ${bad}` } : undefined;
      };
      const node = prop('nodeIntegration', true);
      const isolation = prop('contextIsolation', false);
      const sandbox = prop('sandbox', false);
      const a = assess(!!node, !!isolation, !!sandbox);
      const set = [node, isolation, sandbox].filter((x) => !!x);
      if (!a) continue;
      findings.push({
        node: set[0]!.e.parent,
        message: `${owner} is created with ${set.map((s) => s.text).join(', ')}: ${a.effect}.`,
        confidence: 'high',
        severity: a.severity,
        evidenceKind: 'pattern',
        evidence: set.map((s) => s.text),
      });
    }
    for (const w of webviewTags(ctx)) {
      const node = w.attr('nodeintegration') === true;
      const a = assess(node, w.attr('contextisolation') === false, false);
      if (a) findings.push({ location: w.location, message: `<webview> weakens the isolation of its guest page: ${a.effect}.`, confidence: 'high', severity: a.severity, evidenceKind: 'pattern', evidence: [node ? 'nodeintegration' : 'webpreferences: contextIsolation=no'] });
    }
    for (const { call, name } of commandLineSwitches(ctx, ['no-sandbox'])) {
      findings.push({ node: call, message: `The '${name}' switch turns off the Chromium sandbox for every renderer and helper process of the app.`, confidence: 'high', severity: 'medium', evidenceKind: 'pattern', evidence: [`switch: ${name}`] });
    }
    return findings;
  },
});
