import type * as ts from 'typescript';
import { defineRule, type RuleFinding } from '@ngbastion/plugin-api';
import { commandLineSwitches, constantBool, devOnly, electronCalls } from '../shared/desktop-mobile.js';

export const ngb136 = defineRule({
  meta: {
    id: 'NGB136',
    name: 'Electron certificate validation bypassed',
    category: 'security-config',
    defaultSeverity: 'high',
    cwe: ['CWE-295'],
    docs: {
      description:
        'Reports Electron code that accepts invalid TLS certificates for the app\'s web content: `certificate-error` handlers calling `callback(true)` unconditionally, `session.setCertificateVerifyProc()` always answering `0` (trusted), and the `ignore-certificate-errors` command-line switch. TLS options of Node.js clients are covered by NGB098.',
      rationale:
        'These hooks replace Chromium\'s certificate check for every page, script and API call in the app. When they accept everything, anyone on the network path can impersonate the backend, read session tokens, and serve modified JavaScript that then runs inside the desktop app, where the page has far more reach than in a browser tab.',
      patterns: [
        '`app.on("certificate-error", (event, webContents, url, error, certificate, callback) => { event.preventDefault(); callback(true); })` and the same event on `webContents`',
        '`session.setCertificateVerifyProc((request, callback) => callback(0))`',
        '`app.commandLine.appendSwitch("ignore-certificate-errors")`',
        'Not reported: calls inside a condition (host, fingerprint or issuer comparison) and development-only branches',
      ],
      limitations: [
        'Any condition around the call counts as validation; its correctness is not checked.',
        'Switches passed on the command line or in packaging scripts are not read.',
        'Handlers imported into a file outside the Angular program are not resolved.',
      ],
      falsePositives: ['An internal test tool that is never distributed; keep the bypass behind `!app.isPackaged`, which the rule recognizes.'],
      remediation:
        'Remove the handler or switch. For an internal CA, install it in the operating system trust store; if one certificate must be pinned, compare its fingerprint and answer `callback(-3)` (use Chromium\'s result) for everything else.',
      example: {
        unsafe: `app.on('certificate-error', (event, wc, url, error, cert, callback) => {
  event.preventDefault();
  callback(true);
});`,
        safe: `session.defaultSession.setCertificateVerifyProc((request, callback) => {
  if (request.hostname === 'intranet.example.com' && request.certificate.fingerprint !== PINNED) return callback(-2);
  callback(-3);
});`,
      },
      references: [
        { title: 'Electron — app event: certificate-error', url: 'https://www.electronjs.org/docs/latest/api/app#event-certificate-error' },
        { title: 'Electron — session.setCertificateVerifyProc()', url: 'https://www.electronjs.org/docs/latest/api/session#sessetcertificateverifyprocproc' },
      ],
    },
  },
  analyze(ctx) {
    const t = ctx.ts;
    const findings: RuleFinding[] = [];
    /** Unconditional `callback(value)` where `callback` is the handler parameter at `index`. */
    const accepts = (handler: ts.Expression | undefined, index: number, trusted: (e: ts.Expression) => boolean): ts.Node | undefined => {
      const fn = handler && ctx.flow.resolveFunction(handler);
      const cb = fn?.parameters[index];
      let hit: ts.Node | undefined;
      const visit = (n: ts.Node): void => {
        if (t.isCallExpression(n) && n.arguments[0] && t.isIdentifier(n.expression) && ctx.symbols.declarationOf(n.expression) === cb && trusted(n.arguments[0]) && !ctx.flow.guards(n).length) hit ??= n;
        t.forEachChild(n, visit);
      };
      if (fn && cb) visit(fn);
      return hit;
    };
    const report = (node: ts.Node, how: string) => findings.push({
      node,
      message: `${how}; anyone on the network path can impersonate the servers the app talks to.`,
      confidence: 'high',
      evidenceKind: 'pattern',
      evidence: [node.getText().replace(/\s+/g, ' ').slice(0, 80)],
    });
    for (const { call, method } of electronCalls(ctx, ['on', 'once', 'addListener', 'setCertificateVerifyProc'])) {
      if (devOnly(ctx, call)) continue;
      if (method === 'setCertificateVerifyProc') {
        const hit = accepts(call.arguments[0], 1, (e) => ctx.symbols.constantString(e) === '0');
        if (hit) report(hit, 'setCertificateVerifyProc() trusts every certificate');
      } else if (call.arguments[0] && ctx.symbols.constantString(call.arguments[0]) === 'certificate-error') {
        // webContents emits (event, url, error, certificate, callback); app adds webContents.
        const fn = call.arguments[1] && ctx.flow.resolveFunction(call.arguments[1]);
        const hit = [5, 4].map((i) => (fn?.parameters[i] ? accepts(call.arguments[1], i, (e) => constantBool(ctx, e) === true) : undefined)).find((x) => x);
        if (hit) report(hit, 'The certificate-error handler trusts every invalid certificate');
      }
    }
    for (const { call, name } of commandLineSwitches(ctx, ['ignore-certificate-errors'])) report(call, `The '${name}' switch turns off certificate validation for the whole app`);
    return findings;
  },
});
