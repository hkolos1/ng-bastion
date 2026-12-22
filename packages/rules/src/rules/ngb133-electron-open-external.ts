import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type RuleFinding, type TraceStep } from '@ngbastion/plugin-api';
import { constantPrefix, flowEvidence, memberName, receiverOf, sinkStep, strip } from '../shared/common.js';
import { electronCalls, electronExport, electronFiles, fromElectron } from '../shared/desktop-mobile.js';
import { urlValidation } from '../shared/url-guards.js';

const NAVIGATION_EVENTS = new Set(['will-navigate', 'will-frame-navigate', 'will-redirect', 'new-window', 'did-create-window']);

interface PageValue {
  description: string;
  node: ts.Node;
}

/** What a parameter of an Electron callback carries when the web page chooses its value. */
function pageParameter(ctx: AnalysisContext, param: ts.ParameterDeclaration): PageValue | undefined {
  const t = ctx.ts;
  const fn = param.parent;
  const index = fn.parameters.indexOf(param);
  let call: ts.Node = fn.parent;
  if (t.isCallExpression(call) && call.arguments.some((a) => a === fn)) {
    const method = memberName(ctx, call.expression);
    const recv = receiverOf(ctx, call.expression);
    if (!method || !recv || !fromElectron(ctx, recv)) return undefined;
    if (method === 'setWindowOpenHandler' && index === 0) return { description: 'URL of a window the page asked to open', node: param };
    const channel = call.arguments[0] && ctx.symbols.constantString(call.arguments[0]);
    if (electronExport(ctx, recv) === 'ipcMain') return index > 0 ? { description: `IPC argument sent by the page${channel ? ` on '${channel}'` : ''}`, node: param } : undefined;
    return channel && NAVIGATION_EVENTS.has(channel) ? { description: `URL of the page's '${channel}' event`, node: param } : undefined;
  }
  // contextBridge.exposeInMainWorld('api', { open: (url) => shell.openExternal(url) })
  while (call && (t.isPropertyAssignment(call) || t.isObjectLiteralExpression(call) || t.isMethodDeclaration(call))) call = call.parent;
  return t.isCallExpression(call) && memberName(ctx, call.expression) === 'exposeInMainWorld' && electronExport(ctx, receiverOf(ctx, call.expression) ?? call) === 'contextBridge'
    ? { description: 'argument of a function exposed to the page', node: param }
    : undefined;
}

/** Follows a value to an Electron callback parameter through locals, property reads and direct calls in the same file. */
function pageValue(ctx: AnalysisContext, expr: ts.Node, depth = 0): PageValue | undefined {
  const t = ctx.ts;
  if (depth > 6) return undefined;
  if (!t.isIdentifier(expr)) {
    if (t.isPropertyAccessExpression(expr)) return pageValue(ctx, expr.expression, depth);
    if (t.isFunctionLike(expr)) return undefined;
    let found: PageValue | undefined;
    t.forEachChild(expr, (c) => { found ??= pageValue(ctx, c, depth); });
    return found;
  }
  let d: ts.Node | undefined = ctx.symbols.declarationOf(expr);
  while (d && (t.isBindingElement(d) || t.isObjectBindingPattern(d) || t.isArrayBindingPattern(d))) d = d.parent;
  if (d && t.isVariableDeclaration(d) && d.initializer) return pageValue(ctx, d.initializer, depth + 1);
  if (!d || !t.isParameter(d)) return undefined;
  const direct = pageParameter(ctx, d);
  if (direct) return direct;
  const fn = d.parent;
  const index = fn.parameters.indexOf(d);
  for (const call of electronFiles(ctx).find((f) => f.sf === fn.getSourceFile())?.calls ?? []) {
    if (!call.arguments[index] || ctx.symbols.callee(call)?.declaration !== fn) continue;
    // A validated call site makes the value safe inside the callee.
    const v = urlValidation(ctx, call, call.arguments[index]!, { strict: true });
    if (v.scheme === 'strong' || v.host === 'strong') continue;
    const hit = pageValue(ctx, call.arguments[index]!, depth + 1);
    if (hit) return hit;
  }
  return undefined;
}

/** Scheme checks on a destructured `protocol`, and `url.startsWith('http')`. */
function schemeChecked(ctx: AnalysisContext, node: ts.Node): boolean {
  return ctx.flow.guards(node).some((g) => {
    const text = g.condition.getText().replace(/\s+/g, '');
    return (/\bprotocol\b/.test(text) && /https?:|\.(has|includes)\(/.test(text)) || (g.whenTrue && /\.startsWith\(['"`]https?/i.test(text) && !text.startsWith('!'));
  });
}

export const ngb133 = defineRule({
  meta: {
    id: 'NGB133',
    name: 'Untrusted URL opened with Electron shell.openExternal',
    category: 'navigation-auth',
    defaultSeverity: 'high',
    cwe: ['CWE-20', 'CWE-749'],
    docs: {
      description:
        'Reports URLs controlled by the web page or by untrusted input that reach Electron\'s `shell.openExternal()` without a scheme or host check. Besides the regular untrusted sources (query parameters, messages, HTTP responses) the rule knows the values an Electron page hands to privileged code: window-open and navigation events, `ipcMain` arguments and functions exposed through `contextBridge`.',
      rationale:
        '`shell.openExternal()` passes the URL to the operating system, which starts whatever program is registered for the scheme. `file:`, `smb:` and application-specific schemes can run local or remote executables or leak credentials, so a link placed in user content or an XSS bug in the page can compromise the machine. Electron\'s security checklist warns about exactly this.',
      patterns: [
        '`shell.openExternal(url)` with `shell` from `electron` (import, `require`, `window.require`, or a field initialized from it)',
        'Page-controlled values: `setWindowOpenHandler(({ url }) => …)`, `will-navigate` / `will-frame-navigate` / `will-redirect` / `new-window` events, `ipcMain.on/once/handle` arguments, parameters of functions passed to `contextBridge.exposeInMainWorld()`; followed through local variables and calls in the same file',
        'Any traced untrusted source in the Angular program',
        'Accepted validation: scheme comparison or allowlist on `new URL(url).protocol`, `url.startsWith("https://")`, host or origin comparison / allowlist, a constant `https://…` or `mailto:` prefix',
      ],
      limitations: [
        'In files outside the Angular program, values are followed only within the same file.',
        'Checks in a `switch` statement or inside a project validator are not evaluated; a project validator lowers the confidence to low.',
        'URLs whose origin cannot be determined are not reported.',
        'HTTP URLs that pass the scheme check may still lead to phishing pages.',
      ],
      falsePositives: ['A window that only shows bundled content without user-supplied links cannot easily be made to send a hostile URL; a scheme check is still one line.'],
      remediation:
        'Parse the URL and open it only when the scheme is `https:` (or `mailto:` if needed); prefer an allowlist of hosts. Validate in the main process, not only in the page.',
      example: {
        unsafe: `win.webContents.setWindowOpenHandler(({ url }) => {
  shell.openExternal(url);
  return { action: 'deny' };
});`,
        safe: `win.webContents.setWindowOpenHandler(({ url }) => {
  if (new URL(url).protocol === 'https:') shell.openExternal(url);
  return { action: 'deny' };
});`,
      },
      references: [
        { title: 'Electron — Do not use shell.openExternal with untrusted content', url: 'https://www.electronjs.org/docs/latest/tutorial/security#15-do-not-use-shellopenexternal-with-untrusted-content' },
        { title: 'Electron — shell.openExternal()', url: 'https://www.electronjs.org/docs/latest/api/shell#shellopenexternalurl-options' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    for (const { call } of electronCalls(ctx, ['openExternal'])) {
      const value = call.arguments[0];
      if (!value || /^[a-z][\w+.-]*:/i.test(constantPrefix(ctx, value) ?? '')) continue;
      const v = urlValidation(ctx, call, value, { strict: true });
      if (v.scheme === 'strong' || v.host === 'strong' || schemeChecked(ctx, call)) continue;
      const custom = v.scheme === 'custom' || v.host === 'custom';
      const guards = v.evidence.map((e) => `guard: ${e}`);
      const page = pageValue(ctx, strip(ctx, value));
      const flow = page ? undefined : ctx.taint.trace(value, { context: 'url' }).flows[0];
      if (!page && !flow) continue;
      const source = page?.description ?? flow!.source.description;
      const steps: TraceStep[] = page ? [{ kind: 'source', location: ctx.location(page.node), description: page.description }] : flow!.steps;
      findings.push({
        node: call,
        message: `Untrusted data (${source}) reaches shell.openExternal() without a scheme check; file:, smb: or application URLs can start programs on the user's machine.`,
        confidence: custom ? 'low' : page ? 'high' : flow!.confidence,
        evidenceKind: 'dataflow',
        trace: [...steps, sinkStep(ctx, call, 'shell.openExternal() hands the URL to the operating system')],
        evidence: [...(flow ? flowEvidence(flow) : [`source: ${source}`]), ...guards],
      });
    }
    return findings;
  },
});
