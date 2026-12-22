import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type RuleFinding } from '@ngbastion/plugin-api';
import { memberName, receiverOf, strip } from '../shared/common.js';
import { electronCalls, electronExport, localDeclaration, propertyValue } from '../shared/desktop-mobile.js';
import { objectLiteral } from '../shared/http.js';

const SEND = new Set(['send', 'sendSync', 'invoke', 'postMessage', 'sendToHost']);
const LISTEN = new Set(['on', 'once', 'addListener']);

interface Exposure {
  node: ts.Node;
  what: string;
  /** The page can send to any channel (as opposed to only listening). */
  send: boolean;
  checked: boolean;
}

/** Parameter a value comes from: `channel`, `...args`, `const [channel] = args`. */
function parameterOf(ctx: AnalysisContext, expr: ts.Expression, depth = 0): ts.ParameterDeclaration | undefined {
  const t = ctx.ts;
  const e = t.isSpreadElement(expr) ? expr.expression : strip(ctx, expr);
  if (t.isElementAccessExpression(e)) return parameterOf(ctx, e.expression, depth + 1);
  if (!t.isIdentifier(e) || depth > 4) return undefined;
  let d: ts.Node | undefined = ctx.symbols.declarationOf(e);
  while (d && (t.isBindingElement(d) || t.isObjectBindingPattern(d) || t.isArrayBindingPattern(d))) d = d.parent;
  if (d && t.isVariableDeclaration(d) && d.initializer) return parameterOf(ctx, d.initializer, depth + 1);
  return d && t.isParameter(d) ? d : undefined;
}

const isIpc = (ctx: AnalysisContext, e: ts.Expression | undefined) => !!e && electronExport(ctx, e) === 'ipcRenderer';

/** Generic IPC access reachable through a value handed to `exposeInMainWorld`. */
function exposures(ctx: AnalysisContext, expr: ts.Expression, path: string, depth = 0): Exposure[] {
  const t = ctx.ts;
  const e = strip(ctx, expr);
  if (depth > 5) return [];
  if (isIpc(ctx, e)) return [{ node: e, what: `${path}: the ipcRenderer object`, send: true, checked: false }];
  // ipcRenderer.send, ipcRenderer.invoke.bind(ipcRenderer)
  const ref = t.isCallExpression(e) && memberName(ctx, e.expression) === 'bind' ? receiverOf(ctx, e.expression)! : e;
  const method = memberName(ctx, ref);
  if (method && (SEND.has(method) || LISTEN.has(method)) && isIpc(ctx, receiverOf(ctx, ref))) return [{ node: e, what: `${path}: ipcRenderer.${method}`, send: SEND.has(method), checked: false }];
  const obj = objectLiteral(ctx, e);
  if (obj) {
    return obj.properties.flatMap((p) => {
      if (t.isSpreadAssignment(p)) return exposures(ctx, p.expression, path, depth + 1);
      const name = p.name && (t.isIdentifier(p.name) || t.isStringLiteralLike(p.name)) ? `${path}.${p.name.text}` : path;
      const fn = t.isShorthandPropertyAssignment(p) ? localDeclaration(ctx, p.name) : p;
      if (fn && (t.isMethodDeclaration(fn) || t.isFunctionDeclaration(fn))) return passThrough(ctx, fn, name);
      const value = propertyValue(ctx, p);
      return value ? exposures(ctx, value, name, depth + 1) : [];
    });
  }
  const fn = ctx.flow.resolveFunction(e);
  return fn ? passThrough(ctx, fn, path) : [];
}

/** `(channel, data) => ipcRenderer.send(channel, data)`: the page chooses the channel. */
function passThrough(ctx: AnalysisContext, fn: ts.SignatureDeclaration, path: string): Exposure[] {
  const t = ctx.ts;
  const out: Exposure[] = [];
  const calls: ts.CallExpression[] = [];
  const visit = (n: ts.Node): void => {
    if (t.isCallExpression(n)) calls.push(n);
    t.forEachChild(n, visit);
  };
  visit(fn);
  for (const call of calls) {
    const method = memberName(ctx, call.expression);
    if (!method || !(SEND.has(method) || LISTEN.has(method)) || !call.arguments[0] || !isIpc(ctx, receiverOf(ctx, call.expression))) continue;
    const param = parameterOf(ctx, call.arguments[0]);
    if (!param || param.parent !== fn || ctx.flow.guards(call).length) continue;
    // assertChannel(channel): a project function sees the channel first.
    const checked = calls.some((c) => c !== call && !!ctx.symbols.callee(c)?.declaration && c.arguments.some((a) => parameterOf(ctx, a) === param));
    out.push({ node: call, what: `${path}() forwards a caller-chosen channel to ipcRenderer.${method}`, send: SEND.has(method), checked });
  }
  return out;
}

export const ngb134 = defineRule({
  meta: {
    id: 'NGB134',
    name: 'Generic Electron IPC exposed to the page',
    category: 'security-config',
    defaultSeverity: 'high',
    cwe: ['CWE-749', 'CWE-668'],
    docs: {
      description:
        'Reports preload scripts that hand the page unrestricted inter-process communication through `contextBridge`: the `ipcRenderer` object itself, its methods, or wrappers that pass a channel name chosen by the page straight to `ipcRenderer.send()`, `invoke()`, `on()` and similar.',
      rationale:
        '`contextBridge` exists to expose a few specific operations. A generic `send(channel, data)` lets any script in the page, including one injected through XSS, call every `ipcMain` handler of the app — also those meant for other windows or internal use, such as file access or updates — and so undoes the benefit of context isolation.',
      patterns: [
        '`contextBridge.exposeInMainWorld(key, ipcRenderer)`, `{ ipcRenderer }`, `{ ...ipcRenderer }` and the same with `exposeInIsolatedWorld`',
        '`{ send: ipcRenderer.send }`, `ipcRenderer.invoke.bind(ipcRenderer)`',
        '`{ send: (channel, data) => ipcRenderer.send(channel, data) }`, also with rest arguments, methods, local constants and named functions',
        'high when the page can send to any channel, medium when it can only listen to any channel',
        'Not reported: fixed channel names, template channels with a constant part, calls guarded by any condition (`if (allowed.includes(channel))`)',
      ],
      limitations: [
        'Any condition around the call counts as channel validation; its correctness is not checked.',
        'Library helpers that expose generic IPC (for example ready-made preload packages) are not recognized.',
        'Handing the raw IPC event to page callbacks, and assignments to `window` with context isolation turned off, are not reported (see NGB131 for the latter).',
        'In files outside the Angular program, an API object imported from another file is not resolved.',
      ],
      falsePositives: [
        'Electron 29 and later deliver an empty object when `ipcRenderer` itself is passed over the bridge; the code is then broken rather than exploitable.',
        'A channel checked by a project function before the call is reported with low confidence.',
      ],
      remediation:
        'Expose one function per operation with a fixed channel name, and validate arguments and the sender in the `ipcMain` handler.',
      example: {
        unsafe: `contextBridge.exposeInMainWorld('api', { send: (channel, data) => ipcRenderer.send(channel, data) });`,
        safe: `contextBridge.exposeInMainWorld('api', { saveReport: (report) => ipcRenderer.invoke('report:save', report) });`,
      },
      references: [
        { title: 'Electron — Do not expose Electron APIs to untrusted web content', url: 'https://www.electronjs.org/docs/latest/tutorial/security#20-do-not-expose-electron-apis-to-untrusted-web-content' },
        { title: 'Electron — contextBridge', url: 'https://www.electronjs.org/docs/latest/api/context-bridge' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    for (const { call, method } of electronCalls(ctx, ['exposeInMainWorld', 'exposeInIsolatedWorld'])) {
      const [keyArg, api] = method === 'exposeInMainWorld' ? call.arguments : call.arguments.slice(1);
      if (!keyArg || !api) continue;
      const key = ctx.symbols.constantString(keyArg) ?? 'api';
      const all = exposures(ctx, api, `window.${key}`);
      if (!all.length) continue;
      const send = all.some((x) => x.send);
      findings.push({
        node: all.find((x) => x.send === send)!.node,
        message: `window.${key} gives the page generic IPC access; any script in the page can ${send ? 'call every ipcMain handler' : 'listen on every channel sent to this window'}.`,
        confidence: all.every((x) => x.checked) ? 'low' : 'high',
        severity: send ? 'high' : 'medium',
        evidenceKind: 'pattern',
        evidence: all.slice(0, 5).map((x) => x.what),
      });
    }
    return findings;
  },
});
