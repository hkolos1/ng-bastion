import type * as ts from 'typescript';
import { defineRule, type RuleFinding } from '@ngbastion/plugin-api';
import { constantBool, devOnly, electronCalls } from '../shared/desktop-mobile.js';
import { returns } from '../shared/functions.js';

const GRANTS: Record<string, string> = {
  setPermissionRequestHandler: 'every permission request (camera, microphone, location, notifications, …)',
  setPermissionCheckHandler: 'every permission check',
  setDevicePermissionHandler: 'access to every HID, serial and USB device',
};

export const ngb135 = defineRule({
  meta: {
    id: 'NGB135',
    name: 'Electron permission handler grants everything',
    category: 'security-config',
    defaultSeverity: 'medium',
    cwe: ['CWE-862', 'CWE-732'],
    docs: {
      description:
        'Reports Electron session permission handlers that approve every request without looking at the permission or the requesting origin: `setPermissionRequestHandler` calling `callback(true)` unconditionally, and `setPermissionCheckHandler` / `setDevicePermissionHandler` that always return `true`.',
      rationale:
        'Electron shows no permission prompt; the handler is the only decision point. A handler that always agrees gives camera, microphone, screen, location and device access to any page or frame that ends up in the window, including an embedded third-party frame or an injected script, without the user noticing.',
      patterns: [
        '`session.setPermissionRequestHandler((wc, permission, callback) => callback(true))` with no condition around the call',
        '`session.setPermissionCheckHandler(() => true)` and `session.setDevicePermissionHandler(() => true)` where every return value is `true`',
        'Receivers: `session.defaultSession`, `session.fromPartition()`, `webContents.session`, and variables holding them',
        'medium; high for `setDevicePermissionHandler`',
      ],
      limitations: [
        'A missing handler is not reported, although Electron then approves permission requests as well.',
        'Any condition around the grant counts as a decision; its quality is not checked.',
        'Handlers imported into a file outside the Angular program are not resolved.',
      ],
      falsePositives: ['An app that shows only its own bundled content and needs all requested permissions; an explicit list documents that.'],
      remediation:
        'Allow only the permissions the app needs and only for its own origin: compare `permission` with a short list, check `details.requestingUrl`, and call `callback(false)` otherwise. Set the check handler to the same policy.',
      example: {
        unsafe: `session.defaultSession.setPermissionRequestHandler((wc, permission, callback) => callback(true));`,
        safe: `session.defaultSession.setPermissionRequestHandler((wc, permission, callback, details) =>
  callback(permission === 'notifications' && new URL(details.requestingUrl).origin === APP_ORIGIN));`,
      },
      references: [
        { title: 'Electron — Handle session permission requests from remote content', url: 'https://www.electronjs.org/docs/latest/tutorial/security#5-handle-session-permission-requests-from-remote-content' },
        { title: 'Electron — session.setPermissionRequestHandler()', url: 'https://www.electronjs.org/docs/latest/api/session#sessetpermissionrequesthandlerhandler' },
      ],
    },
  },
  analyze(ctx) {
    const t = ctx.ts;
    const findings: RuleFinding[] = [];
    for (const { call, method } of electronCalls(ctx, Object.keys(GRANTS))) {
      const fn = call.arguments[0] && ctx.flow.resolveFunction(call.arguments[0]);
      if (!fn || devOnly(ctx, call)) continue;
      let grants = false;
      if (method === 'setPermissionRequestHandler') {
        const cb = fn.parameters[2];
        const visit = (n: ts.Node): void => {
          if (t.isCallExpression(n) && t.isIdentifier(n.expression) && ctx.symbols.declarationOf(n.expression) === cb
            && constantBool(ctx, n.arguments[0]) === true && !ctx.flow.guards(n).length) grants = true;
          t.forEachChild(n, visit);
        };
        if (cb) visit(fn);
      } else {
        const values = returns(ctx, fn);
        grants = values.length > 0 && values.every((v) => constantBool(ctx, v) === true);
      }
      if (!grants) continue;
      findings.push({
        node: call,
        message: `${method}() approves ${GRANTS[method]} without checking the permission or the origin; any content in the window gets it silently.`,
        confidence: 'high',
        severity: method === 'setDevicePermissionHandler' ? 'high' : 'medium',
        evidenceKind: 'pattern',
        evidence: [method === 'setPermissionRequestHandler' ? 'callback(true) without a condition' : 'every return value is true'],
      });
    }
    return findings;
  },
});
