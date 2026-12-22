import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type RuleFinding } from '@ngbastion/plugin-api';
import { memberName, receiverOf } from '../shared/common.js';
import { returns } from '../shared/functions.js';
import { objectLiteral, objectProp, urlParts } from '../shared/http.js';
import { exportOf, fastifyRegistration, functionProp, initializerOf, requestFinding, requestValue } from '../shared/packages.js';
import { flowFinding, SERVER_SOURCE, taintedFlow } from '../shared/server-flow.js';
import { urlValidation, valueNames } from '../shared/url-guards.js';

const MIDDLEWARE = ['createProxyMiddleware', 'legacyCreateProxyMiddleware', 'default'];
const HTTP_PROXY = ['http-proxy', 'httpxy', 'http-proxy-3'];

interface Target {
  value: ts.Expression;
  /** Request parameter of the callback the value is returned from. */
  request?: ts.Declaration;
  option: string;
}

/** Results of a target callback: `router: (req) => …`, `proxy((req) => …)`. */
function callbackTargets(ctx: AnalysisContext, fn: ts.SignatureDeclaration | undefined, option: string): Target[] {
  const request = fn?.parameters[0];
  return fn ? returns(ctx, fn).map((value) => ({ value, option, ...(request ? { request } : {}) })) : [];
}

function optionTargets(ctx: AnalysisContext, o: ts.ObjectLiteralExpression | undefined, names: string[]): Target[] {
  return names.flatMap((option) => {
    const value = objectProp(ctx, o, option);
    return value ? [{ value, option }] : [];
  });
}

/** Proxy destinations configured by a call. */
function proxyTargets(ctx: AnalysisContext, call: ts.CallExpression | ts.NewExpression): { api: string; targets: Target[] } | undefined {
  const t = ctx.ts;
  const args = call.arguments ?? [];
  const x = exportOf(ctx, call.expression);
  if (x?.module === 'http-proxy-middleware' && MIDDLEWARE.includes(x.name)) {
    const o = args.map((a) => objectLiteral(ctx, a)).find(Boolean);
    return { api: 'http-proxy-middleware', targets: [...optionTargets(ctx, o, ['target']), ...callbackTargets(ctx, functionProp(ctx, o, 'router'), 'router')] };
  }
  if (x && HTTP_PROXY.includes(x.module)) return { api: x.module, targets: optionTargets(ctx, objectLiteral(ctx, args[0]), ['target', 'forward']) };
  if (x?.module === 'express-http-proxy' && x.name === 'default' && args[0]) {
    const fn = ctx.flow.resolveFunction(args[0]);
    return { api: 'express-http-proxy', targets: fn ? callbackTargets(ctx, fn, 'host') : [{ value: args[0], option: 'host' }] };
  }
  if (!t.isCallExpression(call)) return undefined;
  const method = memberName(ctx, call.expression);
  if ((method === 'web' || method === 'ws') && args.length > 2) {
    const made = initializerOf(ctx, receiverOf(ctx, call.expression)!);
    const from = t.isCallExpression(made) || t.isNewExpression(made) ? exportOf(ctx, made.expression) : undefined;
    if (from && HTTP_PROXY.includes(from.module)) return { api: `${from.module} ${method}()`, targets: args.slice(2).flatMap((a) => optionTargets(ctx, objectLiteral(ctx, a), ['target', 'forward'])) };
  }
  const o = fastifyRegistration(ctx, call, ['@fastify/http-proxy', 'fastify-http-proxy']);
  return o && { api: '@fastify/http-proxy', targets: callbackTargets(ctx, functionProp(ctx, objectLiteral(ctx, objectProp(ctx, o, 'replyOptions')), 'getUpstream'), 'getUpstream') };
}

/** Part of the target that decides the host: the value itself, or the first dynamic part before a complete `scheme://host/`. */
function hostPart(ctx: AnalysisContext, value: ts.Expression): ts.Expression[] {
  const o = objectLiteral(ctx, value);
  if (o) return ['host', 'hostname', 'href'].map((k) => objectProp(ctx, o, k)).filter((e): e is ts.Expression => !!e);
  let prefix = '';
  // `{ target }`: continue with the initializer of the variable.
  const shorthand = ctx.ts.isShorthandPropertyAssignment(value.parent);
  for (const p of urlParts(ctx, shorthand ? initializerOf(ctx, value) : value)) {
    if (p.text === undefined) return [p.expr];
    prefix += p.text;
    // The host is complete; what follows is a port, path or query.
    if (/^(\w+:)?\/\/[^/?#:]+[/?#:]/.test(prefix)) return [];
  }
  return [];
}

/** Membership test on the value dominates it: `if (!ALLOWED.has(host)) return fallback;`. */
function allowlisted(ctx: AnalysisContext, node: ts.Node, names: ReadonlySet<string>): boolean {
  return ctx.flow.guards(node).some((g) => {
    const text = g.condition.getText();
    const arg = /\.(?:has|includes)\(\s*([\w$]+)/.exec(text)?.[1];
    return !!arg && names.has(arg) && g.whenTrue !== text.trim().startsWith('!') && !new RegExp(`(^|[^.\\w$])${arg.replace(/\$/g, '\\$')}\\.(has|includes)\\(`).test(text);
  });
}

export const ngb150 = defineRule({
  meta: {
    id: 'NGB150',
    name: 'Untrusted reverse-proxy target',
    category: 'ssr',
    defaultSeverity: 'high',
    cwe: ['CWE-918', 'CWE-441'],
    docs: {
      description:
        'Reports reverse proxies in SSR servers and BFFs whose destination host is taken from the request: `target` and `router` of `http-proxy-middleware`, `target` / `forward` of `http-proxy`, the host of `express-http-proxy` and `getUpstream` of `@fastify/http-proxy`. NGB076 covers ordinary HTTP client calls.',
      rationale:
        'A proxy relays method, headers and body in both directions. If a query parameter or header selects its target, clients can reach every host the server can reach — internal APIs, cloud metadata endpoints — and read the response. Cookies and authorization headers of other users are forwarded to an attacker-chosen host as well when they follow a prepared link.',
      patterns: [
        '`createProxyMiddleware({ target: req.query.target })` and `router: (req) => req.headers["x-target"]` (inline, named or method functions; string or `{ host }` results)',
        '`proxy.web(req, res, { target: req.query.url })`, `proxy.ws(…)`, `httpProxy.createProxyServer({ target })`, `expressHttpProxy((req) => req.query.host)`, `getUpstream(req)`',
        'Request query, params, body, cookies, URL and headers; also inside a host name (`http://${req.query.region}.internal/`)',
        'Not reported: lookups in a table (`TARGETS[req.query.region]`), targets with a fixed host, and values checked against an allowlist (`ALLOWED.has(host)`, host or origin comparison)',
      ],
      limitations: [
        'Targets changed in `pathRewrite` or in `proxyReq` event handlers are not analyzed.',
        '`reply.from()` (`@fastify/reply-from`) and hand-written proxies are covered only by the HTTP client rule NGB076 where applicable.',
      ],
      falsePositives: [
        'Values validated by a project function are reported with low confidence.',
      ],
      remediation:
        'Configure the possible targets on the server and let the request select one by key: `router: (req) => TARGETS[req.params.region] ?? DEFAULT_TARGET`. If hosts must be dynamic, compare the parsed `hostname` with an allowlist and remove credentials from the forwarded request.',
      example: {
        unsafe: "app.use('/proxy', createProxyMiddleware({ target: 'https://api.example.com', router: (req) => req.headers['x-target'] as string }));",
        safe: "const TARGETS: Record<string, string> = { eu: 'https://eu.api.example.com', us: 'https://us.api.example.com' };\napp.use('/proxy', createProxyMiddleware({ target: TARGETS.eu, router: (req) => TARGETS[req.headers['x-region'] as string] ?? TARGETS.eu }));",
      },
      references: [
        { title: 'OWASP — Server-Side Request Forgery Prevention Cheat Sheet', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html' },
        { title: 'http-proxy-middleware — router option', url: 'https://github.com/chimurai/http-proxy-middleware/blob/master/recipes/router.md' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    for (const call of [...ctx.index.calls, ...ctx.index.newExpressions]) {
      const proxy = proxyTargets(ctx, call);
      if (!proxy) continue;
      for (const target of proxy.targets) {
        for (const part of hostPart(ctx, target.value)) {
          const read = requestValue(ctx, part, target.request);
          const tv = read ? undefined : taintedFlow(ctx, part, { context: 'url', skip: (f) => !SERVER_SOURCE.test(f.source.description) });
          if (!read && !tv) continue;
          const names = new Set([...valueNames(ctx, target.value, []), ...valueNames(ctx, part, tv?.result.names ?? [])]);
          const v = urlValidation(ctx, target.value, names);
          if (v.host === 'strong' || allowlisted(ctx, target.value, names)) continue;
          const message = `Request data (${read ? read.getText().slice(0, 60) : tv!.flow.source.description}) chooses the host that ${proxy.api} forwards to (${target.option}); clients can reach internal services through the proxy (SSRF).`;
          const evidence = v.evidence.length ? [`validation seen: ${v.evidence.join('; ')}`] : [];
          const f = read
            ? requestFinding(ctx, target.value, read, `${proxy.api} ${target.option}`, message, 'high', undefined, evidence)
            : flowFinding(ctx, target.value, tv!, `${proxy.api} ${target.option}`, message, { evidence });
          if (v.host) f.confidence = 'low';
          findings.push(f);
          break;
        }
      }
    }
    return findings;
  },
});
