import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type RuleFinding, type Severity } from '@ngbastion/plugin-api';
import { memberName, receiverOf, relative, strip } from '../shared/common.js';
import { importOf } from '../shared/browser-code.js';
import { dockerfiles } from '../shared/dockerfile.js';
import { readJson, textLocation } from '../shared/files.js';
import { objectLiteral, objectProp } from '../shared/http.js';
import { jsonGet, jsonLocation, jsonProps, parseJsonFile } from '../shared/json-ast.js';
import { configFiles, rcEntries } from '../shared/workflows.js';

const ENGINES = ['AngularNodeAppEngine', 'AngularAppEngine', 'CommonEngine'];
const HOSTS_ENV = 'NG_ALLOWED_HOSTS';
/** `*` and `*:port` allow every host name (`*.example.com` does not). */
const allowsAll = (host: string) => /^\*(:.*)?$/.test(host.trim());
const DEV_CONFIGURATION = /^(dev|development|local|test|e2e)$/i;

/** String elements of an array literal, following `const` variables and the fallback of `??` / `||`. */
function elements(ctx: AnalysisContext, e: ts.Expression, depth = 0): ts.Expression[] {
  const t = ctx.ts;
  const x = strip(ctx, e);
  if (t.isArrayLiteralExpression(x)) return [...x.elements];
  if (t.isBinaryExpression(x) && [t.SyntaxKind.QuestionQuestionToken, t.SyntaxKind.BarBarToken].includes(x.operatorToken.kind)) return [...elements(ctx, x.left, depth), ...elements(ctx, x.right, depth)];
  if (t.isIdentifier(x) && depth < 3) {
    const d = ctx.symbols.declarationOf(x);
    if (d && t.isVariableDeclaration(d) && d.initializer) return elements(ctx, d.initializer, depth + 1);
  }
  return [];
}

export const ngb126 = defineRule({
  meta: {
    id: 'NGB126',
    name: 'Angular SSR host allowlist disabled',
    category: 'ssr',
    defaultSeverity: 'high',
    cwe: ['CWE-918', 'CWE-644'],
    docs: {
      description:
        "Reports Angular SSR configuration that switches off the host allowlist: `'*'` in `security.allowedHosts` of the application build, in the `allowedHosts` option of the server engine, or in the `NG_ALLOWED_HOSTS` environment variable. `trustProxyHeaders: true`, which trusts every `Forwarded` / `X-Forwarded-*` header, is reported with low severity.",
      rationale:
        'Angular builds the URL of a server-side request from the `Host` header and, if trusted, the `X-Forwarded-*` headers. The application sees it as its own origin, and relative `HttpClient` requests are sent to it. Without the allowlist a client can choose that origin, so the server sends requests, including forwarded headers, to an internal or attacker-controlled host (GHSA-x288-3778-4hhx), and cached pages can contain foreign links.',
      patterns: [
        '`angular.json` → `architect|targets.build.options.security.allowedHosts` containing `"*"` or `"*:port"`, also in `configurations` (development and test configurations are ignored)',
        "`new AngularNodeAppEngine({ allowedHosts: ['*'] })`, `AngularAppEngine`, `CommonEngine` from `@angular/ssr` / `@angular/ssr/node`, including a fallback such as `hosts ?? ['*']`",
        "`NG_ALLOWED_HOSTS=*` in `.env*` files, `Dockerfile` `ENV` / `ARG`, `package.json` scripts, and `process.env['NG_ALLOWED_HOSTS'] = '*'`",
        '`trustProxyHeaders: true` on `AngularNodeAppEngine` / `AngularAppEngine` (low)',
        'Wildcard subdomains such as `*.example.com` are a valid allowlist and not reported',
      ],
      limitations: [
        'Environment variables set by the hosting platform or in CI are not visible.',
        'Angular versions whose SSR engine has no host allowlist are not reported; update them to a supported version.',
        'The development server option of the same name is covered by NGB096.',
      ],
      falsePositives: [
        'A load balancer or reverse proxy that validates `Host` and `X-Forwarded-Host` before the request reaches Node.js. Document an exception that names it.',
      ],
      remediation:
        "List the public host names (`allowedHosts: ['www.example.com']`, `*.example.com` for subdomains). Behind a proxy, trust only the headers that it overwrites, for example `trustProxyHeaders: ['x-forwarded-host', 'x-forwarded-proto']`.",
      example: {
        unsafe: `const angularApp = new AngularNodeAppEngine({ allowedHosts: ['*'] });`,
        safe: `const angularApp = new AngularNodeAppEngine({ allowedHosts: ['www.example.com'] });`,
      },
      references: [
        { title: 'Angular — Preventing server-side request forgery (SSRF)', url: 'https://angular.dev/best-practices/security#preventing-server-side-request-forgery-ssrf' },
        { title: 'GHSA-x288-3778-4hhx — Angular SSR SSRF via Host headers', url: 'https://github.com/advisories/GHSA-x288-3778-4hhx' },
      ],
    },
  },
  wholeProgram: true,
  analyze(ctx) {
    const t = ctx.ts;
    const findings: RuleFinding[] = [];
    const allHosts = (at: Pick<RuleFinding, 'node' | 'location'>, where: string) => add(at, `${where} allows every host name, so clients choose the origin that server-side requests are sent to.`, 'high', `${where}: *`);
    const add = (at: Pick<RuleFinding, 'node' | 'location'>, message: string, severity: Severity, evidence: string) => findings.push({ ...at, message, confidence: 'high', severity, evidenceKind: 'pattern', evidence: [evidence] });

    for (const file of configFiles(ctx, '**/angular.json')) {
      const json = parseJsonFile(ctx, file);
      if (!json) continue;
      for (const project of jsonProps(ctx, jsonGet(ctx, json.root, 'projects'))) {
        const build = jsonGet(ctx, project.value, 'architect', 'build') ?? jsonGet(ctx, project.value, 'targets', 'build');
        const blocks = [jsonGet(ctx, build, 'options'), ...jsonProps(ctx, jsonGet(ctx, build, 'configurations')).filter((c) => !DEV_CONFIGURATION.test(c.key)).map((c) => c.value)];
        for (const b of blocks) {
          const hosts = jsonGet(ctx, b, 'security', 'allowedHosts');
          const all = hosts && t.isArrayLiteralExpression(hosts) ? hosts.elements.find((e) => t.isStringLiteral(e) && allowsAll(e.text)) : undefined;
          if (all) allHosts({ location: jsonLocation(json, all) }, `${relative(ctx, file)} (${project.key}): security.allowedHosts`);
        }
      }
    }

    for (const n of ctx.index.newExpressions) {
      const origin = importOf(ctx, n.expression);
      if (!origin || !/^@angular\/ssr(\/node)?$/.test(origin.module) || !ENGINES.includes(origin.name)) continue;
      const options = objectLiteral(ctx, n.arguments?.[0]);
      const hosts = objectProp(ctx, options, 'allowedHosts');
      const all = hosts && elements(ctx, hosts).find((e) => allowsAll(ctx.symbols.constantString(e) ?? ''));
      if (all) allHosts({ node: all }, `${origin.name} allowedHosts`);
      const trust = objectProp(ctx, options, 'trustProxyHeaders');
      if (trust && origin.name !== 'CommonEngine' && strip(ctx, trust).kind === t.SyntaxKind.TrueKeyword) {
        add({ node: trust.parent }, `${origin.name} trusts every Forwarded and X-Forwarded-* header; headers that your proxy does not overwrite can be set by the client. List the trusted headers instead.`, 'low', 'trustProxyHeaders: true');
      }
    }

    for (const a of ctx.index.assignments) {
      const env = receiverOf(ctx, a.left);
      if (memberName(ctx, a.left) === HOSTS_ENV && env && memberName(ctx, env) === 'env' && (ctx.symbols.constantString(a.right) ?? '').split(',').some(allowsAll)) allHosts({ node: a }, `process.env.${HOSTS_ENV}`);
    }
    for (const file of configFiles(ctx, '**/.env*')) {
      const text = ctx.readFile(file);
      for (const e of text ? rcEntries(text) : []) {
        if (e.key === HOSTS_ENV && e.value.split(',').some(allowsAll)) allHosts({ location: textLocation(file, text!, e.index, e.length) }, `${relative(ctx, file)}: ${HOSTS_ENV}`);
      }
    }
    for (const d of dockerfiles(ctx)) {
      for (const v of d.variables) if (v.name === HOSTS_ENV && v.value?.split(',').some(allowsAll)) allHosts({ location: v.location }, `${d.rel}: ${HOSTS_ENV}`);
    }
    for (const file of configFiles(ctx, '**/package.json')) {
      const parsed = readJson(ctx, file);
      const scripts = (parsed?.json as { scripts?: Record<string, unknown> } | undefined)?.scripts;
      for (const [name, cmd] of Object.entries(scripts && typeof scripts === 'object' ? scripts : {})) {
        const value = typeof cmd === 'string' ? /\bNG_ALLOWED_HOSTS=(['"]?)([^\s'"]*)\1/.exec(cmd)?.[2] : undefined;
        if (value?.split(',').some(allowsAll)) allHosts({ location: textLocation(file, parsed!.text, parsed!.text.indexOf(JSON.stringify(name)), name.length + 2) }, `script "${name}": ${HOSTS_ENV}`);
      }
    }
    return findings;
  },
});
