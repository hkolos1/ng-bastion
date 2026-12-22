import path from 'node:path';
import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type RuleFinding } from '@ngbastion/plugin-api';
import { readJson } from '../shared/files.js';
import { objectLiteral, objectProp } from '../shared/http.js';
import { exportOf, initializerOf, untrustedInput, walk } from '../shared/packages.js';

/** Packages whose deserializer evaluates functions contained in the input. */
const EVALUATING: Record<string, string> = {
  'node-serialize': 'unserialize',
  funcster: 'deepDeserialize',
  cryo: 'parse',
  'serialize-to-js': 'deserialize',
};
const YAML_LOAD = ['load', 'loadAll'];

/** The project depends on js-yaml 3, whose `load()` / `DEFAULT_SCHEMA` include `!!js/function`. */
function usesYaml3(ctx: AnalysisContext): boolean {
  for (const dir of new Set([ctx.project.root, ctx.project.workspaceRoot])) {
    const json = readJson(ctx, path.join(dir, 'package.json'))?.json as { dependencies?: Record<string, string>; devDependencies?: Record<string, string> } | undefined;
    const range = json?.dependencies?.['js-yaml'] ?? json?.devDependencies?.['js-yaml'];
    if (range) return /^[\^~=v\s]*3(\.|$)/.test(range);
  }
  return false;
}

/** Why a js-yaml `load` call can construct functions, or undefined when its schema is safe. */
function yamlRisk(ctx: AnalysisContext, call: ts.CallExpression, fn: string, v3: () => boolean): string | undefined {
  const options = call.arguments.slice(1).map((a) => objectLiteral(ctx, a)).find(Boolean);
  const schema = objectProp(ctx, options, 'schema');
  if (!schema) return v3() ? `js-yaml 3 ${fn}() uses DEFAULT_FULL_SCHEMA by default` : undefined;
  let risk: string | undefined;
  walk(ctx, initializerOf(ctx, schema), (n) => {
    if (risk || !(ctx.ts.isIdentifier(n) || ctx.ts.isPropertyAccessExpression(n))) return;
    const x = exportOf(ctx, n);
    if (x?.module === 'js-yaml' && (x.name === 'DEFAULT_FULL_SCHEMA' || (x.name === 'DEFAULT_SCHEMA' && v3()))) risk = `schema ${x.name} includes !!js/function`;
    if (x?.module === 'js-yaml-js-types' && ['all', 'function'].includes(x.name)) risk = `schema extended with js-yaml-js-types '${x.name}'`;
  });
  return risk;
}

export const ngb142 = defineRule({
  meta: {
    id: 'NGB142',
    name: 'Unsafe deserialization',
    category: 'ssr',
    defaultSeverity: 'high',
    cwe: ['CWE-502'],
    docs: {
      description:
        'Reports deserializers that rebuild JavaScript functions from their input: `node-serialize` `unserialize()`, `funcster` `deepDeserialize()`, `cryo` `parse()`, `serialize-to-js` `deserialize()` and `js-yaml` `load()` with a schema that contains `!!js/function` (the default in js-yaml 3). Critical when a client request supplies the data to an evaluating deserializer.',
      rationale:
        'These functions call `eval` / `new Function` on strings found in the input. A cookie or body such as `{"x":"_$$ND_FUNC$$_function(){…}()"}` runs code on the server as soon as it is deserialized (CVE-2017-5941). `JSON.parse()` and the safe YAML schemas only create data.',
      patterns: [
        '`serialize.unserialize(x)` (`node-serialize`), `funcster.deepDeserialize(x)`, `Cryo.parse(x)`, `deserialize(x)` (`serialize-to-js` 1–2) — critical for request data, high for other traced untrusted sources, medium when the origin is unknown; constants are ignored',
        '`yaml.load(x)` / `loadAll(x)` from `js-yaml` when `package.json` depends on version 3, or with `DEFAULT_FULL_SCHEMA` or a schema extended with `js-yaml-js-types` — only when untrusted data reaches it',
        'Request data includes body, query, cookies, headers and uploads, also through `Buffer.from(…).toString()`',
      ],
      limitations: [
        'The js-yaml version is read from the `package.json` of the project or workspace root; aliased or transitive versions are not resolved.',
        'Class-instantiating formats (`php-serialize` with a scope, custom revivers) and `v8.deserialize()` are not analyzed.',
      ],
      falsePositives: [
        'Data that this server serialized and signed itself is reported with medium severity when the origin cannot be traced; a verified signature is not recognized.',
      ],
      remediation:
        'Exchange data as JSON and parse it with `JSON.parse()` plus schema validation. For YAML use js-yaml 4 `load()` or js-yaml 3 `safeLoad()`. Do not use packages that serialize functions for anything a client can influence.',
      example: {
        unsafe: "const profile = serialize.unserialize(Buffer.from(req.cookies.profile, 'base64').toString());",
        safe: "const profile = ProfileSchema.parse(JSON.parse(Buffer.from(req.cookies.profile, 'base64').toString()));",
      },
      references: [
        { title: 'OWASP — Deserialization Cheat Sheet', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html' },
        { title: 'CVE-2017-5941 — node-serialize code execution', url: 'https://nvd.nist.gov/vuln/detail/CVE-2017-5941' },
        { title: 'js-yaml 3 — load() and DEFAULT_FULL_SCHEMA', url: 'https://github.com/nodeca/js-yaml/blob/3.14.1/README.md' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    let v3: boolean | undefined;
    for (const call of ctx.index.calls) {
      const data = call.arguments[0];
      const target = data && exportOf(ctx, call.expression);
      if (!target) continue;
      if (target.module === 'js-yaml' && YAML_LOAD.includes(target.name)) {
        const risk = yamlRisk(ctx, call, target.name, () => (v3 ??= usesYaml3(ctx)));
        const input = risk && untrustedInput(ctx, data);
        if (input) findings.push(input.finding(call, `js-yaml ${target.name}()`, `Untrusted YAML (${input.description}) is loaded with a schema that can construct JavaScript functions; a crafted document can run code when the result is used.`, 'high', [risk]));
        continue;
      }
      if (!Object.hasOwn(EVALUATING, target.module) || EVALUATING[target.module] !== target.name) continue;
      const api = `${target.module} ${target.name}()`;
      const input = untrustedInput(ctx, data);
      if (input) {
        findings.push(input.finding(call, api, `Untrusted data (${input.description}) is passed to ${api}, which evaluates functions contained in its input (remote code execution).`, input.server ? 'critical' : 'high'));
        continue;
      }
      if (ctx.taint.trace(data).constant) continue;
      findings.push({
        node: call,
        message: `${api} evaluates functions contained in its input; anyone who can influence that input runs code on the server.`,
        confidence: 'medium',
        severity: 'medium',
        evidenceKind: 'pattern',
        evidence: [`deserializer ${api}`, 'origin of the data not resolved'],
      });
    }
    return findings;
  },
});
