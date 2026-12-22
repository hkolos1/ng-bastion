import type * as ts from 'typescript';
import { defineRule, lowerConfidence, type AnalysisContext, type RuleFinding, type Severity } from '@ngbastion/plugin-api';
import { codeFiles, constantPrefix, is, strip } from '../shared/common.js';
import { importOf } from '../shared/browser-code.js';
import { objectLiteral, objectProp, requestCalls } from '../shared/http.js';
import { flowFinding, REQUEST_KINDS, taintedFlow } from '../shared/server-flow.js';
import { isServerFile } from '../shared/server.js';

const GQL_MODULES = ['graphql-tag', '@apollo/client', '@apollo/client/core', 'apollo-angular', 'graphql-request', '@urql/core'];
/** JSON string literals are valid GraphQL string literals, so `JSON.stringify(value)` is a correct escape. */
const ESCAPE = /JSON\.stringify|escape|quote|sanitiz/i;
const OPERATION = /^\s*(query|mutation|subscription|fragment)\b/;

interface Sink { node: ts.Node; values: ts.Expression[]; what: string }

const isGql = (o: { module: string; name: string } | undefined) => !!o && GQL_MODULES.includes(o.module) && (o.name === 'gql' || (o.module === 'graphql-tag' && o.name === 'default'));

function sinks(ctx: AnalysisContext): Sink[] {
  const t = ctx.ts;
  const out: Sink[] = [];
  for (const sf of codeFiles(ctx)) {
    if (!/\bgraphql|apollo|urql/i.test(sf.text)) continue;
    const visit = (n: ts.Node): void => {
      if (t.isTaggedTemplateExpression(n) && t.isTemplateExpression(n.template) && isGql(importOf(ctx, n.tag))) {
        out.push({ node: n, values: n.template.templateSpans.map((s) => s.expression), what: 'gql`…` document' });
      }
      t.forEachChild(n, visit);
    };
    visit(sf);
  }
  for (const call of ctx.index.calls) {
    const [a, b] = call.arguments;
    if (!a) continue;
    const o = importOf(ctx, call.expression);
    if (isGql(o)) out.push({ node: call, values: [a], what: 'gql() document' });
    else if (o?.module === 'graphql' && o.name === 'parse') out.push({ node: call, values: [a], what: 'graphql parse() document' });
    else if (o?.module === 'graphql-request' && ['request', 'rawRequest'].includes(o.name) && b) out.push({ node: call, values: [b], what: `graphql-request ${o.name}() document` });
    else {
      const info = ctx.symbols.callee(call);
      if (info && ['request', 'rawRequest'].includes(info.name) && is(info.receiver, 'graphql-request', 'GraphQLClient')) out.push({ node: call, values: [a], what: `GraphQLClient.${info.name}() document` });
    }
  }
  for (const r of requestCalls(ctx)) {
    let body = r.body && strip(ctx, r.body);
    if (body && t.isCallExpression(body) && body.expression.getText() === 'JSON.stringify' && body.arguments[0]) body = body.arguments[0];
    const query = objectProp(ctx, objectLiteral(ctx, body), 'query');
    if (!query) continue;
    const text = constantPrefix(ctx, query) ?? '';
    if (OPERATION.test(text) || (/^\s*\{/.test(text) && /graphql|\/gql\b/i.test(r.url.getText()))) out.push({ node: r.node, values: [query], what: `GraphQL query sent with ${r.api}` });
  }
  return out;
}

export const ngb124 = defineRule({
  meta: {
    id: 'NGB124',
    name: 'GraphQL document built from untrusted input',
    category: 'navigation-auth',
    defaultSeverity: 'medium',
    cwe: ['CWE-943', 'CWE-74'],
    docs: {
      description:
        'Traces URL and route parameters, postMessage data, form input and server request data into the text of a GraphQL document: `gql` tagged templates and calls, `parse()` from `graphql`, `graphql-request` calls, and `{ query: … }` request bodies. Values passed as GraphQL variables are safe and not reported.',
      rationale:
        'A value inserted into the document can close the string or argument it was placed in and add fields, aliases or whole operations. A prepared link then makes the victim\'s browser send a query or mutation of the attacker\'s choice with the victim\'s session. In server-side code the injected fields run with the credentials of the server and can expose data the user may not see.',
      patterns: [
        'gql`… ${value} …` and `gql(text)` from `graphql-tag`, `@apollo/client`, `apollo-angular`, `graphql-request`, `@urql/core` (matched by import)',
        '`parse(text)` from `graphql`; `request(url, text)`, `rawRequest(…)` and `GraphQLClient.request(text)` from `graphql-request`',
        "`HttpClient.post(url, { query: text })` and `fetch(url, { body: JSON.stringify({ query: text }) })` when the text starts with `query` / `mutation` / `subscription` / `fragment`, or with `{` and the URL names GraphQL",
        'Severity: high in server code, medium for values another party controls (URL, message), low for text the user types into their own page',
        'Accepted as safe: GraphQL variables, `JSON.stringify(value)` inside the document, numeric conversion, escaping helpers, and a surrounding allowlist or equality check',
      ],
      limitations: [
        'Documents assembled by custom query builders or in other packages are followed only as far as the data-flow engine models them.',
        'Values from HTTP responses or browser storage are not treated as untrusted here.',
      ],
      falsePositives: [
        'Servers that accept only persisted (allowlisted) documents reject an injected query.',
        'Validation in a separate function that returns a boolean is recognized only as a condition around the call.',
      ],
      remediation:
        'Keep the document constant and pass values as variables: `query Order($id: ID!) { order(id: $id) { total } }` with `variables: { id }`. Choose dynamic fields or sort orders from a fixed list. Consider persisted queries on the server.',
      example: {
        unsafe: "const id = this.route.snapshot.queryParamMap.get('id');\nthis.apollo.query({ query: gql(`query { order(id: \"${id}\") { total } }`) });",
        safe: `const ORDER = gql\`query Order($id: ID!) { order(id: $id) { total } }\`;
this.apollo.query({ query: ORDER, variables: { id } });`,
      },
      references: [
        { title: 'OWASP — GraphQL Cheat Sheet', url: 'https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html' },
        { title: 'GraphQL — Variables', url: 'https://graphql.org/learn/queries/' },
      ],
    },
  },
  wholeProgram: true,
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    for (const s of sinks(ctx)) {
      const checked = ctx.flow.guards(s.node).some((g) => /\b(includes|has|test)\(|[!=]==\s*['"]/.test(g.condition.getText()));
      if (checked) continue;
      for (const v of s.values) {
        const tv = taintedFlow(ctx, v, { kinds: [...REQUEST_KINDS, 'window-name', 'referrer'], sanitizers: ESCAPE });
        if (!tv) continue;
        const self = tv.flow.source.kind === 'user-input';
        const severity: Severity = isServerFile(ctx, s.node.getSourceFile()) ? 'high' : self ? 'low' : 'medium';
        const f = flowFinding(ctx, s.node, tv, s.what, `${s.what} contains text from ${tv.flow.source.description}; the value can add fields or operations to the query. Pass it as a GraphQL variable.`, { severity });
        findings.push(severity === 'low' ? { ...f, confidence: lowerConfidence(f.confidence) } : f);
        break;
      }
    }
    return findings;
  },
});
