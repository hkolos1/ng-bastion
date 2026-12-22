import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type RuleFinding, type Severity } from '@ngbastion/plugin-api';
import { memberName, receiverOf } from '../shared/common.js';
import { objectLiteral, objectProp } from '../shared/http.js';
import { environmentGuarded, exportOf, isFalse, isTrue, packageCall } from '../shared/packages.js';

const APOLLO = ['@apollo/server', 'apollo-server', 'apollo-server-express', 'apollo-server-core', 'apollo-server-fastify', 'apollo-server-koa', 'apollo-server-micro', 'apollo-server-lambda'];
const LANDING_PAGES = ['ApolloServerPluginLandingPageLocalDefault', 'ApolloServerPluginLandingPageGraphQLPlayground'];

const SETTINGS: { option: string; bad: boolean; severity: Severity; effect: string }[] = [
  { option: 'introspection', bad: true, severity: 'low', effect: 'anyone can download the complete schema, including fields the application does not use' },
  { option: 'playground', bad: true, severity: 'low', effect: 'a query console is served to every visitor' },
  { option: 'graphiql', bad: true, severity: 'low', effect: 'a query console is served to every visitor' },
  { option: 'includeStacktraceInErrorResponses', bad: true, severity: 'medium', effect: 'error responses reveal stack traces with file paths and library versions' },
  { option: 'csrfPrevention', bad: false, severity: 'medium', effect: 'other sites can send operations with the cookies of a logged-in user' },
];

/** Options of a GraphQL server: Apollo Server, express-graphql, GraphQL Yoga, NestJS `GraphQLModule.forRoot()`. */
function serverOptions(ctx: AnalysisContext, call: ts.CallExpression | ts.NewExpression): { api: string; options: ts.ObjectLiteralExpression } | undefined {
  const x = exportOf(ctx, call.expression);
  const module = ctx.ts.isCallExpression(call) && memberName(ctx, call.expression) === 'forRoot' ? exportOf(ctx, receiverOf(ctx, call.expression)!) : undefined;
  const api = x && APOLLO.includes(x.module) && x.name === 'ApolloServer' ? 'ApolloServer'
    : x?.module === 'express-graphql' && ['graphqlHTTP', 'default'].includes(x.name) ? 'graphqlHTTP()'
    : x?.module === 'graphql-yoga' && x.name === 'createYoga' ? 'createYoga()'
    : module?.module === '@nestjs/graphql' && module.name === 'GraphQLModule' ? 'GraphQLModule.forRoot()' : undefined;
  const options = api ? objectLiteral(ctx, call.arguments?.[0]) : undefined;
  return api && options ? { api, options } : undefined;
}

export const ngb149 = defineRule({
  meta: {
    id: 'NGB149',
    name: 'GraphQL server protections disabled',
    category: 'ssr',
    defaultSeverity: 'low',
    cwe: ['CWE-200', 'CWE-352', 'CWE-209'],
    docs: {
      description:
        'Reports GraphQL servers (Apollo Server, `express-graphql`, GraphQL Yoga, NestJS `GraphQLModule`) that enable development features for every environment: `introspection: true`, a GraphiQL / Playground console, `includeStacktraceInErrorResponses: true`, the local Apollo landing page — and `csrfPrevention: false`.',
      rationale:
        'Apollo Server switches introspection, the local landing page and stack traces off when `NODE_ENV` is `production`; a literal `true` overrides that. Introspection and consoles hand an attacker the list of admin mutations and internal types (hiding them is hardening, not access control, hence low severity). `csrfPrevention: false` is a direct weakness: it accepts operations as "simple" cross-site requests that carry cookies.',
      patterns: [
        '`new ApolloServer({ introspection: true })`, `graphqlHTTP({ graphiql: true })`, `createYoga({ graphiql: true })`, `GraphQLModule.forRoot({ playground: true })` — low',
        '`ApolloServerPluginLandingPageLocalDefault()` / `ApolloServerPluginLandingPageGraphQLPlayground()` without an environment check — low',
        '`includeStacktraceInErrorResponses: true` and `csrfPrevention: false` — medium',
        "Only literal values are reported: `introspection: process.env.NODE_ENV !== 'production'` and code inside an environment check are ignored",
      ],
      limitations: [
        'Defaults are not reported: GraphQL Yoga serves GraphiQL and Apollo Server 3 leaves `csrfPrevention` off unless configured.',
        'Query depth, complexity and batching limits are not analyzed; asynchronous module configuration (`forRootAsync`) is not evaluated.',
      ],
      falsePositives: [
        'Public APIs publish their schema on purpose.',
        '`csrfPrevention: false` is harmless for APIs that never authenticate with cookies or HTTP Basic.',
      ],
      remediation:
        "Remove the option to get the production defaults, or bind it to the environment (`introspection: process.env.NODE_ENV !== 'production'`). Keep `csrfPrevention` enabled and let clients send the `apollo-require-preflight` header. Enforce authorization in the resolvers regardless of schema visibility.",
      example: {
        unsafe: 'const server = new ApolloServer({ typeDefs, resolvers, introspection: true, csrfPrevention: false });',
        safe: 'const server = new ApolloServer({ typeDefs, resolvers }); // introspection off in production, CSRF prevention on',
      },
      references: [
        { title: 'Apollo Server — constructor options', url: 'https://www.apollographql.com/docs/apollo-server/api/apollo-server' },
        { title: 'Apollo Server — CSRF prevention', url: 'https://www.apollographql.com/docs/apollo-server/security/cors' },
        { title: 'OWASP — GraphQL Cheat Sheet', url: 'https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    for (const call of [...ctx.index.newExpressions, ...ctx.index.calls]) {
      const page = packageCall(ctx, call, ['@apollo/server/plugin/landingPage/default', ...APOLLO]);
      if (page && LANDING_PAGES.includes(page) && !environmentGuarded(ctx, call)) {
        findings.push({ node: call, message: `${page}() serves the development landing page in every environment, including production.`, confidence: 'medium', severity: 'low', evidenceKind: 'pattern', evidence: ['no environment check around the plugin'] });
        continue;
      }
      const server = serverOptions(ctx, call);
      if (!server || environmentGuarded(ctx, call)) continue;
      for (const s of SETTINGS) {
        const value = objectProp(ctx, server.options, s.option);
        if (!(s.bad ? isTrue(ctx, value) : isFalse(ctx, value))) continue;
        findings.push({
          node: value!.parent,
          message: `${server.api} sets ${s.option}: ${s.bad} for every environment; ${s.effect}.`,
          confidence: 'medium',
          severity: s.severity,
          evidenceKind: 'pattern',
          evidence: [`${s.option}: ${s.bad}`],
        });
      }
    }
    return findings;
  },
});
