import { describe, expect, it } from 'vitest';
import { findings } from './helpers.js';

const summary = (res: { location: { line: number }; severity: string; confidence: string }[]) => res.map((r) => [r.location.line, r.severity, r.confidence]).sort((a, b) => Number(a[0]) - Number(b[0]));

describe('NGB149 GraphQL server protections disabled', () => {
  it('Apollo Server options and landing page', async () => {
    const res = await findings('NGB149', {
      'src/server.ts': `import { ApolloServer } from '@apollo/server';
import { ApolloServerPluginLandingPageLocalDefault } from '@apollo/server/plugin/landingPage/default';
declare const typeDefs: string;
export const server = new ApolloServer({
  typeDefs,
  introspection: true,
  includeStacktraceInErrorResponses: true,
  csrfPrevention: false,
  plugins: [ApolloServerPluginLandingPageLocalDefault()],
});`,
    });
    expect(summary(res)).toEqual([[6, 'low', 'medium'], [7, 'medium', 'medium'], [8, 'medium', 'medium'], [9, 'low', 'medium']]);
  });

  it('express-graphql, GraphQL Yoga and NestJS', async () => {
    const res = await findings('NGB149', {
      'src/server.ts': `import { graphqlHTTP } from 'express-graphql';
import { createYoga } from 'graphql-yoga';
import { GraphQLModule } from '@nestjs/graphql';
declare const schema: object;
export const a = graphqlHTTP({ schema, graphiql: true });
export const b = createYoga({ schema, graphiql: true });
export const c = GraphQLModule.forRoot({ autoSchemaFile: true, playground: true });`,
    });
    expect(summary(res).map((r) => r[0])).toEqual([5, 6, 7]);
  });

  it('safe: defaults, environment-dependent values, environment checks', async () => {
    expect(await findings('NGB149', {
      'src/server.ts': `import { ApolloServer } from '@apollo/server';
import { ApolloServerPluginLandingPageLocalDefault, ApolloServerPluginLandingPageProductionDefault } from '@apollo/server/plugin/landingPage/default';
declare const typeDefs: string;
const isProd = process.env['NODE_ENV'] === 'production';
export const a = new ApolloServer({ typeDefs });
export const b = new ApolloServer({ typeDefs, introspection: !isProd, csrfPrevention: true });
export const c = new ApolloServer({ typeDefs, introspection: false, plugins: [isProd ? ApolloServerPluginLandingPageProductionDefault() : ApolloServerPluginLandingPageLocalDefault()] });`,
    })).toEqual([]);
  });

  it('false-positive regression: same option names elsewhere', async () => {
    expect(await findings('NGB149', {
      'src/server.ts': `import { ApolloClient } from '@apollo/client';
class ApolloServer { constructor(readonly o: object) {} }
export const a = new ApolloServer({ introspection: true });
export const b = new ApolloClient({ introspection: true } as never);`,
    })).toEqual([]);
  });
});
