import { describe, expect, it } from 'vitest';
import { findings, NG, one } from './helpers.js';

const cmp = (body: string, imports = '') => `${NG}${imports}
@Component({ selector: 'x', template: '' })
export class X {
  private route = inject(ActivatedRoute);
  private http = inject(HttpClient);
  run() {
    const id = this.route.snapshot.queryParamMap.get('id') ?? '';
    ${body}
  }
}`;

describe('NGB124 GraphQL document built from untrusted input', () => {
  it('reports gql templates, gql() and query bodies with URL values', async () => {
    const res = await one('NGB124', cmp(`const a = gql\`query { order(id: "\${id}") { total } }\`;
    const b = gql('query { order(id: "' + id + '") { total } }');
    this.http.post('/api', { query: \`mutation { pay(id: "\${id}") { ok } }\` });
    fetch('/graphql', { method: 'POST', body: JSON.stringify({ query: \`{ me(id: "\${id}") { name } }\` }) });
    return [a, b];`, `import { gql } from 'apollo-angular';`));
    expect(res).toHaveLength(4);
    expect(res.every((f) => f.severity === 'medium' && f.evidenceKind === 'dataflow' && f.confidence !== 'low')).toBe(true);
    expect(res[0]!.trace!.length).toBeGreaterThan(1);
  });

  it('reports server code with high severity, across files', async () => {
    const res = await findings('NGB124', {
      'src/server/orders.ts': `import { GraphQLClient } from 'graphql-request';
import { orderQuery } from './queries';
import type { Request } from 'express';
const client = new GraphQLClient('https://api.internal/graphql');
export const h = (req: Request) => client.request(orderQuery(String(req.query['id'])));`,
      'src/server/queries.ts': 'export const orderQuery = (id: string) => `query { order(id: "${id}") { total } }`;',
    });
    expect(res).toHaveLength(1);
    expect(res[0]!.severity).toBe('high');
  });

  it('safe: variables, JSON.stringify, numeric conversion, allowlist', async () => {
    expect(await one('NGB124', cmp(`const doc = gql\`query Order($id: ID!) { order(id: $id) { total } }\`;
    this.http.post('/graphql', { query: 'query Order($id: ID!) { order(id: $id) { total } }', variables: { id } });
    const n = gql\`query { order(id: \${Number(id)}) { total } }\`;
    const j = gql\`query { order(id: \${JSON.stringify(id)}) { total } }\`;
    if (['total', 'date'].includes(id)) return gql\`query { orders(sort: \${id}) { total } }\`;
    return [doc, n, j];`, `import { gql } from '@apollo/client';`))).toEqual([]);
  });

  it('false-positive regression: fragments, look-alike gql tag, REST search bodies', async () => {
    expect(await one('NGB124', cmp(`const FIELDS = gql\`fragment F on Order { total }\`;
    const doc = gql\`query { order { ...F } } \${FIELDS}\`;
    this.http.post('/search', { query: id });
    this.http.post('/search', { query: \`name:\${id}\` });
    return [doc, html\`query { \${id} }\`];`, `import gql from 'graphql-tag';\nconst html = (s: TemplateStringsArray, ...v: string[]) => s.join(v[0]);`))).toEqual([]);
    expect(await one('NGB124', cmp('return gql`graphql query { a(id: "${id}") }`;', 'const gql = (s: TemplateStringsArray, ...v: string[]) => s.join(v[0]);'))).toEqual([]);
  });
});
