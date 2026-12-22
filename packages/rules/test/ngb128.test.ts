import { describe, expect, it } from 'vitest';
import { findings } from './helpers.js';

const MAIN = { 'src/main.ts': 'export {};' };
const docker = (text: string, name = 'Dockerfile') => findings('NGB128', { ...MAIN, [name]: text });
const brief = (r: Awaited<ReturnType<typeof findings>>) => r.map((f) => [f.location.line, f.severity, f.confidence]).sort((a, b) => Number(a[0]) - Number(b[0]));
const GITHUB = ['ghp', 'A1b2C3d4'.repeat(4)].join('_');

describe('NGB128 secret in Docker build arguments or environment', () => {
  it('reports literals, copied build arguments and secret build arguments', async () => {
    const res = await docker(`FROM node:24
ENV DB_PASSWORD=hunter2hunter2 \\
    # comment inside a continuation
    NODE_ENV=production
ENV SESSION_SECRET keep it quiet
ARG NPM_TOKEN
ENV NPM_TOKEN=$NPM_TOKEN
ARG apiToken
ENV GH=${GITHUB}
`);
    expect(brief(res)).toEqual([[2, 'high', 'medium'], [5, 'high', 'medium'], [7, 'high', 'medium'], [8, 'medium', 'medium'], [9, 'high', 'high']]);
    expect(JSON.stringify(res)).not.toMatch(/hunter2|quiet|ghp_A1/);
  });

  it('lowers severity for earlier build stages', async () => {
    const res = await docker('FROM node:24 AS build\nARG NPM_TOKEN\nRUN npm ci\nFROM nginx:1\nCOPY --from=build /app /usr/share/nginx/html\n', 'deploy/web.Dockerfile');
    expect(brief(res)).toEqual([[2, 'low', 'medium']]);
  });

  it('reports workflow secrets passed as build arguments', async () => {
    const res = await findings('NGB128', {
      ...MAIN,
      '.github/workflows/image.yml': `on: push
jobs:
  image:
    runs-on: ubuntu-latest
    steps:
      - uses: docker/build-push-action@v6
        with:
          build-args: |
            NODE_ENV=production
            NPM_TOKEN=\${{ secrets.NPM_TOKEN }}
      - run: docker build --build-arg NPM_TOKEN=\${{ secrets.NPM_TOKEN }} .
`,
    });
    expect(brief(res)).toEqual([[10, 'high', 'high'], [11, 'high', 'high']]);
  });

  it('safe: secret mounts, build secrets, empty values', async () => {
    expect(await findings('NGB128', {
      ...MAIN,
      Dockerfile: 'FROM node:24\nENV API_TOKEN=""\n# ARG NPM_TOKEN\nRUN --mount=type=secret,id=npm_token,env=NPM_TOKEN npm ci\n',
      '.github/workflows/image.yml': 'on: push\njobs:\n  i:\n    runs-on: x\n    steps:\n      - uses: docker/build-push-action@v6\n        with:\n          secrets: |\n            npm_token=${{ secrets.NPM_TOKEN }}\n          build-args: |\n            SHA=${{ github.sha }}\n      - run: echo "${{ secrets.X }}" | docker login --password-stdin && docker build --build-arg A=1 .\n',
    })).toEqual([]);
  });

  it('false-positive regression: public names, references, heredocs, other files', async () => {
    expect(await docker(`FROM node:24
ARG STRIPE_PUBLISHABLE_KEY=abcdefgh12345678
ENV TOKEN_URL=https://login.example/token DB_PASSWORD_FILE=/run/secrets/db SECRET_ID=payments-prod
ENV API_TOKEN=changeme TOKENIZER=fast-tokenizer
RUN <<EOF
ENV DB_PASSWORD=hunter2hunter2
EOF
`)).toEqual([]);
    expect(await docker('ENV DB_PASSWORD=hunter2hunter2', 'docs/Dockerfile.md')).toEqual([]);
  });
});
