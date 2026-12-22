import { describe, expect, it } from 'vitest';
import { findings } from './helpers.js';

const APP = `import express from 'express';
import helmet from 'helmet';
const app = express();
`;

describe('NGB148 security headers disabled', () => {
  it('reports disabled helmet protections with their severity', async () => {
    const res = await findings('NGB148', {
      'src/server.ts': `${APP}app.use(helmet({
  contentSecurityPolicy: false,
  frameguard: false,
  hsts: { maxAge: 0 },
  xContentTypeOptions: false,
}));`,
    });
    expect(res.map((r) => [r.location.line, r.severity, r.confidence])).toEqual([[5, 'medium', 'medium'], [6, 'medium', 'medium'], [7, 'low', 'medium'], [8, 'low', 'medium']]);
  });

  it('@fastify/helmet registration', async () => {
    expect(await findings('NGB148', {
      'src/server.ts': `import Fastify from 'fastify';\nimport helmet from '@fastify/helmet';\nconst app = Fastify();\napp.register(helmet, { contentSecurityPolicy: false });`,
    })).toHaveLength(1);
  });

  it('safe: defaults, configured policies, frame-ancestors from the default CSP, environment checks', async () => {
    expect(await findings('NGB148', {
      'src/server.ts': `${APP}const isDev = process.env['NODE_ENV'] !== 'production';
app.use(helmet());
app.use(helmet({ contentSecurityPolicy: { directives: { scriptSrc: ["'self'"] } }, frameguard: false }));
app.use(helmet({ contentSecurityPolicy: isDev ? false : undefined }));
if (isDev) app.use(helmet({ contentSecurityPolicy: false }));
app.use(helmet({ crossOriginEmbedderPolicy: false }));`,
    })).toEqual([]);
  });

  it('safe: the header is sent another way', async () => {
    const off = `${APP}app.use(helmet({ contentSecurityPolicy: false }));`;
    expect(await findings('NGB148', { 'src/server.ts': `${off}\napp.use((req, res, next) => { res.setHeader('Content-Security-Policy', "default-src 'self'"); next(); });` })).toEqual([]);
    expect(await findings('NGB148', { 'src/server.ts': `${off}\napp.use(helmet.contentSecurityPolicy({ directives: {} }));` })).toEqual([]);
    expect(await findings('NGB148', { 'src/server.ts': off, 'firebase.json': JSON.stringify({ hosting: { headers: [{ source: '**', headers: [{ key: 'Content-Security-Policy', value: "default-src 'self'" }] }] } }) })).toEqual([]);
    expect(await findings('NGB148', { 'src/server.ts': off })).toHaveLength(1);
  });

  it('false-positive regression: a local helmet function', async () => {
    expect(await findings('NGB148', { 'src/server.ts': `const helmet = (o: object) => o;\nexport const x = helmet({ contentSecurityPolicy: false });` })).toEqual([]);
  });
});
