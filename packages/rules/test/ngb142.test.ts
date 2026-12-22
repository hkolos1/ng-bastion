import { describe, expect, it } from 'vitest';
import { findings } from './helpers.js';

const EXPRESS = `import type { Request, Response } from 'express';\n`;
const pkg = (version: string) => JSON.stringify({ dependencies: { 'js-yaml': version } });

describe('NGB142 unsafe deserialization', () => {
  it('critical: request data reaches deserializers that evaluate functions', async () => {
    const res = await findings('NGB142', {
      'src/server.ts': `${EXPRESS}import serialize from 'node-serialize';
import * as Cryo from 'cryo';
import { deserialize } from 'serialize-to-js';
const funcster = require('funcster');
export function h(req: Request, res: Response) {
  const raw = Buffer.from(req.cookies.profile, 'base64').toString();
  serialize.unserialize(raw);
  Cryo.parse(req.body.state);
  deserialize(req.get('x-state')!);
  funcster.deepDeserialize(JSON.parse(req.body));
}`,
    });
    expect(res.map((r) => [r.location.line, r.severity, r.confidence])).toEqual([[8, 'critical', 'high'], [9, 'critical', 'high'], [10, 'critical', 'high'], [11, 'critical', 'high']]);
  });

  it('medium when the origin is unknown, traced across files when it is visible', async () => {
    const store = `import { unserialize } from 'node-serialize';\nexport const load = (text: string) => unserialize(text);`;
    const unknown = await findings('NGB142', { 'src/store.ts': store });
    expect(unknown.map((r) => [r.severity, r.confidence])).toEqual([['medium', 'medium']]);
    const traced = await findings('NGB142', { 'src/store.ts': store, 'src/server.ts': `${EXPRESS}import { load } from './store';\nexport const h = (req: Request, res: Response) => res.send(load(req.body.state));` });
    expect(traced.map((r) => r.severity)).toEqual(['critical']);
  });

  it('js-yaml: version 3 defaults and schemas with !!js/function', async () => {
    const v3 = await findings('NGB142', {
      'package.json': pkg('^3.14.1'),
      'src/server.ts': `${EXPRESS}import yaml from 'js-yaml';
export function h(req: Request, res: Response) {
  yaml.load(req.body);
  yaml.safeLoad(req.body);
  yaml.load(req.body, { schema: yaml.DEFAULT_SAFE_SCHEMA });
}`,
    });
    expect(v3.map((r) => [r.location.line, r.severity])).toEqual([[4, 'high']]);
    const v4 = await findings('NGB142', {
      'package.json': pkg('^4.1.0'),
      'src/server.ts': `${EXPRESS}import yaml from 'js-yaml';
import { all } from 'js-yaml-js-types';
const schema = yaml.DEFAULT_SCHEMA.extend(all);
export function h(req: Request, res: Response) {
  yaml.load(req.body);
  yaml.load(req.body, { schema: yaml.DEFAULT_SCHEMA });
  yaml.load(req.body, { schema });
}`,
    });
    expect(v4.map((r) => r.location.line)).toEqual([8]);
  });

  it('safe: JSON, constants, trusted YAML files', async () => {
    expect(await findings('NGB142', {
      'package.json': pkg('3.14.1'),
      'src/server.ts': `${EXPRESS}import yaml from 'js-yaml';
import { readFileSync } from 'node:fs';
import serialize from 'node-serialize';
export const config = yaml.load(readFileSync('config.yml', 'utf8'));
export const fixed = serialize.unserialize('{"a":1}');
export function h(req: Request, res: Response) { return JSON.parse(req.body); }`,
    })).toEqual([]);
  });

  it('false-positive regression: same method names on other libraries and local classes', async () => {
    expect(await findings('NGB142', {
      'src/server.ts': `${EXPRESS}import { deserialize } from 'bson';
class Codec { unserialize(x: string) { return x; } parse(x: string) { return x; } }
const serialize = new Codec();
export function h(req: Request, res: Response) {
  serialize.unserialize(req.body);
  serialize.parse(req.body);
  deserialize(req.body);
}`,
    })).toEqual([]);
  });
});
