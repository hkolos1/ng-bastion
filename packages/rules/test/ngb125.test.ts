import { describe, expect, it } from 'vitest';
import { exponentialBacktracking } from '../src/shared/regex-backtracking.js';
import { findings, NG, one } from './helpers.js';

const cmp = (body: string, fields = '') => `${NG}
@Component({ selector: 'x', template: '<input [(ngModel)]="typed">' })
export class X {
  private route = inject(ActivatedRoute);
  typed = '';
  ${fields}
  run() {
    const q = this.route.snapshot.queryParamMap.get('q') ?? '';
    ${body}
  }
}`;

describe('exponentialBacktracking()', () => {
  const attack = (re: RegExp) => exponentialBacktracking(re.source, re.flags);

  it('proves ambiguity with a pump and a failing character', () => {
    expect(attack(/^(a+)+$/)).toEqual({ pump: 'a', fail: '0' });
    for (const re of [/^(\w+\s?)*$/, /(\w|\d)+$/, /^([a-z0-9]+[._-]?)+@x\.com$/, /(x+x+)+y/, /(.*a)*b/, /^(?:foo|(a+)+)$/, /^(?<n>(?:\d+)*)z/, /^(a|aa)+$/]) expect(attack(re), String(re)).toBeDefined();
  });

  it('the attack string really multiplies the work of the engine', () => {
    const { pump, fail } = attack(/^(\w+\s?)*$/)!;
    const time = (n: number) => {
      const start = performance.now();
      /^(\w+\s?)*$/.test(pump.repeat(n) + fail);
      return performance.now() - start;
    };
    time(10);
    expect(time(22)).toBeGreaterThan(time(14) * 4);
  });

  it('stays silent for unambiguous, always-matching and unsupported patterns', () => {
    for (const re of [/^(\w+\s)*$/, /^\w+(?:\s\w+)*$/, /^(a+)+/, /(a+)+.*/, /(a+)+a/, /^([\s\S]+)+$/, /^(a|b)+$/, /(a+){1,3}$/, /^(?:\d+\.)*\d+$/, /^\s+|\s+$/g, /(?=(a+)+$)/, /^(a+)+\1$/, /^(?:(?:y?)*z)+$/]) expect(attack(re), String(re)).toBeUndefined();
  });
});

describe('NGB125 catastrophic regular expression on untrusted input', () => {
  it('reports literals, fields and constant RegExp objects applied to URL values', async () => {
    const res = await one('NGB125', cmp(`q.match(/^(a+)+$/); this.re.test(q); q.replace(new RegExp('(\\\\w|\\\\d)+$'), '');`, String.raw`private readonly re = /^(\w+\s?)*$/;`));
    expect(res).toHaveLength(3);
    expect(res.every((f) => f.severity === 'medium' && f.evidenceKind === 'dataflow' && f.confidence !== 'low')).toBe(true);
    expect(res[0]!.evidence!.join()).toMatch(/attack string: "a"/);
  });

  it('raises severity in server code and lowers it for typed input (cross-file pattern)', async () => {
    const res = await findings('NGB125', {
      'src/server.ts': `import type { Request, Response } from 'express';\nimport { NAME } from './patterns';\nexport const h = (req: Request, res: Response) => res.json(NAME.test(String(req.query['name'])));`,
      'src/patterns.ts': String.raw`export const NAME = /^(\w+\s?)*$/;`,
      'src/app/x.ts': cmp('return /^(a+)+$/.test(this.typed);'),
    });
    expect(res.map((f) => [f.location.file, f.severity]).sort()).toEqual([['src/app/x.ts', 'low'], ['src/server.ts', 'high']]);
  });

  it('safe: linear pattern, constant text', async () => {
    expect(await one('NGB125', cmp(String.raw`return /^\w+(?:\s\w+)*$/.test(q) || /^(a+)+$/.test('aaaa');`))).toEqual([]);
  });

  it('false-positive regression: test() and match() of other types', async () => {
    expect(await one('NGB125', cmp(`const runner = { test: (s: string) => s, match: (r: RegExp) => r }; runner.test(q); runner.match(/^(a+)+$/);`))).toEqual([]);
  });
});
