import { describe, expect, it } from 'vitest';
import { findings, one } from './helpers.js';

const P = `import DOMPurify, { type Config } from 'dompurify';\n`;
const cfg = (o: string) => one('NGB102', `${P}export const f = (v: string) => DOMPurify.sanitize(v, ${o});`);

describe('NGB102 weakened DOMPurify configuration', () => {
  it('reports script elements, event handlers and srcdoc as high', async () => {
    const res = await cfg(`{ ADD_TAGS: ['script'], ADD_ATTR: ['target', 'onclick', 'srcdoc'] }`);
    expect(res).toHaveLength(3);
    expect(res.every((f) => f.severity === 'high' && f.confidence === 'high')).toBe(true);
  });

  it('grades embedding elements and flags', async () => {
    const res = await cfg(`{ ALLOWED_TAGS: ['b', 'IFRAME'], SAFE_FOR_XML: false, ALLOW_UNKNOWN_PROTOCOLS: true, SANITIZE_DOM: false }`);
    expect(res.map((f) => f.severity).sort()).toEqual(['low', 'low', 'medium', 'medium']);
  });

  it('evaluates ALLOWED_URI_REGEXP and ADD_URI_SAFE_ATTR', async () => {
    expect(await cfg(`{ ALLOWED_URI_REGEXP: /.*/ }`)).toHaveLength(1);
    expect(await cfg(`{ ALLOWED_URI_REGEXP: /^[a-z]+:/gi }`)).toHaveLength(1);
    expect(await cfg(`{ ADD_URI_SAFE_ATTR: ['href'] }`)).toHaveLength(1);
    // The documented default extended with one scheme.
    expect(await cfg(String.raw`{ ALLOWED_URI_REGEXP: /^(?:(?:(?:f|ht)tps?|sftp|mailto|tel|callto|sms|cid|xmpp|matrix):|[^a-z]|[a-z+.\-]+(?:[^a-z+.\-:]|$))/i }`)).toEqual([]);
  });

  it('reports allow-everything callbacks', async () => {
    expect((await cfg(`{ ADD_ATTR: () => true }`)).map((f) => f.severity)).toEqual(['high']);
  });

  it('follows shared configs (cross-file, spread), setConfig, instances and typed Config objects', async () => {
    const res = await findings('NGB102', {
      'src/app/base.ts': `export const EMBEDS = ['iframe'];\nexport const BASE = { ADD_TAGS: EMBEDS };`,
      'src/app/a.ts': `${P}import { BASE } from './base';
export const f = (v: string) => DOMPurify.sanitize(v, { ...BASE, RETURN_TRUSTED_TYPE: true });`,
      'src/app/b.ts': `import createDOMPurify from 'dompurify';
const purify = createDOMPurify(window);
purify.setConfig({ ADD_ATTR: ['onerror'] });`,
      'src/app/c.ts': `${P}export const RICH: Config = { ADD_TAGS: ['object'] };`,
    });
    expect(res.map((f) => f.location.file).sort()).toEqual(['src/app/b.ts', 'src/app/base.ts', 'src/app/c.ts']);
  });

  it('reports DOMPURIFY_CONFIG providers; an ambient DOMPurify global has medium confidence', async () => {
    expect(await one('NGB102', `import { DOMPURIFY_CONFIG } from '@taiga-ui/dompurify';
export const p = { provide: DOMPURIFY_CONFIG, useValue: { ADD_TAGS: ['script'] } };`)).toHaveLength(1);
    const res = await one('NGB102', `declare const DOMPurify: any;
export const f = (v: string) => DOMPurify.sanitize(v, { ADD_TAGS: ['script'] });`);
    expect(res.map((f) => f.confidence)).toEqual(['medium']);
  });

  it('safe: defaults and narrowing options', async () => {
    expect(await one('NGB102', `${P}export const a = (v: string) => DOMPurify.sanitize(v);
export const b = (v: string) => DOMPurify.sanitize(v, { ALLOWED_TAGS: ['b', 'i'], ADD_ATTR: ['target'], FORBID_TAGS: ['script', 'iframe'], USE_PROFILES: { html: true }, SAFE_FOR_XML: true });`)).toEqual([]);
  });

  it('false-positive regression: other sanitizers and unrelated objects', async () => {
    expect(await one('NGB102', `import sanitizeHtml from 'other-sanitizer';
class Mine { sanitize(v: string, o: object) { return v + o; } }
export const a = (v: string) => new Mine().sanitize(v, { ADD_TAGS: ['script'] });
export const b = (v: string) => sanitizeHtml.sanitize(v, { ADD_TAGS: ['script'] });
export const c = { ADD_TAGS: ['script'] };`)).toEqual([]);
  });
});
