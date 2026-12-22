import { describe, expect, it } from 'vitest';
import { NG, findings, one } from './helpers.js';

const RAW = `new URLSearchParams(location.search).get('next') ?? '/'`;
const HOSTS = `const HOSTS = ['app.example.com', 'www.example.com'];\nconst URLS = ['https://app.example.com/a', '/home'] as const;\n`;

/** NGB011 result for a function body in which `u` is attacker-controlled: `safe`, or the confidence that is left. */
async function redirect(body: string, top = HOSTS, files: Record<string, string> = {}): Promise<string> {
  const res = await findings('NGB011', { 'src/app/a.ts': `${top}\nexport function go(other: string) {\n  const u = ${RAW};\n  ${body}\n}`, ...files });
  expect(res.length).toBeLessThanOrEqual(1);
  return res[0]?.confidence ?? 'safe';
}
const guarded = (cond: string, top?: string, files?: Record<string, string>) => redirect(`if (${cond}) location.href = u;`, top, files);
const validator = (body: string, top = HOSTS) => guarded('isSafeUrl(u)', `${top}\n${body}`);

describe('allowlist membership', () => {
  it.each([
    ['array', `URLS.includes(u)`],
    ['readonly tuple', `(['/a', '/b'] as const).includes(u as '/a')`],
    ['indexOf', `URLS.indexOf(u as '/home') !== -1`],
    ['indexOf >= 0', `URLS.indexOf(u as '/home') >= 0`],
    ['equality chain', `u === '/a' || u === '/b' || u === URLS[0]`],
    ['parsed host', `HOSTS.includes(new URL(u, location.origin).hostname)`],
    ['some with equality', `HOSTS.some((h) => new URL(u).hostname === h)`],
    ['sub-domains', `new URL(u).hostname.endsWith('.example.com')`],
    ['anchored host pattern', `/(^|\\.)example\\.com$/.test(new URL(u).hostname)`],
    ['anchored origin pattern', `/^https:\\/\\/app\\.example\\.com\\//.test(u)`],
    ['own origin with slash', `u.startsWith(location.origin + '/')`],
    ['own origin from href', `new URL(u).origin === new URL(location.href).origin`],
  ])('suppresses: %s', async (_n, cond) => expect(await guarded(cond)).toBe('safe'));

  it.each([
    ['Set', `const S = new Set(['/a']);`, `S.has(u)`],
    ['ReadonlySet', `const S: ReadonlySet<string> = new Set(['/a']);`, `S.has(u)`],
    ['Map keys', `const M = new Map([['/a', 1]]);`, `M.has(u)`],
    ['frozen array', `const A = Object.freeze(['/a']);`, `A.includes(u)`],
    ['object keys', `const O = { '/a': 1 };`, `Object.hasOwn(O, u)`],
    ['hasOwnProperty', `const O = { '/a': 1 };`, `Object.prototype.hasOwnProperty.call(O, u)`],
    ['Object.keys', `const O = { '/a': 1 };`, `Object.keys(O).includes(u)`],
    ['enum values', `enum E { A = '/a' }`, `(Object.values(E) as string[]).includes(u)`],
    ['configuration', `import { environment } from './env';`, `environment.urls.includes(u)`],
    ['spread of constants', `const A = ['/a'];\nconst B = [...A, '/b'];`, `B.includes(u)`],
    ['constant additions', `const A = ['/a'];\nA.push('/c');`, `A.includes(u)`],
  ])('suppresses: %s', async (_n, top, cond) => expect(await guarded(cond, top, { 'src/app/env.ts': `export const environment = { urls: ['/x'] };` })).toBe('safe'));

  it('suppresses a switch over constants, including shared clauses', async () => {
    expect(await redirect(`switch (new URL(u).hostname) { case 'a.example.com': case 'b.example.com': location.href = u; break; default: return; }`)).toBe('safe');
    expect(await redirect(`switch (u) { case '/a': location.href = u; }`)).toBe('safe');
  });

  it.each([
    ['inverted', `!URLS.includes(u as '/home')`],
    ['inverted indexOf', `URLS.indexOf(u as '/home') === -1`],
    ['indexOf !== 0', `URLS.indexOf(u as '/home') !== 0`],
    ['or with an unrelated condition', `URLS.includes(u as '/home') || other`],
    ['wrong variable', `URLS.includes(other as '/home')`],
    ['another query parameter', `URLS.includes(new URLSearchParams(location.search).get('x') as '/home')`],
    ['tainted comparison', `new URL(u).origin === new URL(document.referrer).origin`],
    ['compared with itself', `new URL(u).origin === new URL(u).origin`],
    ['empty host accepted', `new URL(u).hostname === ''`],
    ['opaque origin accepted', `new URL(u).origin === 'null'`],
    ['only parses', `!!new URL(u)`],
  ])('keeps high confidence: %s', async (_n, cond) => expect(await guarded(cond)).toBe('high'));

  it.each([
    ['empty', `const A: string[] = [];`],
    ['tainted', `const A = ['/a', new URLSearchParams(location.search).get('ok')!];`],
    ['filled from untrusted data', `const A = ['/a'];\nA.push(location.hash);`],
    ['element assigned from untrusted data', `const A = ['/a'];\nA[1] = location.hash;`],
    ['reassigned from untrusted data', `let A = ['/a'];\nexport function set() { A = location.hash.split(','); }`],
    ['tainted Set', `const A = [...new Set([location.hash])];`],
  ])('untrusted allowlist: %s', async (_n, top) => expect(await guarded('A.includes(u)', top)).toBe('high'));

  it('untrusted Sets, and Sets assigned later', async () => {
    expect(await guarded('S.has(u)', `const S = new Set([location.hash]);`)).toBe('high');
    expect(await guarded('S.has(u)', `const S = new Set(['/a']);\nS.add(location.hash);`)).toBe('high');
    expect(await guarded('S.has(u)', `const S = new Set<string>();`)).toBe('high');
    expect(await guarded('S.has(u)', `let S: Set<string>;\nexport function init() { S = new Set([location.hash]); }`)).toBe('high');
  });

  it('an allowlist whose origin is unknown or that comes from a response is custom', async () => {
    expect(await guarded('A.includes(u)', `let A: string[];\nfetch('/c').then((r) => r.json()).then((c) => { A = c.urls; });`)).toBe('low');
    const res = await one('NGB011', `export function go(allowed: string[]) { const u = ${RAW}; if (allowed.includes(u)) location.href = u; }`);
    expect(res.map((f) => f.confidence)).toEqual(['low']);
  });

  it.each([
    ['string receiver', `'https://a.example,https://b.example'.includes(u)`],
    ['substring of the URL', `u.includes('app.example.com')`],
    ['untyped receiver', `(globalThis as any).list.includes(u)`],
    ['host without a dot', `new URL(u).hostname.endsWith('example.com')`],
    ['unescaped dot', `/^https:\\/\\/app.example.com\\//.test(u)`],
    ['unterminated origin', `u.startsWith('https://app.example.com')`],
    ['own origin without slash', `u.startsWith(location.origin)`],
    ['checks something derived from it', `URLS.includes(u.split('?')[0] as '/home')`],
    ['path of another origin', `new URL(u).pathname.startsWith('/app')`],
    ['one of two alternatives is weak', `URLS.includes(u as '/home') || u.includes('example.com')`],
  ])('only lowers to medium: %s', async (_n, cond) => expect(await guarded(cond)).toBe('medium'));
});

describe('the checked value is the used value', () => {
  it('reassignment invalidates the check', async () => {
    expect(await redirect(`let v = u; if (URLS.includes(v as '/home')) { v = location.hash; location.href = v; }`)).toBe('high');
    expect(await redirect(`let v = u; const ok = URLS.includes(v as '/home'); v = location.hash; if (ok) location.href = v;`)).toBe('high');
    expect(await redirect(`const t = new URL(u); if (HOSTS.includes(t.hostname)) { t.host = other; location.href = t.href; }`)).toBe('high');
    expect(await redirect(`let v = '/a'; if (URLS.includes(v as '/home')) { for (;;) { location.href = v; v = u; } }`)).toBe('high');
    expect(await redirect(`let v = u; const f = () => { v = location.hash; }; if (URLS.includes(v as '/home')) { f(); location.href = v; }`)).toBe('high');
  });

  it('assignment before the check, and harmless URL edits, keep it', async () => {
    expect(await redirect(`let v = '/'; v = u; if (URLS.includes(v as '/home')) location.href = v;`)).toBe('safe');
    expect(await redirect(`const t = new URL(u); if (!HOSTS.includes(t.hostname)) return; t.hash = ''; t.searchParams.set('a', 'b'); location.href = t.toString();`)).toBe('safe');
    expect(await redirect(`const { hostname } = new URL(u); if (HOSTS.includes(hostname)) location.href = u;`)).toBe('safe');
  });

  it('fields: changes by other code between check and use invalidate it', async () => {
    const cls = (body: string) => `${NG}const URLS = ['/a'];\nexport class C {\n  next = '';\n  load() { this.next = location.hash; }\n  async go() { ${body} }\n}`;
    expect(await one('NGB011', cls(`if (URLS.includes(this.next)) location.href = this.next;`))).toEqual([]);
    expect(await one('NGB011', cls(`if (URLS.includes(this.next)) { this.load(); location.href = this.next; }`))).toHaveLength(1);
    expect(await one('NGB011', cls(`if (URLS.includes(this.next)) { await Promise.resolve(); location.href = this.next; }`))).toHaveLength(1);
  });

  it('a check that does not dominate the sink earns nothing', async () => {
    expect(await redirect(`if (URLS.includes(u as '/home')) { console.log(u); } location.href = u;`)).toBe('high');
    expect(await redirect(`try { if (!URLS.includes(u as '/home')) throw new Error(); } catch { console.log('x'); } location.href = u;`)).toBe('high');
    expect(await redirect(`if (URLS.includes(u as '/home')) setTimeout(() => { location.href = u; });`)).toBe('high');
    expect(await redirect(`switch (u) { default: case '/a': location.href = u; }`)).toBe('high');
    expect(await redirect(`switch (other) { case '/a': location.href = u; }`)).toBe('high');
  });

  it('text appended after the check must not extend the host', async () => {
    const check = `if (new URL(u).origin !== 'https://app.example.com') return;`;
    expect(await redirect(`${check} location.href = u + '?x=1';`)).toBe('safe');
    expect(await redirect(`${check} location.href = u + location.hash.slice(1);`)).not.toBe('safe');
  });
});

describe('value-level allowlist ternary', () => {
  const HASH = `const x = location.hash.slice(1);`;
  it('suppresses when the guarded branch is the checked expression', async () => {
    expect(await redirect(`location.href = URLS.includes(u as '/home') ? u : '/';`)).toBe('safe');
    expect(await redirect(`const t = ['/a', '/b'].includes(u.toLowerCase()) ? u.toLowerCase() : '/a'; location.href = t;`)).toBe('safe');
    expect(await redirect(`let t = '/'; if (URLS.includes(u as '/home')) t = u; location.href = t;`)).toBe('safe');
    expect(await redirect(`location.href = URLS.includes(u as '/home') && u || '/';`)).toBe('safe');
  });
  it('swapped branches, another expression, another unguarded path', async () => {
    expect(await redirect(`location.href = URLS.includes(u as '/home') ? '/' : u;`)).toBe('high');
    expect(await redirect(`${HASH} location.href = URLS.includes(u as '/home') ? x : '/';`)).toBe('high');
    expect(await redirect(`${HASH} location.href = URLS.includes(u as '/home') ? u : x;`)).toBe('high');
    expect(await redirect(`let t = location.hash; if (URLS.includes(u as '/home')) t = u; location.href = t;`)).toBe('high');
    expect(await redirect(`location.href = URLS.includes(u as '/home') ? decodeURIComponent(u) : '/';`)).not.toBe('safe');
  });

  const EXPRESS = `import type { Request, Response } from 'express';\nimport * as fs from 'node:fs';\nimport path from 'node:path';\n`;
  const upload = (ext: string, id = 'Date.now()') => findings('NGB077', { 'src/server.ts': `${EXPRESS}export function h(req: Request, res: Response) {
  const x = String(req.query['ext']);
  const id = ${id};
  const ext = ${ext};
  fs.createWriteStream(\`uploads/\${id}.\${ext}\`);
}` });
  it('NGB077: an extension limited to constants cannot traverse', async () => {
    expect(await upload(`['jpg', 'png'].includes(x.toLowerCase()) ? x.toLowerCase() : 'jpg'`)).toEqual([]);
    expect(await upload(`['jpg', 'png'].includes(x.split('.').pop()!) ? x.split('.').pop() : 'jpg'`)).toEqual([]);
    expect(await upload(`['jpg', 'png'].includes(x.toLowerCase()) ? 'jpg' : x.toLowerCase()`)).toHaveLength(1);
    expect(await upload(`['jpg', 'png'].includes(x.split('.').pop()!) ? x : 'jpg'`)).toHaveLength(1);
    expect(await upload(`['jpg', 'png'].includes(x) ? String(req.query['other']) : 'jpg'`)).toHaveLength(1);
    expect(await upload(`['jpg', 'png'].includes(x) ? x : 'jpg'`, `String(req.query['id'])`)).toHaveLength(1);
    expect(await upload(`'jpg,png'.includes(x) ? x : 'jpg'`)).toHaveLength(1);
  });

  it('NGB035: method names limited to constants; inherited names pass `in`', async () => {
    const call = (key: string) => one('NGB035', `const ops: Record<string, () => void> = { a() {}, b() {} };\nwindow.addEventListener('message', (e: MessageEvent) => { const c = String(e.data.cmd); ops[${key}](); });`);
    expect(await call(`['a', 'b'].includes(c) ? c : 'a'`)).toEqual([]);
    expect(await call(`Object.hasOwn(ops, c) ? c : 'a'`)).toEqual([]);
    expect(await call(`c in ops ? c : 'a'`)).toHaveLength(1);
    expect(await call(`['a', 'b'].includes(c) ? 'a' : c`)).toHaveLength(1);
  });
});

describe('project validators', () => {
  it.each([
    ['allowlist', `function isSafeUrl(v: string) { return HOSTS.includes(new URL(v).hostname); }`],
    ['type predicate, other parameter name', `const isSafeUrl = (value: string): value is '/home' => (URLS as readonly string[]).includes(value);`],
    ['early returns', `function isSafeUrl(v: string): boolean { if (!v) return false; if (v.startsWith('//')) return false; return v.startsWith('/'); }`],
    ['exceptions mean unsafe', `function isSafeUrl(v: string) { try { return new URL(v, location.origin).origin === location.origin; } catch { return false; } }`],
    ['loop over an allowlist', `function isSafeUrl(v: string) { for (const a of URLS) { if (v === a) return true; } return false; }`],
    ['switch', `function isSafeUrl(v: string) { switch (new URL(v).hostname) { case 'a.example.com': return true; default: return false; } }`],
    ['nested helper', `const host = (h: string) => HOSTS.includes(h);\nfunction isSafeUrl(v: string) { return host(new URL(v).hostname); }`],
    ['allowlist parameter', `function check(v: string, list: readonly string[]) { return list.includes(v); }\nfunction isSafeUrl(v: string) { return check(v, URLS); }`],
  ])('suppresses: %s', async (_n, body) => expect(await validator(body)).toBe('safe'));

  it.each([
    ['reassuring name only', `function isSafeUrl(_v: string) { return true; }`],
    ['truthiness', `function isSafeUrl(v: string) { return !!v; }`],
    ['swallowed exception', `function isSafeUrl(v: string) { try { return HOSTS.includes(new URL(v).hostname); } catch { return true; } }`],
    ['finally overrides', `function isSafeUrl(v: string) { try { return HOSTS.includes(v); } finally { return true; } }`],
    ['only parses', `function isSafeUrl(v: string) { try { new URL(v); return true; } catch { return false; } }`],
    ['inverted', `function isSafeUrl(v: string) { return !HOSTS.includes(new URL(v).hostname); }`],
    ['or', `declare const dev: boolean;\nfunction isSafeUrl(v: string) { return dev || HOSTS.includes(new URL(v).hostname); }`],
    ['checks another value', `function isSafeUrl(_v: string) { return HOSTS.includes(location.hostname); }`],
    ['checks an overwritten parameter', `function isSafeUrl(v: string) { v = 'https://app.example.com/a'; return (URLS as readonly string[]).includes(v); }`],
    ['promise is always truthy', `async function isSafeUrl(v: string) { return HOSTS.includes(new URL(v).hostname); }`],
    ['tainted allowlist', `const T = [location.hash];\nfunction isSafeUrl(v: string) { return T.includes(v); }`],
    ['computed but ignored', `function isSafeUrl(v: string) { HOSTS.includes(v); return true; }`],
  ])('earns nothing: %s', async (_n, body) => expect(await validator(body)).toBe('high'));

  it.each([
    ['weak body', `function isSafeUrl(v: string) { return v.includes('example.com'); }`, 'medium'],
    ['prefix without slash', `function isSafeUrl(v: string) { return v.startsWith('https://app.example.com'); }`, 'medium'],
    ['library call', `import { ok } from 'some-lib';\nfunction isSafeUrl(v: string) { return ok(v); }`, 'low'],
    ['no body', `declare function check(v: string): boolean;\nfunction isSafeUrl(v: string) { return check(v); }`, 'low'],
    ['result variable', `function isSafeUrl(v: string) { let ok = false; for (const h of HOSTS) if (v.length > h.length) ok = true; return ok; }`, 'low'],
    ['recursion', `function isSafeUrl(v: string): boolean { return isSafeUrl(v); }`, 'low'],
  ])('lowers confidence: %s', async (_n, body, level) => expect(await validator(body)).toBe(level));

  it('the validator must hold, for this value', async () => {
    const ok = `${HOSTS}function isSafeUrl(v: string) { return HOSTS.includes(new URL(v).hostname); }\nfunction isUnsafe(v: string) { return !isSafeUrl(v); }`;
    expect(await guarded('!isSafeUrl(u)', ok)).toBe('high');
    expect(await guarded('isSafeUrl(other)', ok)).toBe('high');
    expect(await guarded('isSafeUrl(u) || other', ok)).toBe('high');
    expect(await guarded('isSafeUrl(u) === false', ok)).toBe('high');
    expect(await guarded('isSafeUrl(u) !== true', ok)).toBe('high');
    expect(await guarded('isSafeUrl(u) === true', ok)).toBe('safe');
    expect(await guarded('!isUnsafe(u)', ok)).toBe('safe');
    expect(await redirect(`if (isUnsafe(u)) return; location.href = u;`, ok)).toBe('safe');
    expect(await redirect(`if (isUnsafe(u)) location.href = u;`, ok)).toBe('high');
    expect(await redirect(`const ok = isSafeUrl(u); if (!ok) { return; } location.href = u;`, ok)).toBe('safe');
  });

  it('awaited async validators and service methods across files', async () => {
    const files = { 'src/app/urls.service.ts': `import { HOSTS } from './hosts';
export class Urls {
  isAllowed(v: string): boolean { return HOSTS.has(new URL(v).hostname); }
  isAnything(v: string): boolean { return v !== undefined; }
}`, 'src/app/hosts.ts': `export const HOSTS: ReadonlySet<string> = new Set(['a.example.com']);` };
    const page = (m: string) => ({ ...files, 'src/app/p.ts': `${NG}import { Urls } from './urls.service';
export class P { private urls = inject(Urls); private route = inject(ActivatedRoute);
  go() { const u = this.route.snapshot.queryParams['u']; if (this.urls.${m}(u)) location.href = u; } }` });
    expect(await findings('NGB011', page('isAllowed'))).toEqual([]);
    expect((await findings('NGB011', page('isAnything'))).map((f) => f.confidence)).toEqual(['high']);
    expect(await redirect(`return (async () => { if (await ok(u)) location.href = u; })();`, `${HOSTS}async function ok(v: string) { return HOSTS.includes(new URL(v).hostname); }`)).toBe('safe');
  });

  it('assertion functions', async () => {
    const top = `${HOSTS}function assertSafe(v: string): asserts v is '/home' { if (!HOSTS.includes(new URL(v).hostname)) throw new Error('no'); }
function assertLog(v: string) { if (!HOSTS.includes(new URL(v).hostname)) console.warn('no'); }
function assertSwallow(v: string) { try { assertSafe(v); } catch { console.warn('no'); } }
function assertSkips(v: string, dev: boolean) { if (dev) return; if (!HOSTS.includes(new URL(v).hostname)) throw new Error('no'); }
async function assertLater(v: string) { if (!HOSTS.includes(new URL(v).hostname)) throw new Error('no'); }`;
    expect(await redirect(`assertSafe(u); location.href = u;`, top)).toBe('safe');
    expect(await redirect(`assertLog(u); location.href = u;`, top)).toBe('high');
    expect(await redirect(`assertSwallow(u); location.href = u;`, top)).toBe('high');
    expect(await redirect(`assertSkips(u, !!other); location.href = u;`, top)).toBe('high');
    expect(await redirect(`assertLater(u); location.href = u;`, top)).toBe('high');
    expect(await redirect(`assertSafe(other); location.href = u;`, top)).toBe('high');
    expect(await redirect(`try { assertSafe(u); } catch { console.log('x'); } location.href = u;`, top)).toBe('high');
    expect(await redirect(`location.href = u; assertSafe(u);`, top)).toBe('high');
  });

  it('helpers that return a validated URL or null', async () => {
    const top = `${HOSTS}function toSafe(v: string): string | null { try { const p = new URL(v); return HOSTS.includes(p.hostname) ? p.href : null; } catch { return null; } }
function toBad(v: string): string | null { try { const p = new URL(v); return HOSTS.includes(p.hostname) ? p.href : null; } catch { return v; } }
function toWrong(v: string): string { return HOSTS.includes(new URL(v).hostname) ? '/' : v; }`;
    expect(await redirect(`const s = toSafe(u); if (s) location.href = s;`, top)).toBe('safe');
    expect(await redirect(`location.href = toSafe(u) ?? '/';`, top)).toBe('safe');
    expect(await redirect(`location.href = toSafe(u) ?? u;`, top)).toBe('high');
    expect(await redirect(`location.href = toBad(u) ?? '/';`, top)).toBe('high');
    expect(await redirect(`location.href = toWrong(u);`, top)).toBe('high');
  });
});

describe('credit follows the semantics of the sink', () => {
  const frame = (cond: string, method = 'bypassSecurityTrustResourceUrl', value = 'u') => one('NGB002', `${NG}const HOSTS = ['www.youtube.com'];\nconst URLS = ['https://www.youtube.com/embed/x'];
export class F { constructor(private s: DomSanitizer, private route: ActivatedRoute) {}
  go() { const u = this.route.snapshot.queryParamMap.get('v') ?? ''; if (${cond}) return this.s.${method}(${value}); return null; } }`);
  const level = async (...a: Parameters<typeof frame>) => (await frame(...a))[0]?.confidence ?? 'safe';

  it('NGB002: resource URLs need a trusted host and scheme', async () => {
    expect(await level(`URLS.includes(u)`)).toBe('safe');
    expect(await level(`new URL(u).origin === 'https://www.youtube.com'`)).toBe('safe');
    expect(await level(`new URL(u).protocol === 'https:' && HOSTS.includes(new URL(u).hostname)`)).toBe('safe');
    // javascript://www.youtube.com/%0aalert(1)
    expect(await level(`HOSTS.includes(new URL(u).hostname)`)).toBe('medium');
    expect(await level(`new URL(u).protocol === 'https:'`)).toBe('high');
    expect(await level(`['https:', 'javascript:'].includes(new URL(u).protocol) && HOSTS.includes(new URL(u).hostname)`)).toBe('medium');
    expect(await level(`u.includes('youtube.com')`)).toBe('medium');
    expect(await level(`!URLS.includes(u)`)).toBe('high');
  });

  it('NGB002: links only need a safe scheme, scripts an exact allowlist, embeds a validated identifier', async () => {
    expect(await level(`new URL(u).protocol === 'https:'`, 'bypassSecurityTrustUrl')).toBe('safe');
    expect(await level(`HOSTS.includes(new URL(u).hostname)`, 'bypassSecurityTrustUrl')).toBe('high');
    expect(await level(`new URL(u).origin === location.origin`, 'bypassSecurityTrustScript')).toBe('high');
    expect(await level(`['a()', 'b()'].includes(u)`, 'bypassSecurityTrustScript')).toBe('safe');
    const embed = '`https://www.youtube.com/embed/${u}`';
    expect(await level(`/^[\\w-]{11}$/.test(u)`, undefined, embed)).toBe('safe');
    expect(await level(`/^[\\w-]{11}/.test(u)`, undefined, embed)).toBe('medium');
    expect(await level(`!/^[\\w-]{11}$/.test(u)`, undefined, embed)).toBe('medium');
  });

  it('NGB002: values of unknown origin are cleared by the same proof only', async () => {
    const input = (cond: string) => one('NGB002', `${NG}import { Input } from '@angular/core';\nconst URLS = ['https://a.example/x'];
export class F { @Input() url = ''; @Input() other = ''; constructor(private s: DomSanitizer) {}
  go() { return ${cond} ? this.s.bypassSecurityTrustResourceUrl(this.url) : null; } }`);
    expect(await input(`URLS.includes(this.url)`)).toEqual([]);
    for (const cond of ['true', 'URLS.includes(this.other)']) expect((await input(cond)).map((f) => f.confidence), cond).toEqual(['low']);
  });

  it('a host allowlist does not make HTML or scripts safe; exact membership does', async () => {
    const html = (rule: string, sink: string, cond: string) => one(rule, `${NG}const HOSTS = ['a.example'];\nexport class H { constructor(private s: DomSanitizer, private el: ElementRef<HTMLElement>) {}
  go() { const u = location.hash.slice(1); if (${cond}) { ${sink} } } }`);
    const host = `new URL(u).protocol === 'https:' && HOSTS.includes(new URL(u).hostname)`;
    const exact = `['<b>a</b>', '<i>b</i>'].includes(u)`;
    for (const [rule, sink] of [['NGB001', 'this.s.bypassSecurityTrustHtml(u);'], ['NGB003', 'this.el.nativeElement.innerHTML = u;'], ['NGB004', 'eval(u);']] as const) {
      expect((await html(rule, sink, host)).map((f) => f.confidence), rule).toEqual(['high']);
      expect(await html(rule, sink, exact), rule).toEqual([]);
    }
    const script = `const s = document.createElement('script'); s.src = u;`;
    expect((await html('NGB005', script, host)).map((f) => f.confidence)).toEqual(['medium']);
    expect(await html('NGB005', script, `['https://a.example/x.js'].includes(u)`)).toEqual([]);
  });

  it('NGB026: identifiers must be validated completely, positively and for every segment', async () => {
    const del = (cond: string, url = '`/api/items/${id}`') => one('NGB026', `${NG}export class C { constructor(private http: HttpClient, private route: ActivatedRoute) {}
  run() { const id = this.route.snapshot.paramMap.get('id') ?? ''; const sub = this.route.snapshot.paramMap.get('sub') ?? ''; if (${cond}) this.http.delete(${url}).subscribe(); } }`);
    expect(await del(`/^\\d+$/.test(id)`)).toEqual([]);
    expect(await del(`['1', '2'].includes(id)`)).toEqual([]);
    expect(await del(`!/^\\d+$/.test(id)`)).toHaveLength(1);
    expect(await del(`/^.*$/.test(id)`)).toHaveLength(1);
    expect(await del(`/^\\d+$/.test(sub)`)).toHaveLength(1);
    expect(await del(`/^\\d+$/.test(id)`, '`/api/items/${id}/${sub}`')).toHaveLength(1);
    expect(await del(`id.startsWith('/') && !id.startsWith('//')`, '`https://${id}`')).toHaveLength(1);
  });

  it('NGB013: only checks on the request URL count', async () => {
    const icpt = (cond: string) => one('NGB013', `import { HttpInterceptorFn } from '@angular/common/http';\nconst ORIGINS = ['https://api.example.com'];
export const a: HttpInterceptorFn = (req, next) => (${cond} ? next(req.clone({ setHeaders: { Authorization: 'x' } })) : next(req));`);
    expect(await icpt(`ORIGINS.includes(new URL(req.url).origin)`)).toEqual([]);
    expect((await icpt(`['GET', 'POST'].includes(req.method)`)).map((f) => f.confidence)).toEqual(['high']);
    expect((await icpt(`ORIGINS.some((o) => req.url.startsWith(o))`)).map((f) => f.confidence)).toEqual(['medium']);
  });

  it('a trusted message sender vouches for its data', async () => {
    const msg = (check: string) => one('NGB011', `const ORIGINS = ['https://a.example'];\nwindow.addEventListener('message', (e: MessageEvent) => { ${check} location.href = e.data.url; });`);
    expect(await msg(`if (!ORIGINS.includes(e.origin)) return;`)).toEqual([]);
    expect(await msg(`if (ORIGINS.includes(e.origin)) return;`)).toHaveLength(1);
    expect(await msg(`if (e.origin !== e.data.origin) return;`)).toHaveLength(1);
  });

  it('signals read the same value in the check and the sink', async () => {
    const sig = (cond: string) => one('NGB011', `${NG}const URLS = ['/a'];\nexport class S { next = signal(''); other = signal(''); constructor() { this.next.set(location.hash); this.other.set('/b'); }\n  go() { if (${cond}) location.href = this.next(); } }`);
    expect(await sig(`URLS.includes(this.next())`)).toEqual([]);
    expect(await sig(`URLS.includes(this.other())`)).toHaveLength(1);
  });
});

describe('further bypasses', () => {
  it.each([
    ['blocklist', `!['evil.example'].includes(new URL(u).hostname)`, 'high'],
    ['negative substring', `!u.includes('javascript:')`, 'high'],
    ['length', `u.length === 3`, 'high'],
    ['typeof', `typeof u === 'string'`, 'high'],
    ['multiline pattern', `/^https:\\/\\/app\\.example\\.com\\//m.test(u)`, 'medium'],
    ['alternation', `/^https:\\/\\/app\\.example\\.com\\/|x/.test(u)`, 'medium'],
    ['user info', `u.startsWith('https://app.example.com@')`, 'medium'],
    ['backslash after the prefix', `u.startsWith('/\\\\')`, 'medium'],
    ['same-site comparison on a tainted prefix', `u.startsWith(other)`, 'medium'],
    ['tainted base url name', `u.startsWith(baseUrl)`, 'high'],
    ['falsy value only', `!u || other`, 'high'],
    ['every on an unknown list', `lists.every((h: string) => new URL(u).hostname === h)`, 'high'],
    ['some with endsWith', `HOSTS.some((h) => new URL(u).hostname.endsWith(h))`, 'medium'],
    ['object key by truthiness as host', `({ 'a.example': 1 } as any)[new URL(u).hostname]`, 'medium'],
  ])('%s', async (_n, cond, level) => expect(await guarded(cond, `${HOSTS}declare const lists: string[];\nconst baseUrl = location.hash;`)).toBe(level));

  it('shadowed and tainted "own" origins are not trusted', async () => {
    expect((await one('NGB011', `export function go(location: { origin: string }) { const u = window.location.hash.slice(1); if (new URL(u).origin === location.origin) window.location.href = u; }`)).map((f) => f.confidence)).toEqual(['low']);
    expect(await guarded(`new URL(u).hostname === CFG.host`, `const CFG = { host: 'a.example' };\nCFG.host = location.hash;`)).toBe('high');
  });

  it('relative URLs resolved against an untrusted base are not proven', async () => {
    expect(await redirect(`if (u.startsWith('/') && !u.startsWith('//')) location.href = new URL(u, document.referrer).href;`)).not.toBe('safe');
    expect(await redirect(`if (u.startsWith('/') && !u.startsWith('//')) location.href = new URL(u, location.origin).href;`)).toBe('safe');
  });

  it('getters may return something else on every read', async () => {
    expect(await one('NGB011', `const URLS = ['/a'];\nexport class G { get next() { return location.hash; } go() { if (URLS.includes(this.next)) location.href = this.next; } }`)).toHaveLength(1);
  });

  it('many alternatives stay bounded and do not earn credit by accident', async () => {
    const many = Array.from({ length: 80 }, (_, i) => `u === '/p${i}'`).join(' || ');
    expect(await guarded(`(${many}) && (${many})`)).not.toBe('low');
    const wide = (name: string, next: string) => `function ${name}(v: string): boolean {\n${Array.from({ length: 40 }, (_, i) => `if (${next}(v) && v.length > ${i}) return ${next}(v);`).join('\n')}\nreturn ${next}(v);\n}`;
    const t = Date.now();
    expect(await validator([wide('isSafeUrl', 'b'), wide('b', 'c'), wide('c', 'd'), 'function d(v: string) { return v.length > 3; }'].join('\n'))).not.toBe('safe');
    expect(Date.now() - t).toBeLessThan(10_000);
  });
});

describe('server sinks accept only exact allowlists', () => {
  const EX = `import type { Request, Response } from 'express';\nimport { exec } from 'node:child_process';\nimport { Pool } from 'pg';\nimport axios from 'axios';\nconst db = new Pool();\n`;
  const srv = async (rule: string, body: string, top = '') => (await findings(rule, { 'src/server.ts': `${EX}${top}\nexport async function h(req: Request, res: Response) { const x = String(req.query['x']); ${body} }` })).length;

  it('NGB073 / NGB078: constant lists, not patterns or host checks', async () => {
    const sql = 'await db.query(`SELECT * FROM t ORDER BY ${x}`);';
    expect(await srv('NGB073', sql)).toBe(1);
    expect(await srv('NGB073', `if (!['name', 'date'].includes(x)) return; ${sql}`)).toBe(0);
    expect(await srv('NGB073', `if (!isColumn(x)) return; ${sql}`, `function isColumn(c: string) { return ['name', 'date'].includes(c); }`)).toBe(0);
    expect(await srv('NGB073', `if (['name', 'date'].includes(x)) return; ${sql}`)).toBe(1);
    expect(await srv('NGB073', `if (!isColumn(x)) return; ${sql}`, `function isColumn(_c: string) { return true; }`)).toBe(1);
    expect(await srv('NGB078', `if (/^[^;]+$/.test(x)) exec('ls ' + x);`)).toBe(1);
    expect(await srv('NGB078', `if (['a', 'b'].includes(x)) exec('ls ' + x);`)).toBe(0);
  });

  it('NGB061 / NGB076: guarded ternaries and validated path segments', async () => {
    expect(await srv('NGB061', `res.redirect(x.startsWith('/') && !x.startsWith('//') && !x.startsWith('/\\\\') ? x : '/');`)).toBe(0);
    expect(await srv('NGB061', `res.redirect(x.startsWith('/') && !x.startsWith('//') ? '/' : x);`)).toBe(1);
    expect(await srv('NGB076', 'if (/^\\d+$/.test(x)) await axios.get(`https://api.example.com/u/${x}`);')).toBe(0);
    expect(await srv('NGB076', 'if (/^\\d+$/.test(x)) await axios.get(`https://api.example.com/u/${x}/${req.query.y}`);')).toBe(1);
    expect(await srv('NGB076', 'if (/^\\d+$/.test(x)) await axios.get(`https://${x}/`);')).toBe(1);
  });
});
