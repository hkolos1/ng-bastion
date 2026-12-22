import { describe, expect, it } from 'vitest';
import { resolveConfig } from '@ngbastion/config';
import { builtinRules } from '../../rules/src/index.js';
import { scan } from '../src/index.js';
import { ROOT, traceSink } from './helpers.js';

const HEAD = `import { Component, ElementRef, Input, inject, input, signal } from '@angular/core';
import { ActivatedRoute } from '@angular/router';
import { BehaviorSubject, Subject, bufferTime, combineLatest, combineLatestWith, concatWith, forkJoin, map, mergeScan, mergeWith, of, pairwise, reduce, scan, startWith, switchMap, switchScan, tap, toArray, withLatestFrom, zipWith } from 'rxjs';
declare function sink(v: unknown): void;
`;
type Trace = Awaited<ReturnType<typeof traceSink>>[number];
const kinds = (r: Trace | undefined) => r!.flows.map((f) => f.source.kind).sort();
/** Traces `sink(…)` calls in a method of a class with a tainted (`url$`) and a constant (`safe$`) stream. */
const run = (body: string, context: 'html' | 'url' = 'html') => traceSink({
  'a.ts': `${HEAD}export class C { route = inject(ActivatedRoute); url$ = this.route.fragment; name$ = of(window.name); safe$ = of('safe'); go() { ${body} } }`,
}, context);

describe('RxJS: tuple operators are index-aware', () => {
  it.each([
    ['withLatestFrom', 'this.safe$.pipe(withLatestFrom(this.url$, this.name$))'],
    ['combineLatestWith', 'this.safe$.pipe(combineLatestWith(this.url$, this.name$))'],
    ['zipWith', 'this.safe$.pipe(zipWith(this.url$, this.name$))'],
  ])('%s', async (_name, stream) => {
    const [a, b, c, all] = await run(`${stream}.subscribe(([a, b, c]) => { sink(a); sink(b); sink(c); }); ${stream}.subscribe((t) => sink(t));`);
    expect(a!.constant).toBe(true);
    expect(kinds(b)).toEqual(['url']);
    expect(b!.flows[0]!.approximations).toEqual([]);
    expect(b!.flows[0]!.confidence).toBe('high');
    expect(kinds(c)).toEqual(['window-name']);
    expect(kinds(all)).toEqual(['url', 'window-name']);
    expect(all!.flows[0]!.approximations[0]).toMatch(/tuple element \(element-insensitive\)/);
  });

  it('selects elements by index access and through map(), passthrough operators and variables', async () => {
    const [byIndex, mapped, constant, viaField] = await run(`
      const vm$ = this.safe$.pipe(withLatestFrom(this.url$), tap(() => {}));
      vm$.subscribe((t) => sink(t[1]));
      vm$.pipe(map(([s, u]) => ({ s, u: u + '!' }))).subscribe((vm) => { sink(vm.u); sink(vm.s); });
      vm$.pipe(map(([s, u]) => [u, s])).subscribe(([first]) => sink(first));`);
    expect(kinds(byIndex)).toEqual(['url']);
    expect(kinds(mapped)).toEqual(['url']);
    expect(constant!.constant).toBe(true);
    expect(kinds(viaField)).toEqual(['url']);
  });

  it('selects combineLatest and forkJoin members, also nested', async () => {
    const [safe, url, byKey, safeKey, nested, nestedSafe] = await run(`
      combineLatest([this.safe$, this.url$]).subscribe(([s, u]) => { sink(s); sink(u); });
      forkJoin({ s: this.safe$, u: this.url$ }).subscribe(({ u, s: other }) => { sink(u); sink(other); });
      combineLatest([this.safe$, this.url$]).pipe(withLatestFrom(this.safe$)).subscribe(([[a, b], c]) => { sink(b); sink([a, c]); });`);
    expect(safe!.constant).toBe(true);
    expect(kinds(url)).toEqual(['url']);
    expect(kinds(byKey)).toEqual(['url']);
    expect(safeKey!.constant).toBe(true);
    expect(kinds(nested)).toEqual(['url']);
    expect(nestedSafe!.constant).toBe(true);
  });

  it('binds the projection of withLatestFrom()', async () => {
    const [r, safe] = await run(`this.safe$.pipe(withLatestFrom(this.url$, (s, u) => ({ s, u }))).subscribe((v) => { sink(v.u); sink(v.s); });`);
    expect(kinds(r)).toEqual(['url']);
    expect(safe!.constant).toBe(true);
  });
});

describe('RxJS: accumulators', () => {
  it.each([
    ['scan with a seed', "this.url$.pipe(scan((acc, v) => acc + v, ''))"],
    ['scan without a seed', 'this.url$.pipe(scan((acc) => acc))'],
    ['reduce', "this.url$.pipe(reduce((acc, v) => acc + v, ''))"],
    ['a tainted seed', 'this.safe$.pipe(scan((acc, v) => acc + v, location.hash))'],
    ['switchScan', "this.url$.pipe(switchScan((acc, v) => of(acc + v), ''))"],
    ['mergeScan', "this.safe$.pipe(mergeScan((acc, v) => this.url$, ''))"],
  ])('follows %s', async (_name, stream) => {
    const [r] = await run(`${stream}.subscribe((v) => sink(v));`);
    expect(kinds(r)).toEqual(['url']);
    expect(r!.unresolved).toEqual([]);
  });

  it('keeps accumulator fields apart', async () => {
    const [html, count] = await run(`this.url$.pipe(scan((acc, v) => ({ ...acc, html: v }), { html: '', title: 'T' })).subscribe((s) => { sink(s.html); sink(s.title); });`);
    expect(kinds(html)).toEqual(['url']);
    expect(count!.constant).toBe(true);
    expect(count!.constants).toEqual(['T']);
  });

  it('resolves sinks inside the accumulator callback', async () => {
    const [acc, value, index] = await run(`this.url$.pipe(scan((acc, v, i) => { sink(acc); sink(v); sink(i); return v; }, 'seed'));`);
    expect(kinds(acc)).toEqual(['url']);
    expect(acc!.constants).toContain('seed');
    expect(kinds(value)).toEqual(['url']);
    expect(index!.flows).toEqual([]);
  });

  it('terminates when the selection grows with every emission', async () => {
    const [r] = await run('this.url$.pipe(scan((acc: any) => acc.next)).subscribe((v) => sink(v));');
    expect(r!.truncated).toBe(false);
    expect(kinds(r)).toEqual(['url']);
  });
});

describe('RxJS: merging and collecting', () => {
  it('unions mergeWith() and concatWith() sources', async () => {
    const [a, b, safe] = await run(`
      this.safe$.pipe(mergeWith(this.url$)).subscribe((v) => sink(v));
      this.name$.pipe(concatWith(this.url$)).subscribe((v) => sink(v));
      this.safe$.pipe(mergeWith(of('x')), concatWith(of('y'))).subscribe((v) => sink(v));`);
    expect(kinds(a)).toEqual(['url']);
    expect(a!.constants).toContain('safe');
    expect(kinds(b)).toEqual(['url', 'window-name']);
    expect(safe!.constant).toBe(true);
  });

  it('follows pairwise(), toArray() and bufferTime()', async () => {
    const [prev, all, first, safe] = await run(`
      this.url$.pipe(startWith('init'), pairwise()).subscribe(([prev]) => sink(prev));
      this.url$.pipe(toArray()).subscribe((list) => sink(list.join('')));
      this.url$.pipe(bufferTime(10)).subscribe((list) => sink(list[0]));
      this.safe$.pipe(toArray()).subscribe((list) => sink(list));`);
    expect(kinds(prev)).toEqual(['url']);
    expect(prev!.flows[0]!.approximations).toEqual([]);
    expect(kinds(all)).toEqual(['url']);
    expect(all!.flows[0]!.approximations[0]).toMatch(/collects emissions/);
    expect(kinds(first)).toEqual(['url']);
    expect(safe!.constant).toBe(true);
  });

  it('honours sanitizers inside the new operators for the matching context only', async () => {
    const body = 'this.url$.pipe(withLatestFrom(this.safe$), map(([u]) => DOMPurify.sanitize(u))).subscribe((v) => sink(v));';
    const [html] = await run(body);
    expect(html!.flows).toEqual([]);
    expect(html!.sanitized).toHaveLength(1);
    expect(kinds((await run(body, 'url'))[0])).toEqual(['url']);
  });

  it('still reports operators outside the model', async () => {
    const [r] = await run("this.url$.pipe(expand((v) => of(v))).subscribe((v) => sink(v));");
    expect(r!.flows).toEqual([]);
    expect(r!.constant).toBe(false);
    expect(r!.unresolved[0]!.reason).toBe('unsupported: RxJS operator expand()');
  });
});

describe('field and element selection outside RxJS', () => {
  it('selects array elements and object fields through variables, signals and callbacks', async () => {
    const [a, b, c, d, e, f] = await run(`
      const pair = ['safe', location.hash]; sink(pair[0]); const [, second] = pair; sink(second);
      const vm = signal<{ html: string; title: string }>({ html: location.hash, title: 'T' }); sink(vm().title); sink(vm().html);
      const rows = [{ html: location.hash, title: 'T' }]; rows.forEach((row) => { sink(row.html); }); for (const { html } of rows) sink(html);`);
    expect(a!.constant).toBe(true);
    expect(kinds(b)).toEqual(['url']);
    expect(c!.constant).toBe(true);
    for (const r of [d, e, f]) expect(kinds(r)).toEqual(['url']);
  });

  it('does not lose elements that array methods move', async () => {
    const [found, reversed, mapped] = await run(`
      const pairs = [['a', 'b'], ['c', location.hash]];
      sink(pairs.find(([k]) => k === 'c')![1]); sink(pairs.reverse()[0]); sink(pairs.map(([, v]) => v)[1]);`);
    for (const r of [found, reversed, mapped]) expect(kinds(r)).toEqual(['url']);
  });

  it('lets a later spread or computed key override a selected field', async () => {
    const [spread, computed, overridden] = await run(`
      const user = { html: location.hash }; const key = String(Math.random());
      sink({ html: 'x', ...user }.html); sink(({ html: 'x', [key]: location.hash } as any).html); sink({ ...user, html: 'x' }.html);`);
    expect(kinds(spread)).toEqual(['url']);
    expect(kinds(computed)).toEqual(['url']);
    expect(overridden!.constant).toBe(true);
  });
});

describe('end to end', () => {
  it('reports NGB003 for a stream combined in the parent and bound to a child input', async () => {
    const config = await resolveConfig({ extends: [], rules: { NGB003: 'error' }, minConfidence: 'high' }, { cwd: ROOT });
    const files = (index: number) => ({
      'child.ts': `${HEAD}@Component({ selector: 'app-child', template: '' }) export class Child { html = input(''); el: ElementRef<HTMLElement> = inject(ElementRef); ngOnInit() { this.el.nativeElement.innerHTML = this.html(); } }`,
      'parent.ts': `${HEAD}import { Child } from './child';
@Component({ selector: 'app-root', imports: [Child], template: '<app-child [html]="(html$ | async) ?? \\'\\'" />' }) export class Parent {
  route = inject(ActivatedRoute); refresh$ = new BehaviorSubject('tick');
  html$ = this.refresh$.pipe(withLatestFrom(this.route.fragment), map((pair) => pair[${index}]));
}`,
    });
    const scanFiles = async (index: number) => (await scan({ cwd: ROOT, config, rules: builtinRules, files: files(index) })).findings.map((f) => f.ruleId);
    expect(await scanFiles(1)).toEqual(['NGB003']);
    expect(await scanFiles(0)).toEqual([]);
  });
});
