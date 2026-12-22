import { describe, expect, it } from 'vitest';
import { resolveConfig } from '@ngbastion/config';
import { builtinRules } from '../../rules/src/index.js';
import { scan } from '../src/index.js';
import { ROOT, traceSink } from './helpers.js';

const ANGULAR = `import { Component, ElementRef, computed, inject, input, signal } from '@angular/core';
import { ActivatedRoute } from '@angular/router';
import { toSignal } from '@angular/core/rxjs-interop';
import { map, switchMap, exhaustMap } from 'rxjs';
declare function sink(v: unknown): void;
`;
type Trace = Awaited<ReturnType<typeof traceSink>>[number];
const kinds = (r: Trace | undefined) => r!.flows.map((f) => f.source.kind).sort();
const expectUrl = (r: Trace | undefined) => {
  expect(kinds(r)).toEqual(['url']);
  expect(r!.flows[0]!.approximations).toEqual([]);
  expect(r!.unresolved).toEqual([]);
};
const expectConstant = (r: Trace | undefined) => expect({ constant: r!.constant, unresolved: r!.unresolved }).toEqual({ constant: true, unresolved: [] });

describe('NgRx global store', () => {
  const STATE = `import { createAction, createActionGroup, createReducer, createFeature, createFeatureSelector, createSelector, emptyProps, on, props } from '@ngrx/store';
export interface ContentState { html: string; title: string; meta: { bio: string; lang: string } }
export const initial: ContentState = { html: '', title: 'Untitled', meta: { bio: '', lang: 'en' } };
export const loaded = createAction('[C] loaded', props<{ html: string; id: number }>());
export const withTag = createAction('[C] tag', (tag: string, safe: string) => ({ tag, safe }));
export const ContentActions = createActionGroup({ source: 'Content', events: { 'Set Bio': props<{ bio: string }>(), reset: emptyProps() } });
export const contentReducer = createReducer(initial,
  on(loaded, (state, { html }) => ({ ...state, html })),
  on(withTag, (state, action) => ({ ...state, title: action.safe })),
  on(ContentActions.setBio, (state, action) => ({ ...state, meta: { ...state.meta, bio: action.bio } })),
  on(ContentActions.reset, () => initial));
export const selectContent = createFeatureSelector<ContentState>('content');
export const selectHtml = createSelector(selectContent, (s) => s.html);
export const selectTitle = createSelector(selectContent, (s) => s.title);
export const selectVm = createSelector(selectHtml, selectTitle, (html, title) => ({ html: '<b>' + html + '</b>', title }));
export const selectMeta = createSelector([selectContent], (s) => s.meta);
export const selectDictionary = createSelector({ html: selectHtml, title: selectTitle });
export const selectField = (field: string) => createSelector(selectContent, (s) => field + s.html);
`;
  const IMPORT = `import { Store, provideStore, provideState, select, StoreModule } from '@ngrx/store';
import * as fromContent from './state';
import { loaded, withTag, ContentActions, contentReducer, selectContent, selectHtml, selectTitle, selectVm, selectMeta, selectDictionary, selectField } from './state';
`;
  const PROVIDERS = 'export const providers = [provideStore({ content: contentReducer })];\n';
  const DISPATCH = "export class Writer { store = inject(Store); route = inject(ActivatedRoute); go() { this.store.dispatch(loaded({ html: location.hash, id: 1 })); this.store.dispatch(withTag('t', 'ok')); } }\n";
  const run = (body: string, extra = DISPATCH, providers = PROVIDERS, state = STATE) => traceSink({
    'state.ts': state,
    'app.ts': `${ANGULAR}${IMPORT}${providers}${extra}export class Reader { store = inject(Store); ${body} }`,
  });

  it.each([
    ['select(createSelector)', 'go() { this.store.select(selectHtml).subscribe((v) => sink(v)); }'],
    ['select() through a namespace import', 'go() { this.store.select(fromContent.selectHtml).subscribe((v) => sink(v)); }'],
    ['selectSignal()', 'html = this.store.selectSignal(selectHtml); go() { sink(this.html()); }'],
    ['selectSignal() read directly', 'go() { sink(this.store.selectSignal(selectHtml)()); }'],
    ['toSignal(select())', 'html = toSignal(this.store.select(selectHtml)); go() { sink(this.html()); }'],
    ['pipe(select())', 'go() { this.store.pipe(select(selectHtml)).subscribe((v) => sink(v)); }'],
    ['an inline state function', 'go() { this.store.select((state: any) => state.content.html).subscribe((v) => sink(v)); }'],
    ['string keys', "go() { this.store.select('content', 'html').subscribe((v) => sink(v)); }"],
    ['the store as an observable', 'go() { this.store.pipe(map((s: any) => s.content.html)).subscribe((v) => sink(v)); }'],
    ['a feature selector and a field', 'go() { this.store.select(selectContent).subscribe(({ html }) => sink(html)); }'],
    ['a view-model selector', 'go() { this.store.select(selectVm).subscribe((vm) => sink(vm.html)); }'],
    ['a selector dictionary', 'go() { this.store.select(selectDictionary).subscribe((vm) => sink(vm.html)); }'],
    ['a selector factory', "go() { this.store.select(selectField('x')).subscribe((v) => sink(v)); }"],
  ])('follows a dispatched payload to %s', async (_name, body) => {
    expectUrl((await run(body))[0]);
  });

  it('keeps unrelated fields and slices apart', async () => {
    const [title, vmTitle, lang] = await run(`go() {
      this.store.select(selectTitle).subscribe((v) => sink(v));
      this.store.select(selectVm).subscribe((vm) => sink(vm.title));
      this.store.select(selectMeta).subscribe((m) => sink(m.lang)); }`);
    for (const r of [title, vmTitle, lang]) expectConstant(r);
    expect(title!.constants.sort()).toEqual(['Untitled', 'ok']);
    const providers = `import { createReducer, on } from '@ngrx/store';\nexport const uiReducer = createReducer({ theme: 'dark' });\nexport const providers = [provideStore({ content: contentReducer, ui: uiReducer })];\n`;
    expectConstant((await run("go() { this.store.select((s: any) => s.ui.theme).subscribe((v) => sink(v)); }", DISPATCH, providers))[0]);
  });

  it('follows action groups into nested state and payload functions', async () => {
    const writer = 'export class Writer { store = inject(Store); go() { this.store.dispatch(ContentActions.setBio({ bio: location.hash })); this.store.dispatch(withTag(window.name, "ok")); } }\n';
    const [bio, lang, title] = await run(`go() {
      this.store.select(selectMeta).subscribe((m) => { sink(m.bio); sink(m.lang); });
      this.store.select(selectTitle).subscribe((v) => sink(v)); }`, writer);
    expect(kinds(bio)).toEqual(['url']);
    expect(bio!.unresolved.map((u) => u.reason)).toEqual([]);
    expectConstant(lang);
    expectConstant(title); // only the second argument reaches `title`
  });

  it('is constant for constant payloads and sanitized for sanitized ones', async () => {
    const body = 'go() { this.store.select(selectHtml).subscribe((v) => sink(v)); }';
    const writer = (v: string) => `export class Writer { store = inject(Store); go() { this.store.dispatch(loaded({ html: ${v}, id: 1 })); } }\n`;
    expectConstant((await run(body, writer("'<b>x</b>'")))[0]);
    const [clean] = await run(body, writer('DOMPurify.sanitize(location.hash)'));
    expect(clean!.flows).toEqual([]);
    expect(clean!.sanitized).toHaveLength(1);
  });

  it('follows actions created in effects and payloads read through ofType()', async () => {
    const effects = `import { Actions, createEffect, ofType } from '@ngrx/effects';\nimport { HttpClient } from '@angular/common/http';
export class Effects { actions$ = inject(Actions); http = inject(HttpClient);
  load$ = createEffect(() => this.actions$.pipe(ofType(ContentActions.reset), exhaustMap(() => this.http.get<{ html: string }>('/api').pipe(map((r) => loaded({ html: r.html, id: 1 }))))));
  log$ = createEffect(() => this.actions$.pipe(ofType(ContentActions.setBio), map(({ bio }) => sink(bio))));
  go() { inject(Store).dispatch(ContentActions.setBio({ bio: location.hash })); } }\n`;
    const [log, html] = await run('go() { this.store.select(selectHtml).subscribe((v) => sink(v)); }', effects);
    expectUrl(log);
    expect(kinds(html)).toEqual(['http-response']);
  });

  it('models createFeature() selectors, extra selectors and provideState()', async () => {
    const feature = `${STATE}export const contentFeature = createFeature({ name: 'content', reducer: contentReducer, extraSelectors: ({ selectHtml, selectTitle }) => ({ selectBold: createSelector(selectHtml, (h) => '<b>' + h), selectName: createSelector(selectTitle, (t) => t) }) });
export const { selectContentState } = contentFeature;\n`;
    const [field, state, bold, name, title] = await run(`go() {
      this.store.select(fromContent.contentFeature.selectHtml).subscribe((v) => sink(v));
      this.store.select(fromContent.selectContentState).subscribe((s) => sink(s.html));
      this.store.select(fromContent.contentFeature.selectBold).subscribe((v) => sink(v));
      this.store.select(fromContent.contentFeature.selectName).subscribe((v) => sink(v));
      this.store.select((s: any) => s.content.title).subscribe((v) => sink(v)); }`, DISPATCH, 'export const providers = [provideState(fromContent.contentFeature)];\n', feature);
    for (const r of [field, state, bold]) expectUrl(r);
    for (const r of [name, title]) expectConstant(r);
  });

  it('models StoreModule, wrapped reducers and combineReducers()', async () => {
    const providers = `import { combineReducers } from '@ngrx/store';
export function wrapped(state: any, action: any) { return contentReducer(state, action); }
export const modules = [StoreModule.forRoot({}), StoreModule.forFeature('content', wrapped), StoreModule.forFeature('nested', combineReducers({ inner: contentReducer }))];\n`;
    const [a, b, c] = await run(`go() {
      this.store.select(selectHtml).subscribe((v) => sink(v));
      this.store.select((s: any) => s.nested.inner.html).subscribe((v) => sink(v));
      this.store.select((s: any) => s.nested.inner.title).subscribe((v) => sink(v)); }`, DISPATCH, providers);
    expectUrl(a);
    expectUrl(b);
    expectConstant(c);
  });

  it('leaves everything outside the subset unresolved', async () => {
    const reasons = async (body: string, providers = PROVIDERS, extra = DISPATCH) => {
      const [r] = await run(body, extra, providers);
      expect(r!.constant).toBe(false);
      return r!.unresolved.map((u) => u.reason).join('\n');
    };
    const html = 'go() { this.store.select(selectHtml).subscribe((v) => sink(v)); }';
    expect(await reasons(html, '')).toMatch(/slice 'content' has no visible reducer/);
    expect(await reasons(html, PROVIDERS, '')).toMatch(/action loaded is not dispatched in visible code/);
    expect(await reasons(html, 'export function hand(s: any, a: any) { switch (a.type) { default: return s; } }\nexport const providers = [provideStore({ content: hand })];\n')).toMatch(/unsupported: NgRx reducer not built with createReducer/);
    expect(await reasons(html, 'export const providers = [provideStore({ content: contentReducer }, { metaReducers: [] })];\n')).toMatch(/unsupported: NgRx meta-reducers/);
    expect(await reasons('go(sel: any) { this.store.select(sel).subscribe((v) => sink(v)); }')).toMatch(/unsupported: NgRx selector expression/);
  });

  it('does not model a project class named Store', async () => {
    const [r] = await traceSink({ 'a.ts': `${ANGULAR}export class Store { select(k: string) { return map; } }\nexport class R { store = inject(Store); go() { this.store.select('x').subscribe((v) => sink(v)); } }` });
    expect(r!.flows).toEqual([]);
    expect(r!.constant).toBe(false);
  });
});

describe('@ngrx/signals', () => {
  const IMPORT = `${ANGULAR}import { getState, patchState, signalState, signalStore, signalStoreFeature, withComputed, withHooks, withMethods, withProps, withState } from '@ngrx/signals';\n`;
  const STORE = `export const ContentStore = signalStore({ providedIn: 'root' },
  withState({ html: '', title: 'T', filter: { query: '', order: 'asc' } }),
  withComputed(({ html, title }) => ({ bold: computed(() => '<b>' + html() + '</b>'), caption: () => title() + '!' })),
  withMethods((store) => ({
    setHtml(html: string) { patchState(store, { html }); },
    setQuery: (query: string) => patchState(store, (s) => ({ filter: { ...s.filter, query } })),
    wrap(v: string) { return '<i>' + v + '</i>'; },
  })));
`;
  const run = (body: string, extra = '', store = STORE) => traceSink({ 'a.ts': `${IMPORT}${store}${extra}export class C { store = inject(ContentStore); ${body} }` });

  it('follows patchState() through a store method to state and computed signals', async () => {
    const [html, bold, title, caption] = await run('write() { this.store.setHtml(location.hash); } go() { sink(this.store.html()); sink(this.store.bold()); sink(this.store.title()); sink(this.store.caption()); }');
    expectUrl(html);
    expectUrl(bold);
    expectConstant(title);
    expectConstant(caption);
  });

  it('follows nested state and updater functions', async () => {
    const [query, order, whole] = await run('write() { this.store.setQuery(location.hash); } go() { sink(this.store.filter.query()); sink(this.store.filter.order()); sink(this.store.filter().query); }');
    expectUrl(query);
    expectConstant(order);
    expectUrl(whole);
  });

  it('follows return values of store methods and destructured members', async () => {
    const [ret, destructured] = await run('write() { this.store.setHtml(window.name); } go() { sink(this.store.wrap(location.hash)); const { html } = this.store; sink(html()); }');
    expectUrl(ret);
    expect(kinds(destructured)).toEqual(['window-name']);
  });

  it('is constant without tainted writes and sanitized for sanitized ones', async () => {
    expectConstant((await run("write() { this.store.setHtml('<b>x</b>'); } go() { sink(this.store.html()); }"))[0]);
    const [clean] = await run('write() { this.store.setHtml(DOMPurify.sanitize(location.hash)); } go() { sink(this.store.html()); }');
    expect(clean!.flows).toEqual([]);
    expect(clean!.sanitized).toHaveLength(1);
  });

  it('expands custom features, hooks, state factories and class stores', async () => {
    const store = `export function withContent() { return signalStoreFeature(withState(() => ({ html: '', title: 'T' })), withMethods((s) => ({ setHtml(v: string) { patchState(s, { html: v }); } }))); }
const setTitle = (title: string) => ({ title });
export class ContentStore extends signalStore(withContent(), withHooks({ onInit(store) { patchState(store, setTitle(window.name)); } })) {}
`;
    const [html, title] = await run('write() { this.store.setHtml(location.hash); } go() { sink(this.store.html()); sink(this.store.title()); }', '', store);
    expectUrl(html);
    expect(kinds(title)).toEqual(['window-name']);
  });

  it('models signalState()', async () => {
    const [html, title] = await traceSink({ 'a.ts': `${IMPORT}export class C { state = signalState({ html: '', title: 'T' }); write() { patchState(this.state, { html: location.hash }); } go() { sink(this.state.html()); sink(this.state.title()); } }` });
    expectUrl(html);
    expectConstant(title);
  });

  it('follows templates that call store methods and read store signals', async () => {
    const component = `@Component({ selector: 'app-child', template: '' }) export class Child { html = input(''); show() { sink(this.html()); } }
@Component({ selector: 'app-p', imports: [Child], template: '<button (click)="store.setHtml(v)"></button><app-child [html]="store.bold()" />' }) export class P { store = inject(ContentStore); v = location.hash; }
`;
    expectUrl((await run('', component))[0]);
  });

  it('reports features and updaters outside the model as unsupported', async () => {
    const store = `import { withEntities, setAllEntities } from '@ngrx/signals/entities';
export const ContentStore = signalStore(withState({ html: '' }), withEntities<{ id: number }>(), withMethods((s) => ({ load(x: any) { patchState(s, setAllEntities(x)); } })));\n`;
    const [r] = await run('go() { sink(this.store.html()); }', '', store);
    expect(r!.constant).toBe(false);
    expect(r!.unresolved.map((u) => u.reason)).toEqual(expect.arrayContaining(['unsupported: signalStore state updater', 'unsupported: signalStore feature outside the model']));
  });

  it('does not confuse two stores', async () => {
    const other = "export const Other = signalStore(withState({ html: 'o' }), withMethods((store) => ({ setHtml(html: string) { patchState(store, { html }); } })));\n";
    const [mine, theirs] = await run('other = inject(Other); write() { this.other.setHtml(location.hash); } go() { sink(this.store.html()); sink(this.other.html()); }', other);
    expect(mine!.flows).toEqual([]);
    expectUrl(theirs);
  });
});

describe('end to end', () => {
  it('reports NGB001 and NGB003 for route → store → parent → child → sink', async () => {
    const config = await resolveConfig({ extends: [], rules: { NGB001: 'error', NGB003: 'error' }, minConfidence: 'high' }, { cwd: ROOT });
    const files = (field: string) => ({
      'store.ts': `import { patchState, signalStore, withMethods, withState } from '@ngrx/signals';
export const PageStore = signalStore({ providedIn: 'root' }, withState({ body: '', title: 'Page' }), withMethods((store) => ({ show(body: string) { patchState(store, { body }); } })));`,
      'child.ts': `${ANGULAR}import { DomSanitizer } from '@angular/platform-browser';
@Component({ selector: 'app-body', template: '<p [innerHTML]="safe()"></p>' }) export class Body { html = input.required<string>(); s = inject(DomSanitizer); el: ElementRef<HTMLElement> = inject(ElementRef);
  safe = computed(() => this.s.bypassSecurityTrustHtml(this.html())); ngOnInit() { this.el.nativeElement.innerHTML = this.html(); } }`,
      'page.ts': `${ANGULAR}import { PageStore } from './store';\nimport { Body } from './child';
@Component({ selector: 'app-page', imports: [Body], template: '<app-body [html]="store.${field}()" />' }) export class Page { store = inject(PageStore); route = inject(ActivatedRoute);
  ngOnInit() { this.route.queryParamMap.subscribe((p) => this.store.show(p.get('body') ?? '')); } }`,
    });
    const ids = async (field: string) => (await scan({ cwd: ROOT, config, rules: builtinRules, files: files(field) })).findings.map((f) => f.ruleId);
    expect(await ids('body')).toEqual(['NGB001', 'NGB003']);
    expect(await ids('title')).toEqual([]);
  });
});
