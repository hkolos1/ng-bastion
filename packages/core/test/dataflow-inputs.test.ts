import { describe, expect, it } from 'vitest';
import { resolveConfig } from '@ngbastion/config';
import { builtinRules } from '../../rules/src/index.js';
import { scan } from '../src/index.js';
import { ROOT, traceSink } from './helpers.js';

const CORE = `import { Component, Directive, EventEmitter, Input, NgModule, Output, Pipe, computed, inject, input, model, output, signal } from '@angular/core';
import { ActivatedRoute } from '@angular/router';
declare function sink(v: unknown): void;
`;
type Trace = Awaited<ReturnType<typeof traceSink>>[number];
const kinds = (r: Trace | undefined) => r!.flows.map((f) => f.source.kind);

/** A child whose `html` input reaches the sink, and a parent with `template` and `body`. */
const family = (child: string, template: string, body = '', extra = '') => ({
  'child.ts': `${CORE}@Component({ selector: 'app-child', template: '' }) export class Child { ${child} }`,
  'parent.ts': `${CORE}import { Child } from './child';\n${extra}
@Component({ selector: 'app-parent', imports: [Child], template: \`${template}\` }) export class Parent { route = inject(ActivatedRoute); ${body} }`,
});
const DECORATED = '@Input() html = ""; show() { sink(this.html); }';
const SIGNAL = 'html = input<string>(""); show() { sink(this.html()); }';

describe('component inputs: declarations', () => {
  it.each([
    ['@Input()', DECORATED],
    ['input()', SIGNAL],
    ['input.required()', 'html = input.required<string>(); show() { sink(this.html()); }'],
    ['model()', 'html = model(""); show() { sink(this.html()); }'],
    ['computed over input()', 'html = input(""); full = computed(() => "<p>" + this.html()); show() { sink(this.full()); }'],
    ['@Input() setter', 'private v = ""; @Input() set html(x: string) { this.v = x; } show() { sink(this.v); }'],
    ['@Input() getter/setter pair', 'private v = ""; @Input() get html() { return this.v; } set html(x: string) { this.v = x; } show() { sink(this.html); }'],
  ])('follows %s to the parent binding across files', async (_name, child) => {
    const [r] = await traceSink(family(child, '<app-child [html]="bio" />', 'bio = location.hash;'));
    expect(kinds(r)).toEqual(['url']);
    expect(r!.unresolved).toEqual([]);
    const step = r!.flows[0]!.steps.find((s) => s.description.includes("bound to input 'html' of Child by Parent"))!;
    expect(step.location.file).toMatch(/parent\.ts$/);
    expect(r!.flows[0]!.approximations).toEqual([]);
    expect(r!.flows[0]!.confidence).toBe('high');
  });

  it.each([
    ['decorator string', '@Input("content") html = ""; show() { sink(this.html); }'],
    ['decorator object', '@Input({ alias: "content", required: true }) html!: string; show() { sink(this.html); }'],
    ['signal option', 'html = input("", { alias: "content" }); show() { sink(this.html()); }'],
  ])('honours an alias (%s)', async (_name, child) => {
    const [aliased] = await traceSink(family(child, '<app-child [content]="bio" />', 'bio = location.hash;'));
    expect(kinds(aliased)).toEqual(['url']);
    const [own] = await traceSink(family(child, '<app-child [html]="bio" />', 'bio = location.hash;'));
    expect(own!.flows).toEqual([]);
    expect(own!.unresolved[0]!.reason).toMatch(/not visible/);
  });

  it('honours inputs declared in metadata and inherited inputs', async () => {
    const [metadata, inherited] = await traceSink({
      'a.ts': `${CORE}
@Component({ selector: 'app-m', inputs: ['html: content'], template: '' }) export class M { html!: string; show() { sink(this.html); } }
@Directive() export class Shared { @Input() text = ''; go() { sink(this.text); } }
@Component({ selector: 'app-derived', template: '' }) export class Derived extends Shared {}
@Component({ selector: 'app-p', imports: [M, Derived], template: '<app-m [content]="v" /><app-derived [text]="v" />' }) export class P { v = location.hash; }`,
    });
    expect(kinds(metadata)).toEqual(['url']);
    expect(kinds(inherited)).toEqual(['url']);
  });

  it('applies input transforms', async () => {
    const child = (t: string) => `html = input('', { transform: ${t} }); show() { sink(this.html()); }`;
    const tpl = '<app-child [html]="bio" />';
    const body = 'bio = location.hash;';
    const [project] = await traceSink(family(child('(v: string) => v.trim()'), tpl, body));
    expect(kinds(project)).toEqual(['url']);
    expect(project!.flows[0]!.steps.some((s) => s.description === 'input transform')).toBe(true);
    const [constant] = await traceSink(family(child('(v: string) => v === "a" ? "A" : "B"'), tpl, body));
    expect(constant!.constant).toBe(true);
    const [bool] = await traceSink({ ...family(DECORATED, tpl, body), 'child.ts': `${CORE}import { booleanAttribute } from '@angular/core';
@Component({ selector: 'app-child', template: '' }) export class Child { @Input({ transform: booleanAttribute }) html = false; show() { sink(this.html); } }` });
    expect(bool!.constant).toBe(true);
  });

  it('reads ngOnChanges currentValue', async () => {
    const [r] = await traceSink(family("@Input() html = ''; ngOnChanges(changes: any) { sink(changes['html'].currentValue); }", '<app-child [html]="bio" />', 'bio = location.hash;'));
    expect(kinds(r)).toEqual(['url']);
  });
});

describe('component inputs: resolution of the parent', () => {
  it('stays unresolved for a component without a visible parent', async () => {
    for (const child of [DECORATED, SIGNAL]) {
      const [r] = await traceSink({ 'child.ts': family(child, '')['child.ts'] });
      expect(r!.flows).toEqual([]);
      expect(r!.constant).toBe(false);
      expect(r!.unresolved[0]!.reason).toMatch(/supplied by a parent binding that is not visible/);
    }
  });

  it('is constant when every parent is constant', async () => {
    const [r] = await traceSink(family(SIGNAL, '<app-child html="<b>static</b>" /><app-child [html]="title" /><app-child [html]="\'lit\' + 1" />', "readonly title = 'T';"));
    expect(r!.constant).toBe(true);
    expect(r!.constants).toEqual(expect.arrayContaining(['<b>static</b>', 'T', 'lit']));
  });

  it('reports sanitized parents as sanitized for the matching context only', async () => {
    const files = family(DECORATED, '<app-child [html]="clean()" />', 'clean() { return DOMPurify.sanitize(location.hash); }', "import DOMPurify from 'dompurify';");
    const [html] = await traceSink(files, 'html');
    expect(html!.flows).toEqual([]);
    expect(html!.sanitized).toHaveLength(1);
    const [url] = await traceSink(files, 'url');
    expect(kinds(url)).toEqual(['url']);
  });

  it('unions several parents', async () => {
    const files = family(DECORATED, '<app-child [html]="a" /><app-child [html]="b" />', 'a = "x"; b = window.name;');
    const [r] = await traceSink({ ...files, 'other.ts': `${CORE}import { Child } from './child';\n@Component({ selector: 'o', imports: [Child], template: '<app-child [html]="v" />' }) export class Other { v = location.hash; }` });
    expect(kinds(r).sort()).toEqual(['url', 'window-name']);
    expect(r!.constants).toContain('x');
  });

  it('honours standalone imports: same selector, different component', async () => {
    const child = (name: string) => `${CORE}@Component({ selector: 'app-card', template: '' }) export class ${name} { @Input() html = ''; show() { sink(this.html); } }`;
    const [a, b] = await traceSink({
      'a.ts': child('CardA'),
      'b.ts': child('CardB'),
      'p.ts': `${CORE}import { CardA } from './a';\nimport { CardB } from './b';\nconst SHARED = [CardB];
@Component({ selector: 'p1', imports: [CardA], template: '<app-card [html]="v" />' }) export class P1 { v = location.hash; }
@Component({ selector: 'p2', imports: [...SHARED], template: '<app-card [html]="v" />' }) export class P2 { v = 'safe'; }`,
    });
    expect(kinds(a)).toEqual(['url']);
    expect(b!.constant).toBe(true);
  });

  it('resolves NgModule declarations and exports', async () => {
    const child = (name: string) => `${CORE}@Component({ selector: 'app-card', standalone: false, template: '' }) export class ${name} { @Input() html = ''; show() { sink(this.html); } }`;
    const [a, b] = await traceSink({
      'a.ts': `${child('CardA')}\n@NgModule({ declarations: [CardA], exports: [CardA] }) export class ModA {}`,
      'b.ts': `${child('CardB')}\n@NgModule({ declarations: [CardB] }) export class ModB {}`,
      'p.ts': `${CORE}import { ModA } from './a';\nimport { ModB } from './b';
@Component({ selector: 'p1', standalone: false, template: '<app-card [html]="v" />' }) export class P1 { v = location.hash; }
@NgModule({ declarations: [P1], imports: [ModA, ModB] }) export class Main {}`,
    });
    expect(kinds(a)).toEqual(['url']);
    expect(b!.flows).toEqual([]); // ModB does not export its card
    expect(b!.unresolved[0]!.reason).toMatch(/not visible/);
  });

  it('lowers confidence when the component behind an element is ambiguous', async () => {
    const child = (name: string) => `${CORE}@Component({ selector: 'app-card', template: '' }) export class ${name} { @Input() html = ''; show() { sink(this.html); } }`;
    const [a] = await traceSink({ 'a.ts': child('A'), 'b.ts': child('B'), 'p.ts': `${CORE}@Component({ selector: 'p', template: '<app-card [html]="v" />' }) export class P { v = location.hash; }` });
    expect(a!.flows[0]!.approximations).toContain('several components match this element');
    expect(a!.flows[0]!.confidence).toBe('medium');
  });

  it('matches attribute directives by their full selector', async () => {
    const [r, other] = await traceSink({
      'a.ts': `${CORE}
@Directive({ selector: 'div[appRaw]' }) export class Raw { @Input() appRaw = ''; show() { sink(this.appRaw); } }
@Directive({ selector: '[appOther]:not(section)' }) export class OtherDir { @Input() appOther = ''; show() { sink(this.appOther); } }
@Component({ selector: 'p', imports: [Raw, OtherDir], template: '<div [appRaw]="v"></div><span [appRaw]="w"></span><section [appOther]="v"></section><b *appOther="k"></b>' })
export class P { v = location.hash; w = window.name; k = 'const'; }`,
    });
    expect(kinds(r)).toEqual(['url']);
    expect(other!.constant).toBe(true);
  });

  it('ignores attr., class. and style. bindings and other inputs', async () => {
    const [r] = await traceSink(family(DECORATED, '<app-child [attr.html]="bio" [class.html]="bio" [other]="bio" html="ok" />', 'bio = location.hash;'));
    expect(r!.constant).toBe(true);
  });

  it.each([
    ['hostDirectives', "@Component({ selector: 'host', template: '', hostDirectives: [{ directive: Child, inputs: ['html: content'] }] }) export class Host {}", /exposed through hostDirectives of Host/],
    ['inputBinding()', "import { inputBinding, ViewContainerRef } from '@angular/core'; export class D { vcr = inject(ViewContainerRef); go(v: string) { this.vcr.createComponent(Child, { bindings: [inputBinding('html', () => v)] }); } }", /set through inputBinding/],
    ['router input binding', "import { provideRouter, withComponentInputBinding } from '@angular/router'; export const p = provideRouter([{ path: 'x', component: Child }], withComponentInputBinding());", /set by the router/],
    ['a lazy route', "import { provideRouter, withComponentInputBinding } from '@angular/router'; export const p = provideRouter([{ path: 'x', loadComponent: () => import('./child').then((m) => m.Child) }], withComponentInputBinding());", /set by the router/],
  ])('does not call an input constant when it can also be set through %s', async (_name, extra, reason) => {
    const [r] = await traceSink(family(SIGNAL, '<app-child html="ok" />', '', extra));
    expect(r!.constant).toBe(false);
    expect(r!.unresolved.map((u) => u.reason)).toEqual([expect.stringMatching(reason)]);
  });

  it.each([
    ['a host directive that does not expose the input', "@Component({ selector: 'host', template: '', hostDirectives: [Child] }) export class Host {}"],
    ['inputBinding() of another component', "import { inputBinding, ViewContainerRef } from '@angular/core'; @Component({ selector: 'o', template: '' }) export class Other { html = input(''); } export class D { vcr = inject(ViewContainerRef); go(v: string) { this.vcr.createComponent(Other, { bindings: [inputBinding('html', () => v)] }); } }"],
    ['a route without input binding', "import { provideRouter } from '@angular/router'; export const p = provideRouter([{ path: 'x', component: Child }]);"],
  ])('keeps an input constant next to %s', async (_name, extra) => {
    const [r] = await traceSink(family(SIGNAL, '<app-child html="ok" />', '', extra));
    expect(r!.constant).toBe(true);
  });

  it('terminates on recursive components', async () => {
    const [r] = await traceSink({
      'a.ts': `${CORE}@Component({ selector: 'app-tree', template: '<app-tree [html]="html" /><app-tree [html]="wrap(html)" />' }) export class Tree { @Input() html = ''; wrap(v: string) { return '<i>' + v; } show() { sink(this.html); } }
@Component({ selector: 'p', imports: [Tree], template: '<app-tree [html]="v" />' }) export class P { v = location.hash; }`,
    });
    expect(kinds(r)).toEqual(['url']);
    expect(r!.truncated).toBe(false);
  });

  it('reports a truncated trace when an input has more bindings than maxCallSites', async () => {
    const [r] = await traceSink(family(DECORATED, '<app-child [html]="v" />'.repeat(30), 'v = location.hash;'));
    expect(kinds(r)).toEqual(['url']);
    expect(r!.truncated).toBe(true);
  });
});

describe('component inputs: template expressions', () => {
  const run = async (expr: string, body: string, extra = '') => (await traceSink(family(DECORATED, `<app-child [html]="${expr}" />`, body, extra)))[0]!;

  it.each([
    ['signal call', 'bio()', 'bio = signal(location.hash);'],
    ['computed signal', 'bio()', 'src = signal(location.hash); bio = computed(() => this.src());'],
    ['method with arguments', "fmt(bio, 'x')", 'bio = location.hash; fmt(v: string, k: string) { return k + v; }'],
    ['property chain', 'user.profile.bio', 'user: { profile: { bio: string } } = JSON.parse(location.hash);'],
    ['safe navigation', 'user?.profile?.bio', 'user?: { profile?: { bio: string } } = JSON.parse(location.hash);'],
    ['keyed read', "user['bio']", 'user = { bio: location.hash };'],
    ['conditional', "on ? bio : 'none'", 'on = true; bio = location.hash;'],
    ['nullish and non-null', "(bio ?? 'none')!", 'bio = location.hash;'],
    ['string method', 'bio.trim().slice(1)', 'bio = location.hash;'],
    ['$any and concatenation', "'<b>' + $any(bio)", 'bio = location.hash;'],
    ['template literal', '\\`<b>\\${bio}</b>\\`', 'bio = location.hash;'],
    ['router snapshot', "route.snapshot.queryParams['q']", ''],
    ['router paramMap', "route.snapshot.paramMap.get('q')", ''],
    ['async pipe on a router observable', 'route.fragment | async', ''],
    ['async pipe on a project observable', 'bio$ | async', 'bio$ = this.route.queryParams.pipe(map((p) => p["q"]));'],
    ['async pipe on a promise', 'bio$ | async', 'bio$: Promise<string> = Promise.resolve(location.hash);'],
    ['text pipe', 'bio | uppercase', 'bio = location.hash;'],
  ])('resolves %s', async (_name, expr, body) => {
    const r = await run(expr, body, "import { map } from 'rxjs';");
    expect(kinds(r)).toEqual(['url']);
    expect(r.flows[0]!.confidence).toBe('high');
  });

  it('interpolated attributes', async () => {
    const [r] = await traceSink(family(DECORATED, '<app-child html="Hi {{ bio }}!" />', 'bio = location.hash;'));
    expect(kinds(r)).toEqual(['url']);
    expect(r!.constants).toContain('Hi !');
  });

  it('keeps fields of an object literal apart', async () => {
    const r = await run('state.safe', "state = { safe: 'ok', bad: location.hash };");
    expect(r.constant).toBe(true);
  });

  it('follows project pipes through transform() and approximates unknown pipes', async () => {
    const pipe = (body: string) => `@Pipe({ name: 'fmt' }) export class Fmt { transform(v: string, tag: string) { ${body} } }`;
    const child = '@Component({ selector: "app-child", template: "" }) export class Child { @Input() html = ""; show() { sink(this.html); } }';
    const one = async (body: string) => (await traceSink({ 'a.ts': `${CORE}${pipe(body)}\n${child}\n@Component({ selector: 'p', imports: [Fmt, Child], template: '<app-child [html]="bio | fmt: tag" />' }) export class P { bio = 'x'; tag = location.hash; }` }))[0]!;
    expect(kinds(await one('return "<" + tag + ">" + v;'))).toEqual(['url']);
    expect((await one('return v;')).constant).toBe(true);
    const unknown = await run('bio | translate', 'bio = location.hash;');
    expect(unknown.flows[0]!.approximations).toContain("unmodeled pipe 'translate'");
    expect(unknown.flows[0]!.confidence).toBe('medium');
    expect((await run('bio | date', 'bio = location.hash;')).constant).toBe(true);
  });

  it('reports what it cannot evaluate as unresolved', async () => {
    const r = await run('missing', '');
    expect(r.constant).toBe(false);
    expect(r.unresolved[0]!.reason).toMatch(/'missing' is not a visible member of Parent/);
    const cmp = await run('a === b', 'a = location.hash; b = 1;');
    expect(cmp.constant).toBe(true);
  });
});

describe('component inputs: template contexts', () => {
  const run = async (template: string, body = '') => (await traceSink(family(DECORATED, template, body)))[0]!;
  const TAINT = 'items = [location.hash]; user = { bio: location.hash }; safe = "s";';

  it.each([
    ['@if alias', '@if (user; as u) { <app-child [html]="u.bio" /> }'],
    ['@for item', '@for (i of items; track $index) { <app-child [html]="i" /> }'],
    ['@let', '@let h = user.bio; <app-child [html]="h" />'],
    ['@switch', '@switch (safe) { @case ("a") { <app-child [html]="user.bio" /> } }'],
    ['@defer', '@defer { <app-child [html]="user.bio" /> }'],
    ['*ngIf as', '<app-child *ngIf="user as u" [html]="u.bio" />'],
    ['*ngFor', '<div *ngFor="let i of items; let n = index"><app-child [html]="i" /></div>'],
    ['outlet context', '<ng-container *ngTemplateOutlet="t; context: { $implicit: user.bio, k: safe }" /><ng-template #t let-x><app-child [html]="x" /></ng-template>'],
    ['outlet context key', '<ng-container [ngTemplateOutlet]="t" [ngTemplateOutletContext]="{ k: user.bio }" /><ng-template #t let-x="k"><app-child [html]="x" /></ng-template>'],
  ])('resolves %s', async (_name, template) => {
    expect(kinds(await run(template, TAINT))).toEqual(['url']);
  });

  it('does not confuse a template variable with a member of the same name, or $index with the item', async () => {
    const shadow = await run('@for (bio of names; track bio) { <app-child [html]="bio" /> }', "names = ['a']; bio = location.hash;");
    expect(shadow.constant).toBe(true);
    const index = await run('@for (i of items; track i; let n = $index) { <app-child [html]="n" /> }', TAINT);
    expect(index.constant).toBe(true);
    const own = await run('@for (bio of names; track bio) { <app-child [html]="this.bio" /> }', "names = ['a']; bio = location.hash;");
    expect(kinds(own)).toEqual(['url']);
  });

  it('keeps other context keys of an outlet apart and leaves unrendered templates unresolved', async () => {
    const other = await run('<ng-container *ngTemplateOutlet="t; context: { a: user.bio, b: safe }" /><ng-template #t let-x="b"><app-child [html]="x" /></ng-template>', TAINT);
    expect(other.constant).toBe(true);
    const none = await run('<ng-template #t let-x><app-child [html]="x" /></ng-template>', TAINT);
    expect(none.flows).toEqual([]);
    expect(none.unresolved[0]!.reason).toMatch(/supplied by the code that renders the template/);
  });

  it('treats the value of a referenced <input> as user input', async () => {
    const r = await run('<input #q><app-child [html]="q.value" />');
    expect(kinds(r)).toEqual(['user-input']);
  });
});

describe('component inputs: locations', () => {
  it('points at the binding and expression in an external template', async () => {
    const [r] = await traceSink({
      'child.ts': family(DECORATED, '')['child.ts'],
      'parent.html': '<section>\n  <p>x</p>\n  <app-child\n    [html]="fmt(bio)" />\n</section>\n',
      'parent.ts': `${CORE}import { Child } from './child';\n@Component({ selector: 'p', imports: [Child], templateUrl: './parent.html' }) export class P { bio = location.hash; fmt(v: string) { return v; } }`,
    });
    const steps = r!.flows[0]!.steps.filter((s) => s.location.file.endsWith('parent.html'));
    expect(steps.find((s) => s.kind === 'template')!.location).toMatchObject({ line: 4, column: 5, endLine: 4 });
    expect(steps.find((s) => s.kind === 'return')!.location).toMatchObject({ line: 4, column: 13, endColumn: 21 });
  });

  it('points into an inline template', async () => {
    const files = family(DECORATED, '\n  <app-child [html]="bio" />\n', 'bio = location.hash;');
    const [r] = await traceSink(files);
    const step = r!.flows[0]!.steps.find((s) => s.kind === 'template')!;
    expect(files['parent.ts'].split('\n')[step.location.line - 1]!.slice(step.location.column - 1, step.location.endColumn - 1)).toBe('[html]="bio"');
  });
});

describe('two-way bindings, outputs and setInput()', () => {
  it('follows [(x)] from parent to child and from child to parent', async () => {
    const [child, parent] = await traceSink({
      'child.ts': `${CORE}@Component({ selector: 'app-child', template: '' }) export class Child { html = model(''); show() { sink(this.html()); } push() { this.html.set(window.name); } }`,
      'parent.ts': `${CORE}import { Child } from './child';\n@Component({ selector: 'p', imports: [Child], template: '<app-child [(html)]="bio" />' }) export class P { bio = signal(location.hash); show() { sink(this.bio()); } }`,
    });
    expect(kinds(child).sort()).toEqual(['url', 'window-name']);
    expect(kinds(parent).sort()).toEqual(['url', 'window-name']);
  });

  it('does not call a two-way binding on a project component user input', async () => {
    const [r] = await traceSink({
      'a.ts': `${CORE}@Component({ selector: 'app-child', template: '' }) export class Child { html = model(''); go() { this.html.set('fixed'); } }
@Component({ selector: 'p', imports: [Child], template: '<app-child [(html)]="bio" />' }) export class P { bio = 'x'; show() { sink(this.bio); } }`,
    });
    expect(r!.constant).toBe(true);
  });

  it('treats [(ngModel)] on a signal as user input', async () => {
    const [r] = await traceSink({ 'a.ts': `${CORE}@Component({ selector: 'p', template: '<input [(ngModel)]="q">' }) export class P { q = signal(''); show() { sink(this.q()); } }` });
    expect(kinds(r)).toEqual(['user-input']);
  });

  it.each([
    ['output()', 'saved = output<string>();', 'saved'],
    ['output() alias', "other = output<string>({ alias: 'saved' });", 'other'],
    ['@Output() EventEmitter', '@Output() saved = new EventEmitter<string>();', 'saved'],
  ])('follows %s emits into the parent handler', async (_name, decl, member) => {
    const files = (value: string, handler: string) => ({
      'a.ts': `${CORE}@Component({ selector: 'app-child', template: '' }) export class Child { ${decl} go() { this.${member}.emit(${value}); } }
@Component({ selector: 'p', imports: [Child], template: '<app-child (saved)="${handler}" />' }) export class P { bio = ''; on(v: string) { sink(v); } show() { sink(this.bio); } }`,
    });
    expect(kinds((await traceSink(files('location.hash', 'on($event)')))[0])).toEqual(['url']);
    expect(kinds((await traceSink(files('location.hash', 'bio = $event')))[1])).toEqual(['url']);
    expect((await traceSink(files("'fixed'", 'on($event)')))[0]!.constant).toBe(true);
  });

  it('follows emits written in the child template', async () => {
    const [r] = await traceSink({
      'a.ts': `${CORE}@Component({ selector: 'app-child', template: '<button (click)="saved.emit(v)"></button>' }) export class Child { v = location.hash; saved = output<string>(); }
@Component({ selector: 'p', imports: [Child], template: '<app-child (saved)="on($event)" />' }) export class P { on(v: string) { sink(v); } }`,
    });
    expect(kinds(r)).toEqual(['url']);
  });

  it('leaves $event of an unknown element unresolved', async () => {
    const [r] = await traceSink({ 'a.ts': `${CORE}@Component({ selector: 'p', template: '<x-lib (saved)="on($event)" />' }) export class P { on(v: string) { sink(v); } }` });
    expect(r!.flows).toEqual([]);
    expect(r!.unresolved[0]!.reason).toMatch(/\$event of the 'saved' event/);
  });

  it('follows componentRef.setInput() on a known component only', async () => {
    const child = `${CORE}import { ComponentRef, ViewContainerRef } from '@angular/core';\n@Component({ selector: 'c', template: '' }) export class Child { html = input(''); show() { sink(this.html()); } }\n`;
    const host = (body: string) => ({ 'a.ts': `${child}export class Host { vcr = inject(ViewContainerRef); ${body} }` });
    expect(kinds((await traceSink(host("open() { const ref = this.vcr.createComponent(Child); ref.setInput('html', location.hash); }")))[0])).toEqual(['url']);
    expect(kinds((await traceSink(host("ref!: ComponentRef<Child>; open() { this.ref.setInput('html', location.hash); }")))[0])).toEqual(['url']);
    const [unknown] = await traceSink(host("open(ref: any) { ref.setInput('html', location.hash); }"));
    expect(unknown!.flows).toEqual([]);
    expect(unknown!.unresolved.some((u) => u.reason.includes('could not be determined'))).toBe(true);
    const [other] = await traceSink(host("open() { const ref = this.vcr.createComponent(Child); ref.setInput('other', location.hash); }"));
    expect(other!.flows).toEqual([]);
  });
});

describe('end to end', () => {
  const run = async (files: Record<string, string>) => {
    const config = await resolveConfig({ extends: [], rules: { NGB001: 'error', NGB003: 'error' }, minConfidence: 'medium' }, { cwd: ROOT });
    return (await scan({ cwd: ROOT, config, rules: builtinRules, files })).findings;
  };
  const files = (value: string) => ({
    'parent.ts': `${CORE}import { Middle } from './middle';\n@Component({ selector: 'app-root', imports: [Middle], templateUrl: './parent.html' }) export class Parent { private route = inject(ActivatedRoute); bio = signal(${value}); }`,
    'parent.html': '<app-middle [text]="bio()" />\n',
    'middle.ts': `${CORE}import { Child } from './child';\n@Component({ selector: 'app-middle', imports: [Child], template: '<app-child [html]="text()" />' }) export class Middle { text = input.required<string>(); }`,
    'child.ts': `${CORE}import { ElementRef } from '@angular/core';\nimport { DomSanitizer } from '@angular/platform-browser';
@Component({ selector: 'app-child', template: '<div [innerHTML]="trusted()"></div>' }) export class Child {
  html = input.required<string>();
  private s = inject(DomSanitizer);
  private el: ElementRef<HTMLElement> = inject(ElementRef);
  trusted = computed(() => this.s.bypassSecurityTrustHtml(this.html()));
  ngOnInit() { this.el.nativeElement.innerHTML = this.html(); }
}`,
  });

  it('reports NGB001 and NGB003 for route → parent → middle → child → sink', async () => {
    const findings = await run(files("this.route.snapshot.queryParamMap.get('bio')"));
    expect(findings.map((f) => [f.ruleId, f.confidence, f.location.file])).toEqual([['NGB001', 'high', 'child.ts'], ['NGB003', 'high', 'child.ts']]);
    const trace = findings[0]!.trace!;
    expect(trace[0]).toMatchObject({ kind: 'source', file: 'parent.ts' });
    expect(trace.filter((s) => s.kind === 'template').map((s) => s.file)).toEqual(['parent.html', 'middle.ts']);
    expect(trace.at(-1)).toMatchObject({ kind: 'sink', file: 'child.ts' });
  });

  it('stays silent when the parent value is constant', async () => {
    expect(await run(files("'<b>hello</b>'"))).toEqual([]);
  });
});
