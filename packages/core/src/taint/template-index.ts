import ts from 'typescript';
import {
  CssSelector,
  SelectorMatcher,
  createCssSelectorFromNode,
  type AST,
  type TmplAstBoundAttribute,
  type TmplAstTextAttribute,
} from '@angular/compiler';
import type { SourceLocation } from '@ngbastion/plugin-api';
import type { Index } from '../code-index.js';
import type { Symbols } from '../symbols.js';
import {
  BINDING_PROPERTY,
  BINDING_TWO_WAY,
  classDecorator,
  nodeAttributes,
  prop,
  type TemplateCall,
  type TemplateModel,
  type TemplateNode,
  type TemplateWrite,
} from '../templates.js';
import { locationOf, memberName, memberObject, nameOf, returnExpressions, skipOuter } from '../util.js';
import type { Arg } from './model.js';

export interface InputBinding {
  /** Public (aliased) input name. */
  name: string;
  child: string;
  parent: string;
  location: SourceLocation;
  /** Static attribute text, or the bound value. */
  value: string | Arg;
  approx?: string;
}

export interface InputInfo {
  alias: string;
  transform?: ts.Expression;
}

interface Usage {
  node: TemplateNode;
  directive: ts.ClassDeclaration;
  approx?: string;
}

/** Directives a template can use. `complete` is false when an import could not be resolved. */
interface CompilationScope {
  classes: Set<ts.ClassDeclaration>;
  complete: boolean;
}

const callName = (e: ts.Expression): string | undefined => {
  const callee = skipOuter(e);
  if (ts.isIdentifier(callee)) return callee.text;
  return ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression) ? `${callee.expression.text}.${callee.name.text}` : undefined;
};

/** `alias` option of the last object literal argument of `input()`, `output()`, `model()`. */
function optionOf(call: ts.CallExpression, name: string): ts.Expression | undefined {
  const last = call.arguments[call.arguments.length - 1];
  const obj = last && skipOuter(last);
  return obj && ts.isObjectLiteralExpression(obj) ? prop(obj, name) : undefined;
}

/**
 * Which directive a template node instantiates and what it binds. Everything is built on first
 * use: projects whose sinks never read an input do not pay for selector matching.
 */
export class TemplateIndex {
  constructor(readonly models: readonly TemplateModel[], private readonly index: Index, private readonly symbols: Symbols) {}

  // ---------------------------------------------------------------- directive metadata

  private readonly metaCache = new Map<ts.ClassDeclaration, ts.ObjectLiteralExpression | undefined>();
  private meta(cls: ts.ClassDeclaration): ts.ObjectLiteralExpression | undefined {
    if (!this.metaCache.has(cls)) this.metaCache.set(cls, classDecorator(cls, this.symbols, 'Component', 'Directive'));
    return this.metaCache.get(cls);
  }

  /** The class and its project base classes. */
  private lineage(cls: ts.ClassDeclaration): ts.ClassDeclaration[] {
    const out = [cls];
    for (let c: ts.ClassDeclaration | undefined = cls; c && out.length < 10;) {
      const base: ts.ExpressionWithTypeArguments | undefined = c.heritageClauses?.find((h) => h.token === ts.SyntaxKind.ExtendsKeyword)?.types[0];
      const decl: ts.Declaration | undefined = base && this.symbols.declarationOf(base.expression);
      c = decl && ts.isClassDeclaration(decl) && !out.includes(decl) ? decl : undefined;
      if (c) out.push(c);
    }
    return out;
  }

  /** `inputs: ['a', 'b: alias', { name, alias, transform }]` (and `outputs`). */
  private metadataAlias(cls: ts.ClassDeclaration, key: 'inputs' | 'outputs', name: string): InputInfo | undefined {
    const meta = this.meta(cls);
    const list = meta && prop(meta, key);
    if (!list || !ts.isArrayLiteralExpression(skipOuter(list))) return undefined;
    for (const el of (skipOuter(list) as ts.ArrayLiteralExpression).elements) {
      const e = skipOuter(el);
      if (ts.isStringLiteralLike(e)) {
        const [own, alias] = e.text.split(':').map((s) => s.trim());
        if (own === name) return { alias: alias || name };
      } else if (ts.isObjectLiteralExpression(e)) {
        const own = prop(e, 'name');
        if (!own || this.symbols.constantString(own) !== name) continue;
        const alias = prop(e, 'alias');
        const transform = prop(e, 'transform');
        return { alias: (alias && this.symbols.constantString(alias)) || name, ...(transform ? { transform } : {}) };
      }
    }
    return undefined;
  }

  private decorator(member: ts.Node, name: string): ts.CallExpression | undefined {
    if (!ts.canHaveDecorators(member)) return undefined;
    for (const d of ts.getDecorators(member) ?? []) {
      const call = d.expression;
      if (!ts.isCallExpression(call) || !ts.isIdentifier(call.expression) || call.expression.text !== name) continue;
      const origin = this.symbols.importOrigin(call.expression);
      if (!origin || origin.module === '@angular/core') return call;
    }
    return undefined;
  }

  /** Signal factory call (`input()`, `input.required()`, `model()`, `output()`) initializing a member. */
  private factory(member: ts.ClassElement, ...names: string[]): ts.CallExpression | undefined {
    const init = ts.isPropertyDeclaration(member) && member.initializer ? skipOuter(member.initializer) : undefined;
    if (!init || !ts.isCallExpression(init)) return undefined;
    const name = callName(init.expression);
    if (!name || !names.includes(name)) return undefined;
    const callee = skipOuter(init.expression);
    const base = ts.isPropertyAccessExpression(callee) ? skipOuter(callee.expression) : callee;
    const origin = ts.isIdentifier(base) ? this.symbols.importOrigin(base) : undefined;
    return !origin || ['@angular/core', '@angular/core/rxjs-interop'].includes(origin.module) ? init : undefined;
  }

  /** Input declared by member `name` of `cls` (either accessor of a pair). */
  inputOf(cls: ts.ClassDeclaration, name: string): InputInfo | undefined {
    for (const member of cls.members) {
      if (nameOf(member) !== name) continue;
      const signal = this.factory(member, 'input', 'input.required', 'model', 'model.required');
      if (signal) {
        const alias = optionOf(signal, 'alias');
        const transform = optionOf(signal, 'transform');
        return { alias: (alias && this.symbols.constantString(alias)) || name, ...(transform ? { transform } : {}) };
      }
      const call = this.decorator(member, 'Input');
      if (!call) continue;
      const arg = call.arguments[0] && skipOuter(call.arguments[0]);
      if (arg && ts.isObjectLiteralExpression(arg)) {
        const alias = prop(arg, 'alias');
        const transform = prop(arg, 'transform');
        return { alias: (alias && this.symbols.constantString(alias)) || name, ...(transform ? { transform } : {}) };
      }
      return { alias: (arg && this.symbols.constantString(arg)) || name };
    }
    return this.metadataAlias(cls, 'inputs', name);
  }

  /** Member of `directive` (or a base class) that emits the public output `event`. */
  private outputMember(directive: ts.ClassDeclaration, event: string): ts.PropertyDeclaration | undefined {
    for (const cls of this.lineage(directive)) {
      for (const member of cls.members) {
        const name = nameOf(member);
        if (!name || !ts.isPropertyDeclaration(member)) continue;
        const model = this.factory(member, 'model', 'model.required');
        if (model) {
          const alias = optionOf(model, 'alias');
          if (`${(alias && this.symbols.constantString(alias)) || name}Change` === event) return member;
          continue;
        }
        const signal = this.factory(member, 'output', 'outputFromObservable');
        const decorated = signal ? undefined : this.decorator(member, 'Output');
        const alias = signal ? optionOf(signal, 'alias') : decorated?.arguments[0];
        const declared = signal || decorated ? { alias: (alias && this.symbols.constantString(alias)) || name } : this.metadataAlias(cls, 'outputs', name);
        if (declared?.alias === event) return member;
      }
    }
    return undefined;
  }

  // ---------------------------------------------------------------- selector matching

  private usagesByClass?: Map<ts.ClassDeclaration, Usage[]>;
  private readonly directivesByNode = new Map<TemplateNode, Usage[]>();

  private buildUsages(): Map<ts.ClassDeclaration, Usage[]> {
    const usages = (this.usagesByClass = new Map<ts.ClassDeclaration, Usage[]>());
    const matcher = new SelectorMatcher<ts.ClassDeclaration>();
    const components = new Set(this.models.map((m) => m.cls));
    const lineages = new Map<ts.ClassDeclaration, ts.ClassDeclaration[]>();
    for (const cls of this.index.classes) {
      const meta = this.meta(cls);
      const selector = meta && prop(meta, 'selector');
      const text = selector && this.symbols.constantString(selector);
      if (!text) continue;
      try {
        matcher.addSelectables(CssSelector.parse(text), cls);
      } catch {
        continue; // invalid selector: the Angular compiler rejects the class
      }
      lineages.set(cls, this.lineage(cls));
    }
    if (!lineages.size) return usages;
    for (const model of this.models) {
      const scope = this.scopeOf(model.cls);
      for (const node of model.nodes) {
        let matched = new Set<ts.ClassDeclaration>();
        matcher.match(createCssSelectorFromNode(node.raw), (_, cls) => matched.add(cls));
        if (!matched.size) continue;
        if (scope?.complete) matched = new Set([...matched].filter((c) => scope.classes.has(c)));
        // An element hosts one component: prefer the one that is provably imported.
        const candidates = [...matched].filter((c) => components.has(c));
        const imported = candidates.filter((c) => scope?.classes.has(c));
        for (const directive of matched) {
          if (imported.length && components.has(directive) && !imported.includes(directive)) continue;
          const usage: Usage = { node, directive };
          if (!imported.length && candidates.length > 1 && components.has(directive)) usage.approx = 'several components match this element';
          push(this.directivesByNode, node, usage);
          for (const c of lineages.get(directive)!) push(usages, c, usage);
        }
      }
    }
    return usages;
  }

  /** Project directives instantiated on a node. */
  private directivesOn(node: TemplateNode): Usage[] {
    if (!this.usagesByClass) this.buildUsages();
    return this.directivesByNode.get(node) ?? [];
  }

  /** Members of project directives on `node` that emit `event`. */
  outputMembers(node: TemplateNode, event: string): { member: ts.PropertyDeclaration; approx?: string }[] {
    return this.directivesOn(node).flatMap((u) => {
      const member = this.outputMember(u.directive, event);
      return member ? [{ member, ...(u.approx ? { approx: u.approx } : {}) }] : [];
    });
  }

  private readonly scopes = new Map<ts.ClassDeclaration, CompilationScope | undefined>();
  private modules?: { declared: Map<ts.ClassDeclaration, ts.ObjectLiteralExpression> };

  /** Directives visible to a component template; undefined when neither `imports` nor a declaring NgModule is visible. */
  private scopeOf(cls: ts.ClassDeclaration): CompilationScope | undefined {
    if (this.scopes.has(cls)) return this.scopes.get(cls);
    this.scopes.set(cls, undefined);
    const meta = this.meta(cls);
    const imports = meta && prop(meta, 'imports');
    let scope: CompilationScope | undefined;
    if (imports) {
      scope = { classes: new Set([cls]), complete: true };
      this.expand(imports, scope, new Set());
    } else {
      const module = this.declaringModule(cls);
      if (module) {
        scope = { classes: new Set(), complete: true };
        for (const key of ['declarations', 'imports']) {
          const list = prop(module, key);
          if (list) this.expand(list, scope, new Set());
        }
      }
    }
    this.scopes.set(cls, scope);
    return scope;
  }

  private declaringModule(cls: ts.ClassDeclaration): ts.ObjectLiteralExpression | undefined {
    if (!this.modules) {
      this.modules = { declared: new Map() };
      for (const c of this.index.classes) {
        const meta = classDecorator(c, this.symbols, 'NgModule');
        const declarations = meta && prop(meta, 'declarations');
        if (!declarations) continue;
        const scope: CompilationScope = { classes: new Set(), complete: true };
        this.expand(declarations, scope, new Set());
        for (const d of scope.classes) this.modules.declared.set(d, meta);
      }
    }
    return this.modules.declared.get(cls);
  }

  /** Adds the directives and pipes an `imports` / `declarations` / `exports` expression makes available. */
  private expand(expression: ts.Expression, out: CompilationScope, seen: Set<ts.Node>): void {
    const e = skipOuter(expression);
    if (ts.isArrayLiteralExpression(e)) {
      for (const el of e.elements) this.expand(ts.isSpreadElement(el) ? el.expression : el, out, seen);
      return;
    }
    if (ts.isCallExpression(e)) {
      // `forwardRef(() => X)`, `SomeModule.forRoot(…)`
      const fn = e.arguments[0] && skipOuter(e.arguments[0]);
      const owner = memberObject(e.expression);
      if (callName(e.expression) === 'forwardRef' && fn && ts.isArrowFunction(fn)) for (const r of returnExpressions(fn)) this.expand(r, out, seen);
      else if (owner) this.expand(owner, out, seen);
      else out.complete = false;
      return;
    }
    const decl = this.symbols.declarationOf(e);
    if (!decl) {
      out.complete = false;
      return;
    }
    if (!this.symbols.isProjectNode(decl)) return; // installed package: exports no project class
    if (seen.has(decl)) return;
    seen.add(decl);
    if (ts.isClassDeclaration(decl)) {
      const module = classDecorator(decl, this.symbols, 'NgModule');
      if (!module) out.classes.add(decl);
      const exported = module && prop(module, 'exports');
      if (exported) this.expand(exported, out, seen);
    } else if (ts.isVariableDeclaration(decl) && decl.initializer) this.expand(decl.initializer, out, seen);
    else if (!(ts.isIdentifier(e) && this.symbols.importOrigin(e)?.module.startsWith('@angular/'))) out.complete = false;
  }

  // ---------------------------------------------------------------- queries

  /** Every visible place that supplies input `name` declared by `cls`. */
  inputBindings(cls: ts.ClassDeclaration, name: string, info: InputInfo): { bindings: InputBinding[]; opaque: { node: ts.Node; reason: string }[] } {
    const usages = this.usagesByClass ?? this.buildUsages();
    const bindings: InputBinding[] = [];
    for (const { node, directive, approx } of usages.get(cls) ?? []) {
      for (const a of nodeAttributes(node.raw)) {
        if (a.name !== info.alias) continue;
        const value = boundValue(a);
        if (value === undefined) continue;
        bindings.push({
          name: info.alias,
          child: directive.name?.text ?? 'component',
          parent: node.scope.model.component,
          location: node.scope.model.locate(a.sourceSpan),
          value: typeof value === 'string' ? value : { ast: value, scope: node.scope },
          ...(approx ? { approx } : {}),
        });
      }
    }
    const opaque = (this.dynamicInputs().get(info.alias) ?? []).filter((d) => !d.target || this.lineage(d.target).includes(cls));
    const routed = this.routedComponents().get(cls);
    if (routed) opaque.push({ node: routed, reason: `input '${info.alias}' can be set by the router (withComponentInputBinding)` });
    for (const { call, component } of this.setInputCalls().get(info.alias) ?? []) {
      if (!component) opaque.push({ node: call, reason: `setInput('${info.alias}', …) on a component that could not be determined` });
      else if (this.lineage(component).includes(cls)) {
        bindings.push({
          name: info.alias, child: component.name?.text ?? 'component', parent: 'setInput()', location: locationOf(call), value: call.arguments[1]!,
        });
      }
    }
    return { bindings, opaque };
  }

  private dynamic?: Map<string, { target?: ts.ClassDeclaration; node: ts.Node; reason: string }[]>;
  /** Inputs exposed through `hostDirectives` or set by `inputBinding()` / `twoWayBinding()`, by public name. */
  private dynamicInputs() {
    if (this.dynamic) return this.dynamic;
    this.dynamic = new Map();
    const classOf = (e: ts.Expression | undefined) => {
      const decl = e && this.symbols.declarationOf(e);
      return decl && ts.isClassDeclaration(decl) ? decl : undefined;
    };
    for (const c of this.index.classes) {
      const meta = this.meta(c);
      const hosts = meta && prop(meta, 'hostDirectives');
      if (!hosts || !ts.isArrayLiteralExpression(skipOuter(hosts))) continue;
      for (const el of (skipOuter(hosts) as ts.ArrayLiteralExpression).elements) {
        const host = skipOuter(el);
        const inputs = ts.isObjectLiteralExpression(host) ? prop(host, 'inputs') : undefined;
        if (!inputs || !ts.isArrayLiteralExpression(skipOuter(inputs))) continue; // not exposed: templates cannot set them
        const target = classOf(prop(host as ts.ObjectLiteralExpression, 'directive'));
        for (const i of (skipOuter(inputs) as ts.ArrayLiteralExpression).elements) {
          const name = this.symbols.constantString(i)?.split(':')[0]!.trim();
          if (name) push(this.dynamic, name, { ...(target ? { target } : {}), node: i, reason: `input '${name}' is exposed through hostDirectives of ${c.name?.text ?? 'a component'}` });
        }
      }
    }
    for (const call of this.index.calls) {
      const fn = callName(call.expression);
      if ((fn !== 'inputBinding' && fn !== 'twoWayBinding') || !call.arguments[0]) continue;
      const name = this.symbols.constantString(call.arguments[0]);
      let creator: ts.Node | undefined = call.parent;
      while (creator && !(ts.isCallExpression(creator) && (memberName(creator.expression) ?? callName(creator.expression)) === 'createComponent')) creator = creator.parent;
      const target = classOf((creator as ts.CallExpression | undefined)?.arguments[0]);
      if (name) push(this.dynamic, name, { ...(target ? { target } : {}), node: call, reason: `input '${name}' is set through ${fn}()` });
    }
    return this.dynamic;
  }

  private routed?: Map<ts.ClassDeclaration, ts.Node>;
  /** Components used in routes, when the router binds route data to inputs. */
  private routedComponents() {
    if (this.routed) return this.routed;
    const routed = (this.routed = new Map<ts.ClassDeclaration, ts.Node>());
    const visit = (n: ts.Node): void => {
      if (ts.isPropertyAssignment(n) && ts.isIdentifier(n.name) && (n.name.text === 'component' || n.name.text === 'loadComponent')) {
        // `X` or `() => import('./x').then((m) => m.X)`
        const add = (e: ts.Node): void => {
          const decl = ts.isIdentifier(e) || ts.isPropertyAccessExpression(e) ? this.symbols.declarationOf(e) : undefined;
          if (decl && ts.isClassDeclaration(decl)) routed.set(decl, n);
          else ts.forEachChild(e, add);
        };
        add(n.initializer);
      } else ts.forEachChild(n, visit);
    };
    if (this.index.files.some((f) => /\b(withComponentInputBinding|bindToComponentInputs)\b/.test(f.text))) this.index.files.forEach(visit);
    return routed;
  }

  private setInputs?: Map<string, { call: ts.CallExpression; component?: ts.ClassDeclaration }[]>;
  private setInputCalls() {
    if (!this.setInputs) {
      this.setInputs = new Map();
      for (const call of this.index.calls) {
        if (call.arguments.length !== 2 || memberName(call.expression) !== 'setInput') continue;
        const name = this.symbols.constantString(call.arguments[0]!);
        const component = this.createdComponent(memberObject(call.expression)!);
        if (name) push(this.setInputs, name, { call, ...(component ? { component } : {}) });
      }
    }
    return this.setInputs;
  }

  /** Component class behind a `ComponentRef` expression. */
  private createdComponent(ref: ts.Expression): ts.ClassDeclaration | undefined {
    const asClass = (d: ts.Declaration | undefined) => (d && ts.isClassDeclaration(d) ? d : undefined);
    const fromCreate = (init: ts.Expression | undefined): ts.ClassDeclaration | undefined => {
      const e = init && skipOuter(init);
      if (!e || !ts.isCallExpression(e) || !e.arguments[0]) return undefined;
      const name = ts.isIdentifier(skipOuter(e.expression)) ? (skipOuter(e.expression) as ts.Identifier).text : memberName(e.expression);
      return name === 'createComponent' ? asClass(this.symbols.declarationOf(e.arguments[0])) : undefined;
    };
    const e = skipOuter(ref);
    if (ts.isCallExpression(e)) return fromCreate(e);
    const sym = this.symbols.symbolAt(e);
    const decl = sym?.valueDeclaration;
    if (!sym || !decl || !(ts.isPropertyDeclaration(decl) || ts.isVariableDeclaration(decl) || ts.isParameter(decl))) return undefined;
    const arg = decl.type && ts.isTypeReferenceNode(decl.type) ? decl.type.typeArguments?.[0] : undefined;
    if (arg && ts.isTypeReferenceNode(arg)) {
      const cls = asClass(this.symbols.symbolAt(arg.typeName)?.declarations?.[0]);
      if (cls) return cls;
    }
    const created = [decl.initializer, ...this.index.writesTo(sym)].map(fromCreate).filter((c) => !!c);
    return created.length && created.every((c) => c === created[0]) ? created[0] : undefined;
  }

  private pipes?: Map<string, ts.ClassDeclaration[]>;
  /** Project pipe class used as `| name` in the template of `cls`. */
  pipe(name: string, cls: ts.ClassDeclaration): ts.ClassDeclaration | undefined {
    if (!this.pipes) {
      this.pipes = new Map();
      for (const c of this.index.classes) {
        const meta = classDecorator(c, this.symbols, 'Pipe');
        const n = meta && prop(meta, 'name');
        const text = n && this.symbols.constantString(n);
        if (text) push(this.pipes, text, c);
      }
    }
    const scope = this.scopeOf(cls);
    const all = this.pipes.get(name) ?? [];
    return all.find((c) => scope?.classes.has(c)) ?? (all.length === 1 && !scope?.complete ? all[0] : undefined);
  }

  private calls?: Map<string, TemplateCall[]>;
  /** Template calls `….name(args)` in any template. */
  callsNamed(name: string): readonly TemplateCall[] {
    this.calls ??= merge(this.models.map((m) => m.calls));
    return this.calls.get(name) ?? [];
  }

  private writes?: Map<string, TemplateWrite[]>;
  /** Handler assignments `….name = value` in any template. */
  writesNamed(name: string): readonly TemplateWrite[] {
    this.writes ??= merge(this.models.map((m) => m.writes));
    return this.writes.get(name) ?? [];
  }
}

/** Static text or expression an attribute passes to an input; undefined for `attr.`, `class.` and `style.` bindings. */
function boundValue(a: TmplAstBoundAttribute | TmplAstTextAttribute): string | AST | undefined {
  if (!('type' in a)) return a.value;
  return a.type === BINDING_PROPERTY || a.type === BINDING_TWO_WAY ? a.value : undefined;
}

function push<K, V>(map: Map<K, V[]>, key: K, value: V) {
  const list = map.get(key);
  if (list) list.push(value);
  else map.set(key, [value]);
}

function merge<V>(maps: Map<string, V[]>[]): Map<string, V[]> {
  const out = new Map<string, V[]>();
  for (const m of maps) for (const [k, list] of m) for (const v of list) push(out, k, v);
  return out;
}
