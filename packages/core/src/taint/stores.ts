import ts from 'typescript';
import type { Index } from '../code-index.js';
import type { Flow } from '../flow.js';
import { originIs, type Symbols } from '../symbols.js';
import { prop } from '../templates.js';
import { memberName, nameOf, returnExpressions, skipOuter } from '../util.js';
import type { TaintEngine } from './engine.js';
import { EMPTY_ENV, Env, inside, select, type Arg, type Path, type Ref } from './model.js';

const NGRX = '@ngrx/store';
const SIGNALS = '@ngrx/signals';

/** A `signalStore(…)`, `signalStoreFeature(…)` or `signalState(…)` call. */
export interface SignalStoreDef {
  call: ts.CallExpression;
  /** `withState(…)`, `withComputed(…)`, … in declaration order, custom features expanded. */
  features: { name: string; call: ts.CallExpression }[];
  /** Calls whose callbacks receive this store: the store itself and its custom features. */
  parts: Set<ts.Node>;
  /** Features outside the model. */
  unknown: ts.Expression[];
}

interface ActionCreator {
  key: string;
  name: string;
  /** `props<…>()` or the payload function. */
  config?: ts.Expression;
}

interface Feature {
  name?: string;
  reducer?: ts.Expression;
  extraSelectors?: ts.Expression;
}

const capitalize = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
const uncapitalize = (s: string) => s.charAt(0).toLowerCase() + s.slice(1);
/** Property name `createActionGroup()` derives from an event name. */
const actionName = (event: string) => event.trim().split(' ').map((w, i) => (i ? capitalize(w) : uncapitalize(w))).join('');

/**
 * NgRx global store and SignalStore: which writes can reach the part of the state a selector or
 * store signal reads. The selection on the path keeps slices and fields apart. Everything outside
 * the modeled subset is reported as unsupported or unresolved.
 */
export class Stores {
  constructor(
    private readonly engine: TaintEngine,
    private readonly symbols: Symbols,
    private readonly index: Index,
    private readonly flow: Flow,
    private readonly maxCallSites: number,
  ) {}

  private imported?: Set<string>;
  private uses(module: string): boolean {
    this.imported ??= new Set(this.index.files.flatMap((f) => f.statements.flatMap((s) =>
      (ts.isImportDeclaration(s) && ts.isStringLiteral(s.moduleSpecifier) ? [s.moduleSpecifier.text] : []))));
    return this.imported.has(module);
  }

  /** Name of the `module` function a call invokes, looking through import aliases. */
  private callOf(expression: ts.Expression | undefined, module: string): { name: string; call: ts.CallExpression } | undefined {
    const call = expression && skipOuter(expression);
    if (!call || !ts.isCallExpression(call)) return undefined;
    const callee = skipOuter(call.expression);
    const origin = ts.isIdentifier(callee) ? this.symbols.importOrigin(callee) : undefined;
    return origin?.module === module ? { name: origin.name, call } : undefined;
  }

  /** Initializer behind a constant: `x`, `ns.x`, `Cls.x`, `obj.x`. */
  private initializer(expression: ts.Expression): ts.Expression | undefined {
    const e = skipOuter(expression);
    if (!ts.isIdentifier(e) && !ts.isPropertyAccessExpression(e)) return undefined;
    const decl = this.symbols.declarationOf(e);
    return decl && this.symbols.isProjectNode(decl) && (ts.isVariableDeclaration(decl) || ts.isPropertyDeclaration(decl) || ts.isPropertyAssignment(decl))
      ? decl.initializer : undefined;
  }

  private objectLiteral(expression: ts.Expression | undefined, depth = 0): ts.ObjectLiteralExpression | undefined {
    const e = expression && skipOuter(expression);
    if (!e || ts.isObjectLiteralExpression(e)) return e;
    return depth < 5 ? this.objectLiteral(this.initializer(e), depth + 1) : undefined;
  }

  // ---------------------------------------------------------------- NgRx: reading

  isStore(expression: ts.Expression): boolean {
    return this.uses(NGRX) && originIs(this.symbols.typeOrigin(expression), NGRX, 'Store');
  }

  /** `store.pipe(select(…))` */
  isSelectOperator(op: ts.Expression): ts.CallExpression | undefined {
    const c = this.uses(NGRX) ? this.callOf(op, NGRX) : undefined;
    return c?.name === 'select' ? c.call : undefined;
  }

  /** Arguments of `ofType(…)` from `@ngrx/effects`. */
  ofTypeActions(op: ts.Expression): readonly ts.Expression[] | undefined {
    const c = this.callOf(op, '@ngrx/effects');
    return c?.name === 'ofType' ? c.call.arguments : undefined;
  }

  isEntityAdapter(expression: ts.Expression): boolean {
    return this.uses('@ngrx/entity') && this.callOf(this.initializer(expression), '@ngrx/entity')?.name === 'createEntityAdapter';
  }

  /** `store.select(…)`, `store.selectSignal(…)`, `select(…)`. */
  visitSelect(call: ts.CallExpression, env: Env, path: Path): void {
    const p = this.engine.extend(path, 'reactive', call, 'selected from the NgRx store');
    const [first] = call.arguments;
    if (!first) return this.engine.unsupported('store.select() without a selector', call);
    const keys = call.arguments.map((a) => this.symbols.constantString(a));
    if (keys.every((k) => k !== undefined)) return this.visitState(select(p, ...keys), call);
    if (call.arguments.length > 1 && memberName(call.expression) !== 'selectSignal') return this.engine.unsupported('NgRx selector with props', call);
    this.visitSelector(first, env, p);
  }

  private visitSelector(expression: ts.Expression, env: Env, path: Path): void {
    const { engine } = this;
    const e = skipOuter(expression);
    if (!engine.budget(path, `s:${engine.nodeKey(e)}:${env.id}`)) return;
    if (ts.isArrowFunction(e) || ts.isFunctionExpression(e)) return this.visitSelectorFunction(e, env, path);
    if (ts.isCallExpression(e)) {
      const ngrx = this.callOf(e, NGRX);
      if (ngrx?.name === 'createFeatureSelector') {
        const name = e.arguments[0] && this.symbols.constantString(e.arguments[0]);
        return name === undefined ? engine.unsupported('createFeatureSelector() with a dynamic name', e) : this.visitState(select(path, name), e);
      }
      if (ngrx?.name === 'createSelector') return this.visitCreateSelector(e, env, path);
      // Selector factory: `selectById(id)`.
      const fn = this.symbols.callee(e)?.declaration;
      if (!fn) return engine.unsupported('NgRx selector expression', e);
      const inner = engine.bindArguments(fn, e.arguments.map((a) => [a]), env);
      for (const r of returnExpressions(fn)) this.visitSelector(r, inner, path);
      return;
    }
    if (ts.isPropertyAccessExpression(e)) {
      const feature = this.featureOf(e.expression);
      if (feature) return this.visitFeatureSelector(feature, e.name.text, e, path);
    }
    const decl = this.symbols.declarationOf(e);
    if (decl && ts.isBindingElement(decl)) {
      const name = decl.propertyName && ts.isIdentifier(decl.propertyName) ? decl.propertyName.text : nameOf(decl);
      const holder = decl.parent.parent;
      const feature = ts.isVariableDeclaration(holder) && holder.initializer ? this.featureOf(holder.initializer)
        : ts.isParameter(holder) ? this.featureOfExtraSelectors(holder) : undefined;
      if (feature && name) return this.visitFeatureSelector(feature, name, e, path);
    }
    const fn = this.symbols.functionOf(decl);
    if (fn) return this.visitSelectorFunction(fn, EMPTY_ENV, path);
    const init = this.initializer(e);
    if (init) return this.visitSelector(init, EMPTY_ENV, path);
    engine.unsupported('NgRx selector expression', e);
  }

  /** `(state) => state.content.html` */
  private visitSelectorFunction(fn: ts.SignatureDeclaration, env: Env, path: Path): void {
    const inner = new Env(env);
    if (fn.parameters[0]) inner.bindings.set(fn.parameters[0], { kind: 'state', visit: (p) => this.visitState(p, fn) });
    for (const r of returnExpressions(fn)) this.engine.visitArg(r, inner, path, 'value');
  }

  private visitCreateSelector(call: ts.CallExpression, env: Env, path: Path): void {
    const { engine } = this;
    const first = call.arguments[0] && skipOuter(call.arguments[0]);
    if (first && ts.isObjectLiteralExpression(first)) {
      // createSelector({ a: selectA, b: selectB })
      const key = path.sel[0];
      for (const m of first.properties) {
        if (key !== undefined && key !== '*' && nameOf(m) !== key) continue;
        if (ts.isPropertyAssignment(m)) this.visitSelector(m.initializer, env, inside(path));
        else if (ts.isShorthandPropertyAssignment(m)) this.visitSelector(m.name, env, inside(path));
      }
      return;
    }
    const args = first && ts.isArrayLiteralExpression(first) ? [...first.elements, ...call.arguments.slice(1)] : [...call.arguments];
    const projector = args.pop();
    const fn = projector && this.flow.resolveFunction(projector);
    if (!fn) return engine.unsupported('createSelector() with an unresolved projector', call);
    if (!args.length) return this.visitSelectorFunction(fn, env, path);
    const inner = new Env(env);
    fn.parameters.forEach((param, i) => {
      const input = args[i];
      if (input) inner.bindings.set(param, { kind: 'state', visit: (p) => this.visitSelector(input, env, p) });
    });
    for (const r of returnExpressions(fn)) engine.visitArg(r, inner, engine.extend(path, 'reactive', r, 'projected by createSelector()'), 'value');
  }

  // ---------------------------------------------------------------- NgRx: features, slices and reducers

  private featureOf(expression: ts.Expression): Feature | undefined {
    const e = skipOuter(expression);
    const init = ts.isCallExpression(e) ? e : this.initializer(e);
    const c = this.callOf(init, NGRX);
    const config = c?.name === 'createFeature' ? this.objectLiteral(c.call.arguments[0]) : undefined;
    return config && this.featureConfig(config);
  }

  private featureConfig(config: ts.ObjectLiteralExpression): Feature {
    const name = prop(config, 'name');
    const text = name && this.symbols.constantString(name);
    const shorthand = config.properties.find((m): m is ts.ShorthandPropertyAssignment => ts.isShorthandPropertyAssignment(m) && m.name.text === 'reducer');
    const reducer = prop(config, 'reducer') ?? (shorthand && this.shorthandValue(shorthand));
    const extraSelectors = prop(config, 'extraSelectors');
    return { ...(text ? { name: text } : {}), ...(reducer ? { reducer } : {}), ...(extraSelectors ? { extraSelectors } : {}) };
  }

  /** `{ reducer }`: the initializer of the variable the shorthand names. */
  private shorthandValue(m: ts.ShorthandPropertyAssignment): ts.Expression | undefined {
    const decl = this.symbols.resolveAlias(this.symbols.checker.getShorthandAssignmentValueSymbol(m))?.valueDeclaration;
    return decl && ts.isVariableDeclaration(decl) ? decl.initializer : undefined;
  }

  /** Feature whose `extraSelectors: ({ selectHtml }) => …` declares this parameter. */
  private featureOfExtraSelectors(param: ts.ParameterDeclaration): Feature | undefined {
    const holder = param.parent.parent;
    return ts.isPropertyAssignment(holder) && nameOf(holder) === 'extraSelectors' && ts.isObjectLiteralExpression(holder.parent) ? this.featureConfig(holder.parent) : undefined;
  }

  private visitFeatureSelector(feature: Feature, name: string, at: ts.Node, path: Path): void {
    const { engine } = this;
    if (!feature.name || !feature.reducer) return engine.unsupported('createFeature() with a dynamic configuration', at);
    const extra = feature.extraSelectors && this.flow.resolveFunction(feature.extraSelectors);
    for (const r of extra ? returnExpressions(extra) : []) {
      const obj = skipOuter(r);
      const m = ts.isObjectLiteralExpression(obj) ? obj.properties.find((x) => nameOf(x) === name) : undefined;
      if (m && ts.isPropertyAssignment(m)) return this.visitSelector(m.initializer, EMPTY_ENV, path);
      if (m) return engine.unsupported('createFeature() extra selector', at);
    }
    if (name === `select${capitalize(feature.name)}State`) return this.visitReducer(feature.reducer, path);
    this.visitReducer(feature.reducer, select(path, uncapitalize(name.replace(/^select/, ''))));
  }

  private slices?: { reducers: Map<string, ts.Expression[]>; metaReducers?: ts.Node };
  private stateSlices() {
    if (this.slices) return this.slices;
    const slices: { reducers: Map<string, ts.Expression[]>; metaReducers?: ts.Node } = (this.slices = { reducers: new Map() });
    const add = (name: string | undefined, reducer: ts.Expression | undefined) => {
      if (!name || !reducer) return;
      const list = slices.reducers.get(name) ?? [];
      if (!list.includes(reducer)) slices.reducers.set(name, [...list, reducer]);
    };
    for (const call of this.index.calls) {
      const callee = skipOuter(call.expression);
      const owner = ts.isPropertyAccessExpression(callee) ? skipOuter(callee.expression) : callee;
      const origin = ts.isIdentifier(owner) ? this.symbols.importOrigin(owner) : undefined;
      if (origin?.module !== NGRX) continue;
      const name = origin.name === 'StoreModule' ? memberName(callee) : origin.name;
      const [a0, a1] = call.arguments;
      if (name === 'provideStore' || name === 'forRoot') {
        for (const m of this.objectLiteral(a0)?.properties ?? []) {
          add(nameOf(m), ts.isPropertyAssignment(m) ? m.initializer : ts.isShorthandPropertyAssignment(m) ? this.shorthandValue(m) ?? m.name : undefined);
        }
      } else if (name === 'provideState' || name === 'forFeature') {
        const text = a0 && this.symbols.constantString(a0);
        const config = a0 && !text ? this.objectLiteral(a0) : undefined;
        const feature = a0 && !text ? this.featureOf(a0) ?? (config && this.featureConfig(config)) : undefined;
        add(text ?? feature?.name, text ? a1 : feature?.reducer);
      } else if (name === 'createFeature') {
        const feature = this.featureOf(call);
        add(feature?.name, feature?.reducer);
      } else continue;
      const options = this.objectLiteral(name === 'forFeature' || name === 'provideState' ? call.arguments[2] : a1);
      if (options?.properties.some((m) => nameOf(m) === 'metaReducers')) slices.metaReducers = call;
    }
    return slices;
  }

  /** The part of the root state selected by `path`. */
  visitState(path: Path, at: ts.Node): void {
    const { engine } = this;
    const { reducers, metaReducers } = this.stateSlices();
    // A meta-reducer can replace any part of the state (for example from localStorage).
    if (metaReducers) engine.unsupported('NgRx meta-reducers', metaReducers);
    const name = path.sel[0];
    if (name === undefined || name === '*') {
      if (!reducers.size) return engine.unresolved('NgRx state has no visible reducers', at);
      const p = engine.approx(inside(path), 'whole NgRx state');
      for (const list of reducers.values()) for (const r of list) this.visitReducer(r, p);
      return;
    }
    const list = reducers.get(name);
    if (!list) return engine.unresolved(`NgRx state slice '${name}' has no visible reducer`, at);
    for (const r of list) this.visitReducer(r, inside(path));
  }

  /** Every value the reducer can store in the part of its slice selected by `path`. */
  private visitReducer(expression: ts.Expression, path: Path): void {
    const { engine } = this;
    const e = skipOuter(expression);
    if (!engine.budget(path, `r:${engine.nodeKey(e)}`)) return;
    const c = this.callOf(e, NGRX);
    if (c?.name === 'combineReducers') {
      const map = this.objectLiteral(c.call.arguments[0]);
      const key = path.sel[0];
      let found = false;
      for (const m of map?.properties ?? []) {
        if (key !== undefined && key !== '*' && nameOf(m) !== key) continue;
        const reducer = ts.isPropertyAssignment(m) ? m.initializer : ts.isShorthandPropertyAssignment(m) ? this.shorthandValue(m) : undefined;
        if (!reducer) continue;
        found = true;
        this.visitReducer(reducer, inside(path));
      }
      return found ? undefined : engine.unsupported('combineReducers()', e);
    }
    if (c?.name === 'createReducer') return this.visitCreateReducer(c.call, path);
    if (ts.isPropertyAccessExpression(e) && e.name.text === 'reducer') {
      const feature = this.featureOf(e.expression);
      if (feature?.reducer) return this.visitReducer(feature.reducer, path);
    }
    // `function reducer(state, action) { return createdReducer(state, action); }`
    const fn = this.flow.resolveFunction(e);
    const returns = fn ? returnExpressions(fn).map(skipOuter) : [];
    if (returns.length && returns.every((r): r is ts.CallExpression => ts.isCallExpression(r) && this.callOf(this.initializer(r.expression), NGRX)?.name === 'createReducer')) {
      for (const r of returns) this.visitReducer(r.expression, path);
      return;
    }
    const init = fn ? undefined : this.initializer(e);
    if (init) return this.visitReducer(init, path);
    engine.unsupported('NgRx reducer not built with createReducer()', e);
  }

  private visitCreateReducer(call: ts.CallExpression, path: Path): void {
    const { engine } = this;
    const [initial, ...handlers] = call.arguments;
    if (initial) engine.visitArg(initial, EMPTY_ENV, engine.extend(path, 'property', initial, 'initial NgRx state'), 'value');
    for (const h of handlers) {
      const on = this.callOf(h, NGRX);
      const fn = on?.name === 'on' ? this.flow.resolveFunction(on.call.arguments[on.call.arguments.length - 1]!) : undefined;
      if (!on || !fn) {
        engine.unsupported('createReducer() entry', h);
        continue;
      }
      const creators = on.call.arguments.slice(0, -1);
      const env = new Env();
      const [state, action] = fn.parameters;
      if (state) env.bindings.set(state, { kind: 'state', visit: (p) => this.visitReducer(call, p) });
      if (action) env.bindings.set(action, { kind: 'state', visit: (p) => this.visitActions(creators, p) });
      const names = creators.map((x) => x.getText()).join(', ');
      for (const r of returnExpressions(fn)) engine.visitArg(r, env, engine.extend(path, 'reactive', r, `stored by on(${names})`), 'value');
    }
  }

  // ---------------------------------------------------------------- NgRx: actions

  private actionCreator(expression: ts.Expression): ActionCreator | undefined {
    const e = skipOuter(expression);
    const init = this.initializer(e);
    const single = this.callOf(init, NGRX);
    if (single?.name === 'createAction') {
      const config = single.call.arguments[1];
      return { key: this.engine.nodeKey(single.call), name: ts.isIdentifier(e) ? e.text : memberName(e)!, ...(config ? { config } : {}) };
    }
    if (!ts.isPropertyAccessExpression(e)) return undefined;
    const group = this.callOf(this.initializer(e.expression), NGRX);
    if (group?.name !== 'createActionGroup') return undefined;
    const groupConfig = this.objectLiteral(group.call.arguments[0]);
    const events = this.objectLiteral(groupConfig && prop(groupConfig, 'events'));
    const event = events?.properties.find((m) => {
      const name = nameOf(m);
      return name !== undefined && actionName(name) === e.name.text;
    });
    const config = event && ts.isPropertyAssignment(event) ? event.initializer : undefined;
    return { key: `${this.engine.nodeKey(group.call)}.${e.name.text}`, name: e.name.text, ...(config ? { config } : {}) };
  }

  private creations?: Map<string, ts.CallExpression[]>;
  /** Calls that create an action. Creating one is treated as dispatching it. */
  private createdActions(key: string): readonly ts.CallExpression[] {
    if (!this.creations) {
      this.creations = new Map();
      for (const call of this.index.calls) {
        const creator = this.actionCreator(call.expression);
        if (!creator) continue;
        const list = this.creations.get(creator.key);
        if (list) list.push(call);
        else this.creations.set(creator.key, [call]);
      }
    }
    return this.creations.get(key) ?? [];
  }

  /** Payloads of the given action creators. */
  visitActions(creators: readonly ts.Expression[], path: Path): void {
    const { engine } = this;
    for (const c of creators) {
      const creator = this.actionCreator(c);
      if (!creator) {
        engine.unsupported('NgRx action creator', c);
        continue;
      }
      if (path.sel[0] === 'type') {
        engine.constant();
        continue;
      }
      const calls = this.createdActions(creator.key);
      if (!calls.length) engine.unresolved(`action ${creator.name} is not dispatched in visible code`, c);
      if (calls.length > this.maxCallSites) engine.truncate();
      const payload = creator.config && this.flow.resolveFunction(creator.config);
      for (const call of calls.slice(0, this.maxCallSites)) {
        const p = engine.extend(path, 'argument', call, `payload of action ${creator.name}`, creator.name);
        if (payload) engine.visitReturns(payload, call.arguments.map((a) => [a]), EMPTY_ENV, p, 'value');
        else if (call.arguments[0]) engine.visitArg(call.arguments[0], EMPTY_ENV, p, 'value');
        else engine.constant();
      }
    }
  }

  // ---------------------------------------------------------------- SignalStore

  private readonly defs = new Map<ts.CallExpression, SignalStoreDef>();
  private define(call: ts.CallExpression): SignalStoreDef {
    const known = this.defs.get(call);
    if (known) return known;
    const def: SignalStoreDef = { call, features: [], parts: new Set(), unknown: [] };
    this.defs.set(call, def);
    const expand = (c: ts.CallExpression, depth: number) => {
      def.parts.add(c);
      for (const arg of c.arguments) {
        const e = skipOuter(arg);
        if (ts.isObjectLiteralExpression(e)) continue; // `{ providedIn: 'root' }`
        const known = this.callOf(e, SIGNALS);
        if (known && /^with(State|Computed|Methods|Props|Hooks|LinkedState)$/.test(known.name)) {
          def.features.push(known);
          continue;
        }
        // Custom feature: a project function (or constant) that returns signalStoreFeature(…).
        const fn = ts.isCallExpression(e) ? this.symbols.callee(e)?.declaration : undefined;
        const inner = (fn ? returnExpressions(fn) : [this.initializer(e)]).map((x) => this.callOf(x, SIGNALS));
        if (depth < 5 && inner.length && inner.every((x) => x?.name === 'signalStoreFeature')) for (const x of inner) expand(x!.call, depth + 1);
        else def.unknown.push(e);
      }
    };
    if (this.callOf(call, SIGNALS)?.name === 'signalState') {
      def.parts.add(call);
      def.features.push({ name: 'withState', call });
    } else expand(call, 0);
    return def;
  }

  /** Store a class or constant denotes: `const S = signalStore(…)`, `class S extends signalStore(…)`. */
  private storeClass(token: ts.Node | undefined, depth = 0): SignalStoreDef | undefined {
    const decl = token && this.symbols.symbolAt(token)?.valueDeclaration;
    if (!decl || !this.symbols.isProjectNode(decl) || depth > 5) return undefined;
    const value = ts.isVariableDeclaration(decl) ? decl.initializer
      : ts.isClassDeclaration(decl) ? decl.heritageClauses?.find((h) => h.token === ts.SyntaxKind.ExtendsKeyword)?.types[0]?.expression : undefined;
    if (!value) return undefined;
    const c = this.callOf(value, SIGNALS);
    if (c) return c.name === 'signalStore' ? this.define(c.call) : undefined;
    return this.storeClass(skipOuter(value), depth + 1);
  }

  private readonly instances = new Map<ts.Declaration, SignalStoreDef | undefined>();
  /** Store an instance variable, field or callback parameter holds. */
  storeOfDeclaration(decl: ts.Declaration | undefined): SignalStoreDef | undefined {
    if (!decl || !this.uses(SIGNALS)) return undefined;
    if (!this.instances.has(decl)) {
      this.instances.set(decl, undefined);
      this.instances.set(decl, this.resolveInstance(decl));
    }
    return this.instances.get(decl);
  }

  private resolveInstance(decl: ts.Declaration): SignalStoreDef | undefined {
    if (ts.isParameter(decl) && !decl.type) return this.storeOfCallback(decl);
    if (!ts.isParameter(decl) && !ts.isPropertyDeclaration(decl) && !ts.isVariableDeclaration(decl)) return undefined;
    if (decl.type && ts.isTypeReferenceNode(decl.type)) {
      // `InstanceType<typeof ContentStore>` or a class that extends signalStore(…)
      const arg = decl.type.typeArguments?.[0];
      return this.storeClass(arg && ts.isTypeQueryNode(arg) ? arg.exprName : decl.type.typeName);
    }
    const init = decl.initializer && skipOuter(decl.initializer);
    if (!init) return undefined;
    if (ts.isCallExpression(init)) {
      const c = this.callOf(init, SIGNALS);
      if (c?.name === 'signalState') return this.define(c.call);
      return this.callOf(init, '@angular/core')?.name === 'inject' && init.arguments[0] ? this.storeClass(skipOuter(init.arguments[0])) : undefined;
    }
    return ts.isIdentifier(init) || ts.isPropertyAccessExpression(init) ? this.storeOf(init) : undefined;
  }

  /** `withMethods((store) => …)`, `withHooks({ onInit(store) { … } })` */
  private storeOfCallback(param: ts.ParameterDeclaration): SignalStoreDef | undefined {
    const fn = param.parent;
    if (fn.parameters[0] !== param) return undefined;
    let holder: ts.Node = fn.parent;
    if (ts.isPropertyAssignment(holder)) holder = holder.parent.parent;
    else if (ts.isObjectLiteralExpression(holder)) holder = holder.parent;
    const feature = ts.isCallExpression(holder) ? this.callOf(holder, SIGNALS) : undefined;
    const store = feature?.name.startsWith('with') ? this.callOf(feature.call.parent as ts.Expression, SIGNALS) : undefined;
    return store && (store.name === 'signalStore' || store.name === 'signalStoreFeature') ? this.define(store.call) : undefined;
  }

  private storeOf(expression: ts.Expression): SignalStoreDef | undefined {
    const e = skipOuter(expression);
    return ts.isIdentifier(e) || ts.isPropertyAccessExpression(e) ? this.storeOfDeclaration(this.symbols.declarationOf(e)) : undefined;
  }

  /** `store.html`, `store.filter.query`, or a member destructured from a store. */
  storeMember(expression: ts.Expression): { def: SignalStoreDef; keys: string[] } | undefined {
    if (!this.uses(SIGNALS)) return undefined;
    const keys: string[] = [];
    let e = skipOuter(expression);
    while (ts.isPropertyAccessExpression(e)) {
      keys.unshift(e.name.text);
      e = skipOuter(e.expression);
      const def = this.storeOf(e);
      if (def) return { def, keys };
    }
    const decl = ts.isIdentifier(e) ? this.symbols.declarationOf(e) : undefined;
    if (!decl || !ts.isBindingElement(decl) || !ts.isObjectBindingPattern(decl.parent)) return undefined;
    const holder = decl.parent.parent;
    const def = ts.isParameter(holder) ? this.storeOfDeclaration(holder)
      : ts.isVariableDeclaration(holder) && holder.initializer ? this.storeOf(holder.initializer) : undefined;
    const name = decl.propertyName && ts.isIdentifier(decl.propertyName) ? decl.propertyName.text : nameOf(decl);
    return def && name ? { def, keys: [name, ...keys] } : undefined;
  }

  /** Member a feature callback returns: `withComputed(() => ({ name: … }))`. */
  private featureMember(def: SignalStoreDef, name: string): { feature: string; member: ts.ObjectLiteralElementLike } | undefined {
    for (const f of [...def.features].reverse()) {
      const fn = f.name !== 'withState' && f.call.arguments[0] ? this.flow.resolveFunction(f.call.arguments[0]) : undefined;
      for (const r of fn ? returnExpressions(fn) : []) {
        const obj = skipOuter(r);
        const member = ts.isObjectLiteralExpression(obj) ? obj.properties.find((m) => nameOf(m) === name) : undefined;
        if (member) return { feature: f.name, member };
      }
    }
    return undefined;
  }

  /** `store.member(…)`: a state signal, a computed signal or a store method. */
  visitMember(def: SignalStoreDef, keys: string[], args: Arg[], env: Env, ref: Ref, path: Path): void {
    const { engine } = this;
    const [name, ...rest] = keys as [string, ...string[]];
    engine.addName(name);
    const found = this.featureMember(def, name);
    if (!found) {
      if (args.length) return engine.unsupported(`signalStore method ${name}()`, ref);
      return this.visitStoreState(def, select(engine.extend(path, 'signal', ref, `read from store state '${keys.join('.')}'`, name), ...keys));
    }
    const { feature, member } = found;
    const value = ts.isPropertyAssignment(member) ? skipOuter(member.initializer) : undefined;
    const direct = ts.isMethodDeclaration(member) ? member : value && this.flow.resolveFunction(value);
    if (feature === 'withMethods') {
      if (!direct) return engine.unsupported(`signalStore method ${name}()`, ref);
      return engine.visitReturns(direct, args.map((a) => [a]), env, engine.extend(path, 'return', ref, `returned from store method ${name}()`, name), 'value');
    }
    const signal = this.callOf(value, '@angular/core');
    const fn = direct ?? (signal && (signal.name === 'computed' || signal.name === 'linkedSignal') && signal.call.arguments[0] ? this.flow.resolveFunction(signal.call.arguments[0]) : undefined);
    if (!fn) return engine.unsupported(`signalStore member ${name}`, ref);
    const p = select(engine.extend(path, 'signal', ref, `read from computed store signal '${name}'`, name), ...rest);
    if (!engine.budget(p, `c:${engine.nodeKey(fn)}`)) return;
    for (const r of returnExpressions(fn)) engine.visitArg(r, EMPTY_ENV, p, 'value');
    if (feature === 'withLinkedState') this.visitPatches(def, select(p, name));
  }

  /** Initial values and `patchState()` writes of the selected state. */
  private visitStoreState(def: SignalStoreDef, path: Path): void {
    const { engine } = this;
    if (!engine.budget(path, `p:${engine.nodeKey(def.call)}`)) return;
    for (const f of def.features) {
      const arg = f.name === 'withState' ? f.call.arguments[0] : undefined;
      if (!arg) continue;
      const p = engine.extend(path, 'property', arg, 'initial store state');
      const factory = this.flow.resolveFunction(arg);
      if (factory) for (const r of returnExpressions(factory)) engine.visitArg(r, EMPTY_ENV, p, 'value');
      else engine.visitArg(arg, EMPTY_ENV, p, 'value');
    }
    this.visitPatches(def, path);
    for (const u of def.unknown) engine.unsupported('signalStore feature outside the model', u);
  }

  private patches?: { def: SignalStoreDef | undefined; call: ts.CallExpression }[];
  private visitPatches(def: SignalStoreDef, path: Path): void {
    this.patches ??= this.index.calls.flatMap((c) => {
      const call = this.callOf(c, SIGNALS);
      return call?.name === 'patchState' && c.arguments[0] ? [{ def: this.storeOf(c.arguments[0]), call: c }] : [];
    });
    for (const { def: target, call } of this.patches) {
      if (!target) this.engine.unresolved('patchState() on a store that could not be determined', call);
      else if (def.parts.has(target.call) || target.parts.has(def.call)) {
        for (const u of call.arguments.slice(1)) this.visitUpdater(def, u, EMPTY_ENV, this.engine.extend(path, 'signal', call, 'written via patchState()'));
      }
    }
  }

  /** `{ html }`, `(state) => ({ … })`, or a project function returning either. */
  private visitUpdater(def: SignalStoreDef, updater: ts.Expression, env: Env, path: Path): void {
    const { engine } = this;
    const e = skipOuter(updater);
    if (ts.isObjectLiteralExpression(e)) {
      const key = path.sel[0];
      // A partial state without the selected key leaves it unchanged.
      if (key === undefined || key === '*' || e.properties.some((m) => nameOf(m) === undefined || nameOf(m) === key)) engine.visitArg(e, env, path, 'value');
      return;
    }
    if (ts.isArrowFunction(e) || ts.isFunctionExpression(e)) {
      const inner = new Env(env);
      if (e.parameters[0]) inner.bindings.set(e.parameters[0], { kind: 'state', visit: (p) => this.visitStoreState(def, p) });
      for (const r of returnExpressions(e)) this.visitUpdater(def, r, inner, path);
      return;
    }
    if (ts.isConditionalExpression(e)) {
      this.visitUpdater(def, e.whenTrue, env, path);
      return this.visitUpdater(def, e.whenFalse, env, path);
    }
    if (ts.isCallExpression(e)) {
      const fn = this.symbols.callee(e)?.declaration;
      if (!fn) return engine.unsupported('signalStore state updater', e);
      if (!engine.budget(path, `u:${engine.nodeKey(e)}:${env.id}`)) return;
      const inner = engine.bindArguments(fn, e.arguments.map((a) => [a]), env);
      for (const r of returnExpressions(fn)) this.visitUpdater(def, r, inner, path);
      return;
    }
    engine.visitArg(e, env, path, 'value');
  }

  /** Store part and name of a method declared in `withMethods(…)`. */
  methodOwner(fn: ts.SignatureDeclaration): { part: ts.CallExpression; name: string } | undefined {
    if (!this.uses(SIGNALS)) return undefined;
    const member = ts.isMethodDeclaration(fn) ? fn : fn.parent;
    const name = nameOf(member);
    if (!name || !ts.isObjectLiteralExpression(member.parent)) return undefined;
    let holder: ts.Node = member.parent.parent;
    while (ts.isParenthesizedExpression(holder) || ts.isReturnStatement(holder) || ts.isBlock(holder)) holder = holder.parent;
    const feature = ts.isArrowFunction(holder) || ts.isFunctionExpression(holder) ? this.callOf(holder.parent as ts.Expression, SIGNALS) : undefined;
    const store = feature?.name === 'withMethods' ? this.callOf(feature.call.parent as ts.Expression, SIGNALS) : undefined;
    return store ? { part: store.call, name } : undefined;
  }

  private storeCalls?: Map<string, { def: SignalStoreDef; call: ts.CallExpression }[]>;
  /** Calls `store.name(args)` on any store that contains `part`. */
  methodCalls(owner: { part: ts.CallExpression; name: string }): readonly ts.CallExpression[] {
    if (!this.storeCalls) {
      this.storeCalls = new Map();
      for (const call of this.index.calls) {
        const m = call.arguments.length ? this.storeMember(call.expression) : undefined;
        if (m?.keys.length !== 1) continue;
        const list = this.storeCalls.get(m.keys[0]!) ?? [];
        this.storeCalls.set(m.keys[0]!, [...list, { def: m.def, call }]);
      }
    }
    return (this.storeCalls.get(owner.name) ?? []).filter((c) => c.def.parts.has(owner.part)).map((c) => c.call);
  }
}
