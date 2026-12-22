import ts from 'typescript';
import {
  ASTWithSource,
  Binary,
  BindingPipe,
  Call,
  Conditional,
  EmptyExpr,
  ImplicitReceiver,
  Interpolation,
  KeyedRead,
  LiteralArray,
  LiteralMap,
  LiteralPrimitive,
  NonNullAssert,
  ParenthesizedExpression,
  PrefixNot,
  PropertyRead,
  RegularExpressionLiteral,
  SafeCall,
  SafeKeyedRead,
  SafePropertyRead,
  SpreadElement,
  TemplateLiteral,
  ThisReceiver,
  TmplAstElement,
  TypeofExpression,
  Unary,
  VoidExpression,
  type AST,
} from '@angular/compiler';
import type { SourceLocation } from '@ngbastion/plugin-api';
import type { Symbols } from '../symbols.js';
import { originIs } from '../symbols.js';
import { nodeAttributes, type ScopeVar, type TemplateCall, type TemplateNode, type TemplateUserInput, type TemplateValue, type UserInputBinding } from '../templates.js';
import { nameOf } from '../util.js';
import { isStructural, type TaintEngine } from './engine.js';
import { EMPTY_ENV, anyElement, inside, select, selectedIndex, whole, type Mode, type Path } from './model.js';
import { FORM_TYPES, FORMS, ROUTE_CONTAINERS, ROUTER, type SourceMatch } from './sources.js';
import type { TemplateIndex } from './template-index.js';

type Read = PropertyRead | SafePropertyRead | KeyedRead | SafeKeyedRead;

const INPUT_ELEMENTS = new Set(['input', 'textarea', 'select']);
/** `@angular/common` pipes that keep the text of their input. */
const TEXT_PIPES = new Set(['uppercase', 'lowercase', 'titlecase', 'slice', 'json']);
/** `@angular/common` pipes whose output only depends on their arguments (format strings, currency codes, mappings). */
const FORMAT_PIPES = new Set(['date', 'number', 'percent', 'currency', 'i18nPlural', 'i18nSelect']);
/** Methods that return (part of) their receiver. */
const RECEIVER_METHODS = new Set([
  'trim', 'trimStart', 'trimEnd', 'toLowerCase', 'toUpperCase', 'slice', 'substring', 'substr', 'replace', 'replaceAll', 'concat', 'padStart',
  'padEnd', 'normalize', 'at', 'charAt', 'split', 'repeat', 'toString', 'valueOf', 'join', 'flat', 'filter', 'reverse', 'get', 'getAll', 'values',
]);

/** Of these, the ones that keep the elements of an array. */
const ARRAY_METHODS = new Set(['slice', 'concat', 'filter', 'reverse']);

/** Strips syntax that does not change a value, including `$any(x)`. */
function unwrap(ast: AST): AST {
  for (;;) {
    if (ast instanceof ASTWithSource) ast = ast.ast;
    else if (ast instanceof ParenthesizedExpression || ast instanceof NonNullAssert) ast = ast.expression;
    else if (ast instanceof Call && isOwnMember(ast.receiver) && (ast.receiver as PropertyRead).name === '$any' && ast.args[0]) ast = ast.args[0];
    else return ast;
  }
}

/** `name` or `this.name`: a template variable or a member of the component. */
const isOwnMember = (ast: AST): boolean => ast instanceof PropertyRead && (ast.receiver instanceof ImplicitReceiver || ast.receiver instanceof ThisReceiver);

const isRead = (ast: AST): ast is Read =>
  ast instanceof PropertyRead || ast instanceof SafePropertyRead || ast instanceof KeyedRead || ast instanceof SafeKeyedRead;

function readName(ast: Read): string | undefined {
  if (ast instanceof PropertyRead || ast instanceof SafePropertyRead) return ast.name;
  const key = unwrap(ast.key);
  return key instanceof LiteralPrimitive && key.value !== null && key.value !== undefined ? String(key.value) : undefined;
}

/**
 * Evaluates Angular template expressions for the taint engine: names resolve to template variables
 * or to the TypeScript members of the component class, where the engine continues the trace.
 */
export class TemplateValues {
  constructor(
    private readonly engine: TaintEngine,
    private readonly symbols: Symbols,
    readonly index: TemplateIndex,
    private readonly userInput: Map<ts.ClassDeclaration, TemplateUserInput>,
    private readonly maxCallSites: number,
  ) {}

  locate(v: TemplateValue): SourceLocation {
    return v.scope.model.locate(v.ast.sourceSpan);
  }

  // ---------------------------------------------------------------- component inputs

  /** Traces the values parents supply to input `name` of `cls`. Unresolved when no parent binds it. */
  visitInput(cls: ts.ClassDeclaration, name: string, node: ts.Node, path: Path, mode: Mode): void {
    const info = this.index.inputOf(cls, name)!;
    if (!this.engine.budget(path, `i:${cls.getSourceFile().fileName}:${cls.pos}:${name}:${mode}`)) return;
    const { bindings, opaque } = this.index.inputBindings(cls, name, info);
    if (opaque) this.engine.unresolved(`setInput('${info.alias}', …) on a component that could not be determined`, opaque);
    if (!bindings.length) {
      return this.engine.unresolved(`input '${name}' of ${cls.name?.text ?? 'component'} is supplied by a parent binding that is not visible`, node);
    }
    if (bindings.length > this.maxCallSites) this.engine.truncate();
    for (const b of bindings.slice(0, this.maxCallSites)) {
      let p = this.engine.extend(path, 'template', b.location, `bound to input '${b.name}' of ${b.child} by ${b.parent}`, name);
      if (b.approx) p = this.engine.approx(p, b.approx);
      if (typeof b.value === 'string') this.engine.constant(b.value);
      else if (info.transform) this.engine.visitTransform(info.transform, b.value, p);
      else this.engine.visitArg(b.value, EMPTY_ENV, p, mode);
    }
  }

  // ---------------------------------------------------------------- writes from templates

  private ownedBy(b: UserInputBinding): boolean {
    return this.index.outputMembers(b.node, b.event).length > 0;
  }

  /** Values a template writes to a class member: user input, child outputs and handler assignments. */
  visitWrites(sym: ts.Symbol, path: Path, mode: Mode): boolean {
    const decl = sym.valueDeclaration;
    const cls = decl?.parent && ts.isClassDeclaration(decl.parent) ? decl.parent : undefined;
    if (!cls || !this.index.models.length) return false;
    let found = false;
    const bindings = this.userInput.get(cls)?.properties.get(sym.name) ?? [];
    for (const b of bindings) {
      if (this.ownedBy(b)) {
        if (b.ast) continue; // `(output)="x = $event"` is evaluated as an assignment below
        found = true;
        this.visitOutput(b.node, b.event, b.location, this.engine.extend(path, 'template', b.location, `two-way bound to '${sym.name}'`, sym.name));
        continue;
      }
      found = true;
      const p = this.engine.extend(path, 'template', b.location, `bound to user input in the template of ${cls.name?.text ?? 'component'}`, sym.name);
      this.engine.addSourceAt({ kind: 'user-input', description: `template user input → '${sym.name}'`, trust: 'medium' }, b.location, p, decl!);
    }
    const handled = new Set(bindings.filter((b) => b.ast && !this.ownedBy(b)).map((b) => b.ast));
    for (const { ast, scope } of this.index.writesNamed(sym.name)) {
      if (handled.has(ast.right) || this.memberSymbol(ast.left, scope) !== sym) continue;
      found = true;
      const value = { ast: ast.right, scope };
      this.visit(value, this.engine.extend(path, 'template', this.locate({ ast, scope }), `assigned to '${sym.name}' in a template`, sym.name), mode);
    }
    return found;
  }

  /** First arguments of `member.<method>(value)` calls in templates (`html.set($event)`, `saved.emit(x)`). */
  visitPushes(sym: ts.Symbol, methods: string[], path: Path): boolean {
    let found = false;
    for (const method of methods) {
      for (const { ast, scope } of this.index.callsNamed(method)) {
        if (this.memberSymbol((ast.receiver as PropertyRead).receiver, scope) !== sym) continue;
        found = true;
        this.visit({ ast: ast.args[0]!, scope }, this.engine.extend(path, 'template', this.locate({ ast, scope }), `written via ${sym.name}.${method}() in a template`, sym.name), 'value');
      }
    }
    return found;
  }

  /** Arguments templates pass as parameter `index` of a project method. */
  visitCallers(fn: ts.SignatureDeclaration, name: string, index: number, rest: boolean, param: ts.ParameterDeclaration, path: Path, mode: Mode): boolean {
    if (!this.index.models.length) return false;
    let found = false;
    const pname = nameOf(param) ?? '{…}';
    const cls = ts.isClassDeclaration(fn.parent) ? fn.parent : undefined;
    const handled = new Set<AST>();
    for (const t of (cls && this.userInput.get(cls)?.methodArgs.get(name)) ?? []) {
      if (t.argIndex !== index || this.ownedBy(t)) continue;
      found = true;
      handled.add(t.ast!);
      const p = this.engine.extend(path, 'template', t.location, `template passes user input to ${name}()`, pname);
      this.engine.addSourceAt({ kind: 'user-input', description: `template user input → ${name}()`, trust: 'medium' }, t.location, p, param);
    }
    const sites = this.index.callsNamed(name).filter((c) => this.targets(c, fn));
    if (sites.length > this.maxCallSites) this.engine.truncate();
    for (const { ast, scope } of sites.slice(0, this.maxCallSites)) {
      const args = rest ? ast.args.slice(index) : ast.args[index] ? [ast.args[index]!] : [];
      for (const arg of args) {
        if (handled.has(arg)) continue;
        found = true;
        this.visit({ ast: arg, scope }, this.engine.extend(path, 'argument', this.locate({ ast, scope }), `passed as '${pname}' to ${name}() in a template`, pname), mode);
      }
    }
    return found;
  }

  /** Template calls of a SignalStore method: `(click)="store.setHtml(value)"`. */
  visitStoreCallers(owner: { part: ts.CallExpression; name: string }, index: number, param: string, path: Path, mode: Mode): boolean {
    let found = false;
    for (const { ast, scope } of this.index.callsNamed(owner.name)) {
      const arg = ast.args[index];
      if (!arg || !this.storeMember(ast.receiver, scope)?.def.parts.has(owner.part)) continue;
      found = true;
      this.visit({ ast: arg, scope }, this.engine.extend(path, 'argument', this.locate({ ast, scope }), `passed as '${param}' to ${owner.name}() in a template`, param), mode);
    }
    return found;
  }

  /** `store.a.b` where `store` is a component member holding a SignalStore. */
  private storeMember(ast: AST, scope: TemplateValue['scope']) {
    const keys: string[] = [];
    let a = unwrap(ast);
    while (isRead(a) && !isOwnMember(a)) {
      const name = readName(a);
      if (!name) return undefined;
      keys.unshift(name);
      a = unwrap(a.receiver);
    }
    const def = keys.length && isRead(a) ? this.engine.stores.storeOfDeclaration(this.memberSymbol(a, scope)?.valueDeclaration) : undefined;
    return def && { def, keys };
  }

  private targets(call: TemplateCall, fn: ts.SignatureDeclaration): boolean {
    return this.symbols.functionOf(this.memberSymbol(call.ast.receiver, call.scope)?.valueDeclaration) === fn;
  }

  /** Value of `$event` for `(event)` on `node`. */
  private visitOutput(node: TemplateNode, event: string, location: SourceLocation, path: Path): void {
    const members = this.index.outputMembers(node, event);
    if (!members.length) return this.engine.unresolved(`$event of the '${event}' event`, location);
    for (const { member, approx } of members) {
      const p = this.engine.extend(path, 'template', location, `emitted by output '${event}'`, nameOf(member));
      this.engine.visitOutputMember(member, approx ? this.engine.approx(p, approx) : p);
    }
  }

  // ---------------------------------------------------------------- resolution

  private variable(ast: AST, scope: TemplateValue['scope']): ScopeVar | undefined {
    return ast instanceof PropertyRead && ast.receiver instanceof ImplicitReceiver && !((ast.receiver as AST) instanceof ThisReceiver) ? scope.lookup(ast.name) : undefined;
  }

  /** TypeScript symbol a template read refers to. */
  private memberSymbol(ast: AST, scope: TemplateValue['scope']): ts.Symbol | undefined {
    const a = unwrap(ast);
    if (!isRead(a)) return undefined;
    const name = readName(a);
    if (!name || this.variable(a, scope)) return undefined;
    const { checker } = this.symbols;
    try {
      const type = isOwnMember(a) ? checker.getTypeAtLocation(scope.model.cls) : this.typeOf(a.receiver, scope);
      const sym = type && checker.getPropertyOfType(checker.getNonNullableType(type), name);
      if (sym) {
        // Members of instantiated generics are transient copies; writes are indexed by the declared symbol.
        const own = sym.flags & ts.SymbolFlags.Transient && sym.valueDeclaration && ts.getNameOfDeclaration(sym.valueDeclaration);
        return (own && checker.getSymbolAtLocation(own)) || sym;
      }
      if (isOwnMember(a)) return undefined;
      // `inject(Service)` while framework types are unavailable.
      const member = this.symbols.declaredClassOf(this.memberSymbol(a.receiver, scope)?.valueDeclaration)?.members.find((m) => nameOf(m) === name);
      return member?.name && checker.getSymbolAtLocation(member.name);
    } catch {
      return undefined;
    }
  }

  private typeOf(ast: AST, scope: TemplateValue['scope']): ts.Type | undefined {
    const { checker } = this.symbols;
    const known = (t: ts.Type | undefined) => (t && !(t.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown)) ? checker.getNonNullableType(t) : undefined);
    const a = unwrap(ast);
    const v = this.variable(a, scope);
    if (v) {
      if (v.kind !== 'value' && v.kind !== 'element') return undefined;
      const t = this.typeOf(v.value.ast, v.value.scope);
      return v.kind === 'value' ? t : known(t && checker.getIndexTypeOfType(t, ts.IndexKind.Number));
    }
    if (isRead(a)) {
      const sym = this.memberSymbol(a, scope);
      return known(sym && checker.getTypeOfSymbol(sym));
    }
    if (a instanceof Call || a instanceof SafeCall) return known(this.typeOf(a.receiver, scope)?.getCallSignatures()[0]?.getReturnType());
    if (a instanceof BindingPipe && a.name === 'async') {
      const t = this.typeOf(a.exp, scope);
      return known(t && (t.flags & ts.TypeFlags.Object) && (t as ts.ObjectType).objectFlags & ts.ObjectFlags.Reference ? checker.getTypeArguments(t as ts.TypeReference)[0] : undefined);
    }
    return undefined;
  }

  /** Framework type of a component member, also without installed dependencies. */
  private is(ast: AST, scope: TemplateValue['scope'], module: string, ...names: string[]): boolean {
    const decl = this.memberSymbol(ast, scope)?.valueDeclaration;
    const name = decl && ts.getNameOfDeclaration(decl);
    return !!name && ts.isIdentifier(name) && originIs(this.symbols.typeOrigin(name), module, ...names);
  }

  private isSnapshot(ast: AST, scope: TemplateValue['scope']): boolean {
    const a = unwrap(ast);
    return this.is(a, scope, ROUTER, 'ActivatedRouteSnapshot') || (isRead(a) && readName(a) === 'snapshot' && this.is(a.receiver, scope, ROUTER, 'ActivatedRoute'));
  }

  /** Router and form sources read directly in a template. */
  private source(a: AST, scope: TemplateValue['scope'], mode: Mode): SourceMatch | undefined {
    const url = (description: string): SourceMatch => ({ kind: 'url', description, trust: 'high' });
    const container = (ast: AST) => {
      const c = unwrap(ast);
      const name = isRead(c) ? readName(c) : undefined;
      return name && ROUTE_CONTAINERS.has(name) && this.isSnapshot((c as Read).receiver, scope) ? name : undefined;
    };
    if (isRead(a) && !isOwnMember(a)) {
      const name = readName(a);
      if (mode === 'emitted') {
        if (name && (ROUTE_CONTAINERS.has(name) || name === 'fragment') && this.is(a.receiver, scope, ROUTER, 'ActivatedRoute')) return url(`ActivatedRoute.${name}`);
        return name === 'valueChanges' && this.is(a.receiver, scope, FORMS, ...FORM_TYPES) ? { kind: 'user-input', description: 'form valueChanges', trust: 'medium' } : undefined;
      }
      const params = container(a.receiver);
      if (params === 'queryParams' || params === 'params') return url(`${params === 'params' ? 'route parameter' : 'URL query parameter'} '${name ?? '…'}' (ActivatedRoute)`);
      if (name === 'fragment' && this.isSnapshot(a.receiver, scope)) return url('URL fragment (ActivatedRoute snapshot)');
      if (name === 'url' && this.is(a.receiver, scope, ROUTER, 'Router')) return url('Router.url');
      if (name === 'value' && this.is(a.receiver, scope, FORMS, ...FORM_TYPES)) return { kind: 'user-input', description: 'form control value', trust: 'medium' };
      if (name === 'value') {
        const v = this.variable(unwrap(a.receiver), scope);
        if (v?.kind === 'ref' && v.node.raw instanceof TmplAstElement && INPUT_ELEMENTS.has(v.node.raw.name)) {
          return { kind: 'user-input', description: `value of <${v.node.raw.name}> in the template`, trust: 'medium' };
        }
      }
    }
    if ((a instanceof Call || a instanceof SafeCall) && isRead(a.receiver) && ['get', 'getAll'].includes(readName(a.receiver) ?? '')) {
      const map = container(a.receiver.receiver);
      const key = a.args[0] && unwrap(a.args[0]);
      if (map === 'queryParamMap' || map === 'paramMap') {
        return url(`${map === 'paramMap' ? 'route parameter' : 'URL query parameter'}${key instanceof LiteralPrimitive ? ` '${String(key.value)}'` : ''} (ActivatedRoute)`);
      }
    }
    return undefined;
  }

  // ---------------------------------------------------------------- expressions

  visit(value: TemplateValue, path: Path, mode: Mode): void {
    const { scope } = value;
    const a = unwrap(value.ast);
    const v: TemplateValue = { ast: a, scope };
    const { engine } = this;
    const loc = this.locate(v);
    if (!engine.budget(path, `t:${scope.model.id}:${a.sourceSpan.start}:${a.sourceSpan.end}:${a.constructor.name}:${mode}`)) return;
    const each = (asts: AST[], p: Path) => {
      for (const ast of asts) this.visit({ ast, scope }, p, mode);
    };

    const src = this.source(a, scope, mode);
    if (src) return engine.addSourceAt(src, loc, path, scope.model.cls);
    if (isRead(a)) return this.visitRead(a, v, loc, path, mode);
    if (a instanceof Call || a instanceof SafeCall) return this.visitCall(a, v, loc, path, mode);
    if (a instanceof Conditional) return each([a.trueExp, a.falseExp], path);
    if (a instanceof Binary && !(a instanceof Unary) && (a.operation === '??' || a.operation === '||')) return each([a.left, a.right], path);
    if (a instanceof Binary && !(a instanceof Unary) && a.operation === '&&') return each([a.right], path);
    if (a instanceof BindingPipe) return this.visitPipe(a, v, loc, path, mode);
    if (mode === 'emitted') return engine.unsupported(`template observable expression ${a.constructor.name}`, loc);

    if (a instanceof LiteralPrimitive) return engine.constant(typeof a.value === 'string' ? a.value : undefined);
    if (a instanceof Interpolation) {
      const text = a.strings.join('');
      if (text) engine.constant(text);
      return each(a.expressions, whole(engine.extend(path, 'transform', loc, 'interpolated in a template')));
    }
    if (a instanceof TemplateLiteral) {
      engine.constant(a.elements.map((e) => e.text).join(''));
      return each(a.expressions, whole(engine.extend(path, 'transform', loc, 'interpolated into a template literal')));
    }
    if (a instanceof LiteralArray) {
      const index = selectedIndex(path);
      if (!a.expressions.length) return engine.constant();
      if (index === undefined || a.expressions.some((x) => x instanceof SpreadElement)) return each(a.expressions, engine.approx(inside(path), 'array element (element-insensitive)'));
      return a.expressions[index] ? each([a.expressions[index]], inside(path)) : engine.constant();
    }
    if (a instanceof LiteralMap) {
      const key = path.sel[0] === '*' ? undefined : path.sel[0];
      let any = false;
      a.values.forEach((ast, i) => {
        const k = a.keys[i];
        const name = k?.kind === 'property' ? k.key : undefined;
        if (key !== undefined && name !== undefined && name !== key) return;
        any = true;
        this.visit({ ast, scope }, engine.extend(name === undefined ? path : inside(path), 'property', this.locate({ ast, scope }), `stored in object property '${name ?? '…'}'`, name), mode);
      });
      if (!any) engine.constant();
      return;
    }
    if (a instanceof SpreadElement) return each([a.expression], path);
    if (a instanceof Unary || a instanceof PrefixNot || a instanceof TypeofExpression || a instanceof VoidExpression || a instanceof EmptyExpr
      || a instanceof RegularExpressionLiteral) return engine.constant();
    if (a instanceof Binary) {
      if (a.operation === '+') return each([a.left, a.right], whole(engine.extend(path, 'transform', loc, 'string concatenation')));
      return Binary.isAssignmentOperation(a.operation) ? each([a.right], path) : engine.constant();
    }
    engine.unsupported(`template expression ${a.constructor.name}`, loc);
  }

  private visitVariable(v: ScopeVar, name: string, loc: SourceLocation, path: Path, mode: Mode): void {
    const { engine } = this;
    const p = engine.extend(path, 'template', loc, `template variable '${name}'`, name);
    switch (v.kind) {
      case 'value': return this.visit(v.value, p, mode);
      case 'element':
        if (mode === 'emitted') return engine.unsupported('observable collection element in a template', loc);
        return this.visit(v.value, select(engine.approx(p, 'collection element (element-insensitive)'), '*'), mode);
      case 'constant': return engine.constant();
      case 'event': return this.visitOutput(v.node, v.event, loc, path);
      case 'outlet': return this.visitOutletContext(v, name, loc, p, mode);
      case 'ref': return engine.unresolved(`template reference '#${name}'`, loc);
      case 'unknown': return engine.unresolved(`template variable '${name}' is supplied by a directive`, loc);
    }
  }

  /** `let-x="key"` of an `<ng-template #ref>`: the `context` of every outlet in the same template that renders it. */
  private visitOutletContext(v: ScopeVar & { kind: 'outlet' }, name: string, loc: SourceLocation, path: Path, mode: Mode): void {
    const refs = new Set(v.template.references.map((r) => r.name));
    let found = false;
    for (const node of this.index.models.flatMap((m) => (m.nodes.some((n) => n.raw === v.template) ? m.nodes : []))) {
      const attrs = nodeAttributes(node.raw);
      const bound = (attr: string) => {
        const value = attrs.find((a) => a.name === attr)?.value;
        return value && typeof value !== 'string' ? unwrap(value) : undefined;
      };
      const outlet = bound('ngTemplateOutlet');
      if (!outlet) continue;
      // `cond ? a : b` or a class member can also denote this template.
      if (!(outlet instanceof PropertyRead && this.variable(outlet, node.scope)?.kind === 'ref')) {
        found = true;
        this.engine.unresolved('ngTemplateOutlet renders a template that could not be determined', this.locate({ ast: outlet, scope: node.scope }));
        continue;
      }
      if (!refs.has(outlet.name)) continue;
      found = true;
      const context = bound('ngTemplateOutletContext');
      if (!context) this.engine.constant();
      else if (context instanceof LiteralMap && context.keys.every((k) => k.kind === 'property')) {
        const at = context.keys.findIndex((k) => k.kind === 'property' && k.key === v.key);
        if (at < 0) this.engine.constant();
        else this.visit({ ast: context.values[at]!, scope: node.scope }, path, mode);
      } else this.visit({ ast: context, scope: node.scope }, select(path, v.key), mode);
    }
    if (!found) this.engine.unresolved(`template variable '${name}' is supplied by the code that renders the template`, loc);
  }

  private visitRead(a: Read, v: TemplateValue, loc: SourceLocation, path: Path, mode: Mode): void {
    const { engine, symbols } = this;
    const { scope } = v;
    const name = readName(a);
    const variable = this.variable(a, scope);
    if (variable) return this.visitVariable(variable, name!, loc, path, mode);
    if (name === 'length') return engine.constant();
    if (name) engine.addName(name);
    const container = () => this.visit({ ast: a.receiver, scope }, select(engine.extend(path, 'property', loc, `property '${name ?? '[computed]'}'`, name), name ?? '*'), mode);

    const sym = this.memberSymbol(a, scope);
    const decl = sym?.valueDeclaration ?? sym?.declarations?.[0];
    if (sym && decl && symbols.isProjectNode(decl)) {
      const signal = engine.signalOf(sym);
      if (signal && mode === 'value') return engine.visitSignalOf(signal, loc, path);
      if (!isOwnMember(a) && isStructural(decl) && mode === 'value') {
        container();
        return engine.visitFieldWrites(sym, path);
      }
      return engine.visitDeclaration(decl, sym, loc, EMPTY_ENV, path, mode);
    }
    if (isOwnMember(a)) return engine.unresolved(`'${name}' is not a visible member of ${scope.model.component}`, loc);
    if (mode === 'emitted') return engine.unresolved(`observable property '${name ?? '?'}' is not modeled`, loc);
    container();
  }

  private visitCall(a: Call | SafeCall, v: TemplateValue, loc: SourceLocation, selected: Path, mode: Mode): void {
    const { engine, symbols } = this;
    const { scope } = v;
    const path = whole(selected);
    const callee = unwrap(a.receiver);
    if (!isRead(callee) || this.variable(callee, scope)) return engine.unsupported('call of a computed function in a template', loc);
    const name = readName(callee) ?? '?';
    const store = this.storeMember(callee, scope);
    if (store) return engine.stores.visitMember(store.def, store.keys, a.args.map((ast) => ({ ast, scope })), EMPTY_ENV, loc, selected);
    const sym = this.memberSymbol(callee, scope);
    const decl = sym?.valueDeclaration;
    if (sym && !a.args.length) {
      const signal = engine.signalOf(sym);
      if (signal) return mode === 'value' ? engine.visitSignalOf(signal, loc, selected) : engine.unsupported('observable held in a signal', loc);
    }
    const args = a.args.map((ast) => ({ ast, scope }));
    const fn = symbols.functionOf(decl);
    if (fn) {
      engine.addName(name);
      const trusted = engine.trustedSanitizer(fn);
      if (trusted) return engine.sanitizedBy(trusted, loc);
      return engine.visitReturns(fn, args.map((x) => [x]), EMPTY_ENV, engine.extend(selected, 'return', loc, `returned from ${name}()`, name), mode);
    }
    if (isOwnMember(callee) || (decl && symbols.isProjectNode(decl)) || mode === 'emitted') return engine.unresolved(`return value of ${name}() in a template`, loc);
    if (name.startsWith('bypassSecurityTrust') && args[0]) {
      return this.visit(args[0], engine.extend(path, 'trust-bypass', loc, `marked as trusted by ${name}() (no sanitization)`), mode);
    }
    if (name === 'sanitize') return engine.unsupported('sanitizer call in a template', loc);
    const receiver = { ast: callee.receiver, scope };
    if (RECEIVER_METHODS.has(name)) {
      const p = engine.extend(path, 'transform', loc, `transformed by .${name}()`);
      this.visit(receiver, ARRAY_METHODS.has(name) ? anyElement({ ...p, sel: selected.sel }) : p, mode);
      const added = name === 'concat' ? args : name.startsWith('replace') ? args.slice(1) : [];
      for (const x of added) this.visit(x, p, mode);
      return;
    }
    const p = engine.approx(engine.extend(path, 'transform', loc, `through unmodeled call ${name}()`), `unmodeled call ${name}()`);
    for (const x of [receiver, ...args]) this.visit(x, p, mode);
  }

  private visitPipe(a: BindingPipe, v: TemplateValue, loc: SourceLocation, path: Path, mode: Mode): void {
    const { engine } = this;
    const { scope } = v;
    const input = { ast: a.exp, scope };
    const args = a.args.map((ast) => ({ ast, scope }));
    const cls = this.index.pipe(a.name, scope.model.cls);
    if (cls) {
      const transform = cls.members.find((m): m is ts.MethodDeclaration => ts.isMethodDeclaration(m) && nameOf(m) === 'transform');
      if (!transform) return engine.unresolved(`pipe '${a.name}' has no visible transform()`, loc);
      const trusted = engine.trustedSanitizer(transform);
      if (trusted) return engine.sanitizedBy(trusted, loc);
      return engine.visitReturns(transform, [input, ...args].map((x) => [x]), EMPTY_ENV, engine.extend(path, 'transform', loc, `transformed by pipe '${a.name}'`, a.name), mode);
    }
    if (mode === 'emitted') return engine.unsupported(`observable returned by pipe '${a.name}'`, loc);
    if (a.name === 'async') {
      const promise = this.typeOf(a.exp, scope)?.getSymbol()?.name === 'Promise';
      return this.visit(input, engine.extend(path, 'reactive', loc, 'unwrapped by the async pipe'), promise ? 'value' : 'emitted');
    }
    if (TEXT_PIPES.has(a.name)) return this.visit(input, engine.extend(a.name === 'slice' ? anyElement(path) : whole(path), 'transform', loc, `transformed by pipe '${a.name}'`), mode);
    if (FORMAT_PIPES.has(a.name)) {
      if (!args.length) engine.constant();
      for (const x of args) this.visit(x, engine.extend(whole(path), 'transform', loc, `argument of pipe '${a.name}'`), mode);
      return;
    }
    const p = engine.approx(engine.extend(whole(path), 'transform', loc, `through unmodeled pipe '${a.name}'`), `unmodeled pipe '${a.name}'`);
    for (const x of [input, ...args]) this.visit(x, p, mode);
  }
}
