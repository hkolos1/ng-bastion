import ts from 'typescript';
import {
  lowerConfidence,
  confidenceRank,
  type OriginNote,
  type SinkContext,
  type SourceLocation,
  type TaintAnalyzer,
  type TaintFlow,
  type TaintResult,
  type TaintSource,
  type TraceStep,
  type TraceStepKind,
} from '@ngbastion/plugin-api';
import type { AnalysisLimits } from '@ngbastion/config';
import type { Index } from '../code-index.js';
import type { Flow } from '../flow.js';
import { originIs, type Symbols } from '../symbols.js';
import type { TemplateModel, TemplateUserInput } from '../templates.js';
import { locationOf, memberName, memberObject, nameOf, returnExpressions, shortText, skipOuter } from '../util.js';
import {
  EMPTY_ENV, Env, anyElement, inside, isTemplateValue, refLocation, select, selectedIndex, whole,
  type Arg, type Binding, type Mode, type Path, type Ref,
} from './model.js';
import { matchMemberSource, matchObservableSource, matchSource, type SourceMatch } from './sources.js';
import { Stores } from './stores.js';
import { TemplateIndex } from './template-index.js';
import { TemplateValues } from './template-values.js';

interface TraceState {
  context: SinkContext;
  flows: TaintFlow[];
  flowKeys: Set<string>;
  unresolved: OriginNote[];
  sanitized: OriginNote[];
  constants: string[];
  constantLeaves: number;
  names: Set<string>;
  explored: Set<string>;
  visited: number;
  truncated: boolean;
}

const ORIGIN_PARTS = new Set(['origin', 'host', 'hostname', 'protocol', 'port']);
const SIGNAL_MODULES = ['@angular/core', '@angular/core/rxjs-interop'];
const PASSTHROUGH_OPERATORS = new Set([
  'tap', 'filter', 'take', 'takeUntil', 'takeUntilDestroyed', 'takeWhile', 'first', 'last', 'distinctUntilChanged',
  'distinctUntilKeyChanged', 'debounceTime', 'throttleTime', 'auditTime', 'sampleTime', 'delay', 'shareReplay', 'share',
  'retry', 'finalize', 'skip', 'skipWhile', 'timeout', 'observeOn', 'subscribeOn', 'single',
]);
const MAP_OPERATORS = new Set(['map']);
const FLATTEN_OPERATORS = new Set(['switchMap', 'mergeMap', 'concatMap', 'exhaustMap', 'flatMap']);
/** `(accumulator, value) => next` operators. */
const ACCUMULATORS = new Set(['scan', 'reduce', 'mergeScan', 'switchScan']);
/** Emit the source's values and the values of their arguments. */
const MERGE_OPERATORS = new Set(['mergeWith', 'concatWith', 'raceWith']);
/** Emit `[source, ...arguments]`. */
const TUPLE_OPERATORS = new Set(['withLatestFrom', 'combineLatestWith', 'zipWith']);
/** Emit arrays of source values. */
const COLLECT_OPERATORS = new Set(['toArray', 'bufferTime', 'bufferCount', 'buffer', 'bufferToggle', 'bufferWhen']);
const COMBINATORS = new Set(['combineLatest', 'forkJoin', 'zip', 'merge', 'concat', 'race']);
const VALUE_ADDING_OPERATORS = new Set(['startWith', 'defaultIfEmpty', 'endWith']);
const STRING_METHODS = new Set([
  'trim', 'trimStart', 'trimEnd', 'toLowerCase', 'toUpperCase', 'toLocaleLowerCase', 'toLocaleUpperCase', 'slice',
  'substring', 'substr', 'replace', 'replaceAll', 'concat', 'padStart', 'padEnd', 'normalize', 'at', 'charAt', 'split',
  'repeat', 'toString', 'valueOf', 'toWellFormed',
]);
const ARRAY_PASSTHROUGH = new Set(['join', 'slice', 'concat', 'flat', 'filter', 'reverse', 'sort', 'toSorted', 'toReversed', 'at', 'find', 'findLast', 'pop', 'shift', 'values']);
/** Methods of `ARRAY_PASSTHROUGH` that return one element. */
const ARRAY_ELEMENT = new Set(['at', 'find', 'findLast', 'pop', 'shift']);
const RECEIVER_PASSTHROUGH: Record<string, Set<string>> = {
  URLSearchParams: new Set(['get', 'getAll', 'toString']),
  URL: new Set(['toString', 'toJSON']),
  Response: new Set(['json', 'text', 'blob', 'arrayBuffer', 'formData']),
};
const NODE_PATH_MODULES = new Set(['path', 'node:path', 'path/posix', 'node:path/posix', 'path/win32', 'node:path/win32']);
const NODE_PATH_FUNCTIONS = new Set(['join', 'resolve', 'normalize', 'relative', 'basename', 'dirname', 'extname', 'format', 'toNamespacedPath']);
const FS_MODULES = new Set(['fs', 'node:fs', 'fs/promises', 'node:fs/promises']);
/** `fs` calls whose result is what is stored at the path, not something derived from the path. */
const FS_READ = /^(readFile|createReadStream|readdir|read|readv|readlink|[lf]?stat|statfs|exists|access|open|opendir|openAsBlob)(Sync)?$/;
const GLOBAL_PASSTHROUGH = new Set(['String', 'decodeURIComponent', 'decodeURI', 'atob', 'btoa', 'unescape', 'structuredClone']);
const NUMERIC = new Set(['Number', 'parseInt', 'parseFloat', 'Boolean', 'isNaN', 'isFinite']);

interface SignalInfo {
  factory: string;
  init: ts.CallExpression;
  sym: ts.Symbol;
}

export interface TaintStats {
  traces: number;
  truncated: number;
  unsupported: Map<string, number>;
  timedOut: boolean;
}

/**
 * Demand-driven backward taint analysis.
 *
 * `trace(expr)` walks from a sink argument back through assignments, parameters
 * (via call sites or bound arguments), returns, class properties, template
 * bindings, selected RxJS operators and Angular signals until it reaches modeled
 * sources, constants, recognized sanitizers or something it cannot resolve.
 * Every limit hit is surfaced as `truncated` — results are never silently cut.
 */
export class TaintEngine implements TaintAnalyzer {
  private readonly cache = new Map<string, TaintResult>();
  private state!: TraceState;
  private readonly deadline: number;
  private readonly templates: TemplateValues;
  readonly stores: Stores;
  readonly stats: TaintStats = { traces: 0, truncated: 0, unsupported: new Map(), timedOut: false };

  constructor(
    private readonly symbols: Symbols,
    private readonly index: Index,
    private readonly flow: Flow,
    private readonly limits: AnalysisLimits,
    templates: { models: TemplateModel[]; userInput: Map<ts.ClassDeclaration, TemplateUserInput> },
    private readonly trustedSanitizers: string[] = [],
    startedAt = Date.now(),
  ) {
    this.deadline = startedAt + limits.maxTimeMs;
    this.stores = new Stores(this, symbols, index, flow, limits.maxCallSites);
    this.templates = new TemplateValues(this, symbols, new TemplateIndex(templates.models, index, symbols), templates.userInput, limits.maxCallSites);
  }

  sourceOf(expression: ts.Expression): TaintSource | undefined {
    const m = matchSource(expression, this.symbols);
    return m ? { ...m, location: locationOf(expression), node: expression } : undefined;
  }

  trace(expression: ts.Expression, options: { context?: SinkContext } = {}): TaintResult {
    const context = options.context ?? 'generic';
    const key = `${expression.getSourceFile().fileName}:${expression.pos}:${expression.end}:${context}`;
    const cached = this.cache.get(key);
    if (cached) return cached;
    this.stats.traces++;
    this.state = {
      context, flows: [], flowKeys: new Set(), unresolved: [], sanitized: [], constants: [], constantLeaves: 0,
      names: new Set(), explored: new Set(), visited: 0, truncated: false,
    };
    const file = expression.getSourceFile().fileName;
    this.visit(expression, EMPTY_ENV, { sel: [], depth: 0, hops: 0, file });
    const s = this.state;
    if (s.truncated) this.stats.truncated++;
    const result: TaintResult = {
      flows: s.flows.sort((a, b) => confidenceRank(b.confidence) - confidenceRank(a.confidence)),
      unresolved: dedupeNotes(s.unresolved),
      sanitized: dedupeNotes(s.sanitized),
      constant: !s.flows.length && !s.unresolved.length && !s.sanitized.length && !s.truncated,
      constants: [...new Set(s.constants)],
      names: [...s.names],
      truncated: s.truncated,
    };
    this.cache.set(key, result);
    return result;
  }

  // ---------------------------------------------------------------- leaves

  // Members without `private` are shared with the template evaluator (template-values.ts).

  extend(path: Path, kind: TraceStepKind, at: Ref, description: string, symbol?: string): Path {
    const location = refLocation(at);
    const { file } = location;
    const step: TraceStep = { kind, location, description, ...(symbol ? { symbol } : {}) };
    return { step, parent: path, sel: path.sel, depth: path.depth + 1, hops: path.hops + (file !== path.file ? 1 : 0), file };
  }

  approx(path: Path, reason: string): Path {
    return { ...path, approx: reason, parent: path, step: undefined } as Path;
  }

  private addSource(match: SourceMatch, node: ts.Node, path: Path) {
    this.addSourceAt(match, locationOf(node), path, node);
  }

  /** Template-originated sources have a location outside the TypeScript AST. */
  addSourceAt(match: SourceMatch, location: SourceLocation, path: Path, node: ts.Node) {
    const s = this.state;
    const key = `${location.file}:${location.line}:${location.column}:${match.kind}`;
    if (s.flowKeys.has(key)) return;
    if (s.flows.length >= this.limits.maxPathsPerSink) {
      s.truncated = true;
      return;
    }
    s.flowKeys.add(key);
    const steps: TraceStep[] = [];
    const approximations: string[] = [];
    for (let p: Path | undefined = path; p; p = p.parent) {
      if (p.step) steps.push(p.step);
      if (p.approx) approximations.push(p.approx);
    }
    const sourceStep: TraceStep = { kind: 'source', location, description: match.description };
    const dedup = steps.filter((st, i) => i === 0 || !sameLoc(st, steps[i - 1]!));
    const confidence = lowerConfidence(match.trust, Math.min(2, new Set(approximations).size));
    s.flows.push({
      source: { ...match, location, node },
      steps: [sourceStep, ...dedup.filter((st) => !sameLoc(st, sourceStep))],
      confidence,
      approximations: [...new Set(approximations)].reverse(),
    });
  }

  unresolved(reason: string, at: Ref) {
    if (this.state.unresolved.length < 20) this.state.unresolved.push({ reason, location: refLocation(at) });
  }

  truncate() {
    this.state.truncated = true;
  }

  constant(value?: string) {
    this.state.constantLeaves++;
    if (value !== undefined && this.state.constants.length < 20) this.state.constants.push(value);
  }

  private readonly unsupportedNodes = new Set<string>();
  unsupported(what: string, at: Ref) {
    const { file, line, column } = refLocation(at);
    const key = `${file}:${line}:${column}:${what}`;
    if (!this.unsupportedNodes.has(key)) {
      this.unsupportedNodes.add(key);
      this.stats.unsupported.set(what, (this.stats.unsupported.get(what) ?? 0) + 1);
    }
    this.unresolved(`unsupported: ${what}`, at);
  }

  budget(path: Path, key: string): boolean {
    const s = this.state;
    if (path.sel.length) key += `:${path.sel.join('.')}`;
    if (s.explored.has(key)) return false;
    s.explored.add(key);
    if (++s.visited > this.limits.maxVisitedNodes || path.depth > this.limits.maxDepth || path.hops > this.limits.maxFileHops) {
      s.truncated = true;
      return false;
    }
    if (Date.now() > this.deadline) {
      this.stats.timedOut = true;
      s.truncated = true;
      return false;
    }
    return true;
  }

  private visitAny(expr: ts.Expression, env: Env, path: Path, mode: Mode) {
    if (mode === 'value') this.visit(expr, env, path);
    else this.visitEmitted(expr, env, path, undefined);
  }

  visitArg(arg: Arg, env: Env, path: Path, mode: Mode) {
    if (isTemplateValue(arg)) this.templates.visit(arg, path, mode);
    else this.visitAny(arg, env, path, mode);
  }

  // ---------------------------------------------------------------- values

  private visit(expression: ts.Expression, env: Env, path: Path): void {
    const e = skipOuter(expression);
    if (!this.budget(path, `v:${nodeKey(e)}:${env.id}`)) return;

    const src = matchSource(e, this.symbols);
    if (src) return this.addSource(src, e, path);

    if (ts.isStringLiteralLike(e)) return this.constant(e.text);
    if (ts.isNumericLiteral(e) || ts.isBigIntLiteral(e) || ts.isRegularExpressionLiteral(e)
      || e.kind === ts.SyntaxKind.TrueKeyword || e.kind === ts.SyntaxKind.FalseKeyword
      || e.kind === ts.SyntaxKind.NullKeyword || e.kind === ts.SyntaxKind.ThisKeyword
      || ts.isArrowFunction(e) || ts.isFunctionExpression(e) || ts.isClassExpression(e)
      || ts.isTypeOfExpression(e) || ts.isVoidExpression(e) || ts.isDeleteExpression(e)
      || ts.isPrefixUnaryExpression(e) || ts.isPostfixUnaryExpression(e)) {
      return this.constant();
    }
    if (ts.isTemplateExpression(e)) {
      this.constant(e.head.text);
      const p = whole(this.extend(path, 'transform', e, 'interpolated into a template literal'));
      for (const span of e.templateSpans) this.visit(span.expression, env, p);
      return;
    }
    if (ts.isBinaryExpression(e)) return this.visitBinary(e, env, path);
    if (ts.isConditionalExpression(e)) {
      this.visit(e.whenTrue, env, path);
      this.visit(e.whenFalse, env, path);
      return;
    }
    if (ts.isAwaitExpression(e)) return this.visit(e.expression, env, path);
    if (ts.isIdentifier(e)) return this.visitIdentifier(e, env, path, 'value');
    if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) return this.visitMember(e, env, path, 'value');
    if (ts.isCallExpression(e)) return this.visitCall(e, env, path);
    if (ts.isNewExpression(e)) return this.visitNew(e, env, path);
    if (ts.isArrayLiteralExpression(e)) return this.visitArrayLiteral(e, env, path);
    if (ts.isObjectLiteralExpression(e)) return this.visitObjectLiteral(e, env, path);
    if (ts.isTaggedTemplateExpression(e)) return this.unsupported('tagged template', e);
    this.unsupported(`expression kind ${ts.SyntaxKind[e.kind]}`, e);
  }

  private visitArrayLiteral(e: ts.ArrayLiteralExpression, env: Env, path: Path) {
    const index = selectedIndex(path);
    if (index !== undefined && !e.elements.slice(0, index + 1).some(ts.isSpreadElement)) {
      const el = e.elements[index];
      return el ? this.visit(el, env, inside(path)) : this.constant();
    }
    const p = this.approx(path, 'array element (element-insensitive)');
    for (const el of e.elements) {
      if (ts.isSpreadElement(el)) this.visit(el.expression, env, anyElement(p));
      else this.visit(el, env, inside(p));
    }
    if (!e.elements.length) this.constant();
  }

  private visitObjectLiteral(e: ts.ObjectLiteralExpression, env: Env, path: Path) {
    const key = path.sel[0] === '*' ? undefined : path.sel[0];
    const p = inside(path);
    let any = false;
    // Later properties win, so a selected property hides everything before it.
    for (const m of [...e.properties].reverse()) {
      const name = nameOf(m);
      if (ts.isSpreadAssignment(m)) {
        any = true;
        this.visit(m.expression, env, key === undefined ? this.approx(path, 'object spread') : path);
        continue;
      }
      if (key !== undefined && name !== undefined && name !== key) continue;
      any = true;
      if (ts.isPropertyAssignment(m)) {
        this.visit(m.initializer, env, this.extend(p, 'property', m, `stored in object property '${name ?? '?'}'`, name));
      } else if (ts.isShorthandPropertyAssignment(m)) {
        this.visit(m.name, env, this.extend(p, 'property', m, `stored in object property '${m.name.text}'`, m.name.text));
      } else if (ts.isGetAccessorDeclaration(m)) {
        for (const x of returnExpressions(m)) this.visit(x, env, this.extend(p, 'return', x, `returned from getter '${name ?? '?'}'`));
      } else this.constant(); // a method
      if (key !== undefined && name === key) return;
    }
    if (!any) this.constant();
  }

  private visitBinary(e: ts.BinaryExpression, env: Env, path: Path) {
    const k = e.operatorToken.kind;
    if (k === ts.SyntaxKind.PlusToken) {
      const p = whole(this.extend(path, 'transform', e, 'string concatenation'));
      this.visit(e.left, env, p);
      this.visit(e.right, env, p);
    } else if (k === ts.SyntaxKind.QuestionQuestionToken || k === ts.SyntaxKind.BarBarToken) {
      this.visit(e.left, env, path);
      this.visit(e.right, env, path);
    } else if (k === ts.SyntaxKind.AmpersandAmpersandToken || k === ts.SyntaxKind.CommaToken
      || k === ts.SyntaxKind.EqualsToken || k === ts.SyntaxKind.QuestionQuestionEqualsToken || k === ts.SyntaxKind.BarBarEqualsToken) {
      this.visit(e.right, env, path);
    } else if (k === ts.SyntaxKind.PlusEqualsToken) {
      this.visit(e.left, env, path);
      this.visit(e.right, env, path);
    } else this.constant(); // comparisons and arithmetic yield booleans / numbers
  }

  private visitIdentifier(id: ts.Identifier, env: Env, path: Path, mode: Mode) {
    if (id.text === 'undefined') return this.constant();
    let raw: ts.Symbol | undefined;
    try {
      // `{ x }`: the name resolves to the property; the value is the variable `x`.
      raw = ts.isShorthandPropertyAssignment(id.parent) && id.parent.name === id
        ? this.symbols.checker.getShorthandAssignmentValueSymbol(id.parent)
        : this.symbols.checker.getSymbolAtLocation(id);
    } catch {
      raw = undefined;
    }
    const sym = this.symbols.resolveAlias(raw);
    if (!sym) return this.unresolved(`unresolved identifier '${id.text}'`, id);
    const decl = sym.valueDeclaration ?? sym.declarations?.[0];
    if (!decl) return this.unresolved(`unresolved identifier '${id.text}'`, id);
    if (ts.isImportSpecifier(decl) || ts.isImportClause(decl) || ts.isNamespaceImport(decl)) {
      return this.unresolved(`'${id.text}' is imported from a module that could not be resolved`, id);
    }
    this.addName(id.text);
    this.visitDeclaration(decl, sym, id, env, path, mode);
  }

  addName(name: string) {
    if (this.state.names.size < 60) this.state.names.add(name);
  }

  visitDeclaration(decl: ts.Declaration, sym: ts.Symbol, ref: Ref, env: Env, path: Path, mode: Mode) {
    const name = sym.name;
    if (!this.symbols.isProjectNode(decl)) {
      if (mode === 'emitted') return this.unresolved(`external observable '${name}'`, ref);
      return this.unresolved(`external value '${name}'`, ref);
    }
    // `import data from './x.json'`: build-time project data, a constant.
    if (ts.isSourceFile(decl) && decl.fileName.endsWith('.json')) return this.constant();
    if (ts.isParameter(decl)) return this.visitParameter(decl, env, path, mode);
    if (ts.isBindingElement(decl)) return this.visitBindingElement(decl, env, path, mode);
    if (ts.isVariableDeclaration(decl)) {
      const list = decl.parent;
      if (ts.isCatchClause(list)) return this.unresolved('caught exception', decl);
      if (ts.isVariableDeclarationList(list) && (ts.isForOfStatement(list.parent) || ts.isForInStatement(list.parent))) {
        const iter = list.parent.expression;
        const p = this.approx(this.extend(path, 'assignment', decl, `iterated from ${shortText(iter, 40)}`, name), 'collection element (element-insensitive)');
        return this.visit(iter, env, ts.isForOfStatement(list.parent) ? select(p, '*') : whole(p));
      }
      let found = false;
      if (decl.initializer) {
        found = true;
        this.visitAny(decl.initializer, env, this.extend(path, 'assignment', decl, `assigned to '${name}'`, name), mode);
      }
      for (const rhs of this.index.writesTo(sym)) {
        found = true;
        this.visitAny(rhs, env, this.extend(path, 'assignment', rhs.parent, `assigned to '${name}'`, name), mode);
      }
      if (mode === 'emitted') found = this.visitSubjectWrites(sym, path) || found;
      if (!found) this.unresolved(`'${name}' has no visible assignment`, decl);
      return;
    }
    if (ts.isPropertyDeclaration(decl) || ts.isPropertyAssignment(decl) || ts.isShorthandPropertyAssignment(decl)
      || ts.isGetAccessorDeclaration(decl) || ts.isPropertySignature(decl)) {
      return this.visitProperty(decl, sym, ref, path, mode);
    }
    if (ts.isFunctionDeclaration(decl) || ts.isMethodDeclaration(decl) || ts.isClassDeclaration(decl)
      || ts.isEnumDeclaration(decl) || ts.isEnumMember(decl)) {
      if (ts.isEnumMember(decl) && decl.initializer) return this.visit(decl.initializer, env, path);
      return this.constant();
    }
    if (ts.isSetAccessorDeclaration(decl)) {
      const getter = sym.declarations?.find(ts.isGetAccessorDeclaration);
      return getter ? this.visitProperty(getter, sym, ref, path, mode) : this.unresolved(`'${name}' has no getter`, ref);
    }
    this.unsupported(`declaration kind ${ts.SyntaxKind[decl.kind]}`, ref);
  }

  readonly nodeKey = nodeKey;

  /** Assignments to a field of an interface, type literal or object literal, on any object of that type. */
  visitFieldWrites(sym: ts.Symbol, path: Path) {
    for (const rhs of this.index.writesTo(sym)) {
      this.visit(rhs, EMPTY_ENV, this.extend(path, 'assignment', rhs.parent, `assigned to property '${sym.name}'`, sym.name));
    }
  }

  private visitProperty(decl: ts.Declaration, sym: ts.Symbol, ref: Ref, path: Path, mode: Mode) {
    const name = sym.name;
    const env = EMPTY_ENV;
    const p = this.extend(path, 'property', ref, `read from property '${name}'`, name);
    let found = false;
    if ((ts.isPropertyDeclaration(decl) || ts.isPropertyAssignment(decl)) && decl.initializer) {
      found = true;
      this.visitAny(decl.initializer, env, p, mode);
    } else if (ts.isShorthandPropertyAssignment(decl)) {
      found = true;
      this.visitIdentifier(decl.name, env, p, mode);
    } else if (ts.isGetAccessorDeclaration(decl)) {
      for (const r of returnExpressions(decl)) {
        found = true;
        this.visitAny(r, env, this.extend(p, 'return', r, `returned from getter '${name}'`), mode);
      }
    }
    for (const rhs of this.index.writesTo(sym)) {
      found = true;
      this.visitAny(rhs, env, this.extend(p, 'assignment', rhs.parent, `assigned to property '${name}'`, name), mode);
    }
    if (mode === 'emitted') found = this.visitSubjectWrites(sym, p) || found;
    found = this.templates.visitWrites(sym, p, mode) || found;
    // `@Input()` fields; inputs declared as accessors reach the field through the setter parameter.
    if (ts.isPropertyDeclaration(decl) && ts.isClassDeclaration(decl.parent) && this.templates.index.inputOf(decl.parent, name)) {
      found = true;
      this.templates.visitInput(decl.parent, name, decl, p, mode);
    }
    if (!found) {
      this.unresolved(ts.isPropertySignature(decl)
        ? `property '${name}' is declared on an interface/type; its values are not tracked`
        : `property '${name}' has no visible assignment`, ref);
    }
  }

  private visitBindingElement(be: ts.BindingElement, env: Env, path: Path, mode: Mode) {
    // Keys from the destructured value down to this element: `[a, { b: c }]` binds c to ['1', 'b'].
    const keys: string[] = [];
    let outer = be;
    let prop: string | undefined;
    for (;;) {
      const pattern: ts.BindingPattern = outer.parent;
      const isArray = ts.isArrayBindingPattern(pattern);
      const name = outer.propertyName && (ts.isIdentifier(outer.propertyName) || ts.isStringLiteral(outer.propertyName))
        ? outer.propertyName.text
        : !outer.propertyName && ts.isIdentifier(outer.name) ? outer.name.text : undefined;
      prop = isArray ? undefined : name;
      if (outer.dotDotDotToken) {
        if (isArray && path.sel.length) path = anyElement(path); // `[a, ...rest]`: rest[0] is a later element
      } else keys.unshift(isArray ? String(pattern.elements.indexOf(outer)) : name ?? '*');
      if (!ts.isBindingElement(pattern.parent)) break;
      outer = pattern.parent;
    }
    const pattern = outer.parent;
    const container = pattern.parent as ts.VariableDeclaration | ts.ParameterDeclaration;
    const own = keys[keys.length - 1];
    const p = this.extend(path, 'assignment', be, `destructured${own && !ts.isArrayBindingPattern(be.parent) ? ` property '${own}'` : ''}`, own);
    if (be.initializer) this.visitAny(be.initializer, env, p, mode);
    // In `emitted` mode the selection describes the emissions, not the object holding the observable.
    const selected = mode === 'value' ? select(p, ...keys) : p;
    if (ts.isVariableDeclaration(container)) {
      const list = container.parent;
      if (ts.isVariableDeclarationList(list) && ts.isForOfStatement(list.parent)) {
        return this.visit(list.parent.expression, env, select(this.approx(selected, 'collection element (element-insensitive)'), '*'));
      }
      if (!container.initializer) return this.unsupported('destructuring without an initializer', be);
      const init = skipOuter(container.initializer);
      if (ts.isObjectBindingPattern(pattern)) {
        const src = matchMemberSource(init, prop, this.symbols);
        if (src) return this.addSource(src, be, p);
        if (mode === 'emitted' && keys.length === 1 && ts.isObjectLiteralExpression(init)) {
          const member = init.properties.find((m) => nameOf(m) === prop);
          if (member && ts.isPropertyAssignment(member)) return this.visitAny(member.initializer, env, p, mode);
        }
      }
      return this.visitAny(container.initializer, env, selected, mode);
    }
    if (prop === 'data' && originIs(this.symbols.typeOrigin(pattern as unknown as ts.Expression), 'dom', 'MessageEvent')) {
      return this.addSource({ kind: 'message', description: 'MessageEvent.data (destructured)', trust: 'high' }, be, p);
    }
    this.visitParameter(container, env, selected, mode);
  }

  private visitMember(e: ts.PropertyAccessExpression | ts.ElementAccessExpression, env: Env, path: Path, mode: Mode) {
    const name = memberName(e);
    if (name === 'length') return this.constant();
    // `location.origin` / `.host` / `.protocol` are the application's own origin, not attacker-controlled URL parts.
    if (name && ORIGIN_PARTS.has(name) && originIs(this.symbols.typeOrigin(e.expression), 'dom', 'Location')) return this.constant();
    if (name) this.addName(name);
    if (name === 'currentValue' && mode === 'value' && this.visitChange(e, path)) return;
    let sym = this.symbols.symbolAt(e);
    let decl = sym?.valueDeclaration ?? sym?.declarations?.[0];
    if (!sym && name) {
      // `inject(Service).field` while framework types are unavailable: use the declared class.
      const member = this.symbols.declaredClass(e.expression)?.members.find((m) => nameOf(m) === name);
      const msym = member?.name && this.symbols.checker.getSymbolAtLocation(member.name);
      if (member && msym) {
        sym = msym;
        decl = member;
      }
    }
    // `state.html` / `pair[1]` where a callback parameter stands for an emission or a store state.
    const root = mode === 'value' ? this.parameterChain(e, env) : undefined;
    if (root) return this.visitBound(root.binding, root.param, select(this.extend(path, 'property', e, `property '${name ?? '[computed]'}'`, name), ...root.keys), mode);
    if (sym && decl && this.symbols.isProjectNode(decl)) {
      if (mode === 'emitted' || !isStructural(decl)) return this.visitDeclaration(decl, sym, e, env, path, mode);
      this.visit(e.expression, env, select(this.extend(path, 'property', e, `property '${name ?? '?'}'`, name), name ?? '*'));
      return this.visitFieldWrites(sym, path);
    }
    if (mode === 'emitted') {
      if (name === 'asObservable') return this.visitEmitted(e.expression, env, path, undefined);
      return this.unresolved(`observable property '${name ?? '?'}' is not modeled`, e);
    }
    const p = select(this.extend(path, 'property', e, `property '${name ?? '[computed]'}'`, name), name ?? '*');
    if (decl) return this.visit(e.expression, env, p); // property of a library type (URL, Location, …)
    this.visit(e.expression, env, p); // container taint flows to its fields
  }

  /** `param.a.b` where `param` is bound to emissions (not to an argument expression, whose own declarations are more precise). */
  private parameterChain(e: ts.Expression, env: Env): { param: ts.ParameterDeclaration; binding: Binding; keys: string[] } | undefined {
    const keys: string[] = [];
    let x = skipOuter(e);
    while (ts.isPropertyAccessExpression(x) || ts.isElementAccessExpression(x)) {
      keys.unshift(memberName(x) ?? '*');
      x = skipOuter(x.expression);
    }
    const param = ts.isIdentifier(x) ? this.symbols.declarationOf(x) : undefined;
    const binding = param && ts.isParameter(param) ? env.lookup(param) : undefined;
    return binding && binding.kind !== 'expr' && binding.kind !== 'element' ? { param: param as ts.ParameterDeclaration, binding, keys } : undefined;
  }

  /** `changes['html'].currentValue` in `ngOnChanges(changes)`: the bound input. */
  private visitChange(e: ts.PropertyAccessExpression | ts.ElementAccessExpression, path: Path): boolean {
    const input = memberName(e.expression);
    const changes = memberObject(e.expression);
    const param = input && changes && this.symbols.declarationOf(changes);
    if (!param || !ts.isParameter(param) || nameOf(param.parent) !== 'ngOnChanges' || !ts.isClassDeclaration(param.parent.parent)) return false;
    const cls = param.parent.parent;
    if (!this.templates.index.inputOf(cls, input)) return false;
    this.templates.visitInput(cls, input, e, this.extend(path, 'property', e, `new value of input '${input}'`, input), 'value');
    return true;
  }

  // ---------------------------------------------------------------- parameters & callbacks

  private visitBound(bound: Binding, param: ts.ParameterDeclaration, path: Path, mode: Mode) {
    const pname = nameOf(param) ?? '{…}';
    if (bound.kind === 'state') return mode === 'value' ? bound.visit(path) : this.unresolved(`observable held in '${pname}'`, param);
    if (bound.kind === 'emitted') return this.visitEmittedValue(bound.obs, bound.env, path, bound.upto, mode, param);
    if (bound.kind === 'element') {
      const p = this.extend(path, 'argument', bound.items, `passed as '${pname}'`, pname);
      return mode === 'value' ? this.visit(bound.items, bound.env, select(p, '*')) : this.unresolved(`observable passed through callback parameter '${pname}'`, param);
    }
    for (const x of bound.exprs) {
      this.visitArg(x, bound.env, this.extend(path, 'argument', isTemplateValue(x) ? this.templates.locate(x) : x, `passed as '${pname}'`, pname), mode);
    }
    if (!bound.exprs.length) this.constant();
  }

  private visitParameter(param: ts.ParameterDeclaration, env: Env, path: Path, mode: Mode) {
    const pname = ts.isIdentifier(param.name) ? param.name.text : '{…}';
    const bound = env.lookup(param);
    if (bound) return this.visitBound(bound, param, path, mode);
    const fn = param.parent as ts.SignatureDeclaration;
    const idx = fn.parameters.indexOf(param);
    const fnName = nameOf(fn) ?? (ts.isVariableDeclaration(fn.parent) ? nameOf(fn.parent) : undefined) ?? 'callback';
    let found = false;

    // Inline callbacks: `obs.subscribe(v => …)`, `.pipe(map(v => …))`, `.then(v => …)`, `arr.map(v => …)`.
    let holder: ts.Node = fn.parent;
    while (ts.isParenthesizedExpression(holder)) holder = holder.parent;
    if ((ts.isArrowFunction(fn) || ts.isFunctionExpression(fn))) {
      if ((ts.isCallExpression(holder) || ts.isNewExpression(holder)) && holder.arguments?.some((a) => skipOuter(a) === fn)) {
        found = this.callbackContext(holder, idx, env, path, mode, param) || found;
        if (found) return;
      }
      // `subscribe({ next: v => … })`
      if (ts.isPropertyAssignment(holder) && nameOf(holder) === 'next' && ts.isObjectLiteralExpression(holder.parent)
        && ts.isCallExpression(holder.parent.parent) && memberName(holder.parent.parent.expression) === 'subscribe') {
        return void this.callbackContext(holder.parent.parent, idx, env, path, mode, param);
      }
    }
    for (const use of this.index.callbackUses(fn)) found = this.callbackContext(use.call, idx, env, path, mode, param) || found;

    // `@Input() set html(value)`, and assignments to any other setter.
    if (ts.isSetAccessorDeclaration(fn)) {
      const prop = this.symbols.checker.getSymbolAtLocation(fn.name);
      for (const rhs of (prop && this.index.writesTo(prop)) ?? []) {
        found = true;
        this.visitAny(rhs, EMPTY_ENV, this.extend(path, 'assignment', rhs.parent, `assigned to property '${fnName}'`, fnName), mode);
      }
      if (ts.isClassDeclaration(fn.parent) && this.templates.index.inputOf(fn.parent, fnName)) {
        found = true;
        this.templates.visitInput(fn.parent, fnName, param, path, mode);
      }
      if (prop && this.templates.visitWrites(prop, path, mode)) found = true;
    } else if (nameOf(fn)) found = this.templates.visitCallers(fn, fnName, idx, !!param.dotDotDotToken, param, path, mode) || found;

    const store = this.stores.methodOwner(fn);
    if (store) found = this.templates.visitStoreCallers(store, idx, pname, path, mode) || found;
    const direct = this.index.callsTo(fn);
    const calls = store ? [...new Set([...direct, ...this.stores.methodCalls(store)])] : direct;
    if (calls.length > this.limits.maxCallSites) this.state.truncated = true;
    for (const call of calls.slice(0, this.limits.maxCallSites)) {
      const args = call.arguments ?? [];
      const selected = param.dotDotDotToken ? args.slice(idx) : args[idx] ? [args[idx]!] : [];
      const callerEnv = EMPTY_ENV;
      for (const a of selected) {
        found = true;
        const arg = ts.isSpreadElement(a) ? a.expression : a;
        const p = this.extend(path, 'argument', call, `passed as '${pname}' to ${fnName}()`, pname);
        // A rest parameter collects the arguments: `args[0]` is one of them.
        this.visitAny(arg, callerEnv, param.dotDotDotToken ? (ts.isSpreadElement(a) ? anyElement(p) : inside(p)) : p, mode);
      }
      if (!selected.length && param.initializer) {
        found = true;
        this.visitAny(param.initializer, callerEnv, path, mode);
      }
    }
    if (found) return;
    if (ts.isConstructorDeclaration(fn)) return this.unresolved(`constructor parameter '${pname}' (provided by dependency injection)`, param);
    const decorated = ts.canHaveDecorators(fn) && (ts.getDecorators(fn)?.length ?? 0) > 0;
    this.unresolved(decorated
      ? `parameter '${pname}' of framework-invoked handler ${fnName}()`
      : `parameter '${pname}' of ${fnName}() has no visible callers`, param);
  }

  /** Value a callback parameter receives, given the call the callback is passed to. Returns false when not modeled. */
  private callbackContext(call: ts.CallExpression | ts.NewExpression, paramIndex: number, env: Env, path: Path, mode: Mode, param: ts.ParameterDeclaration): boolean {
    const callee = skipOuter(call.expression);
    const method = ts.isIdentifier(callee) ? callee.text : memberName(callee);
    const recv = memberObject(callee);
    if (!method) return false;
    if (method === 'subscribe' && recv && paramIndex === 0) {
      this.visitEmittedValue(recv, env, this.extend(path, 'reactive', call, 'emitted to subscribe()'), undefined, mode, param);
      return true;
    }
    // Operator inside `source.pipe(op1, op2, …)`.
    const pipe = call.parent;
    if (ts.isCallExpression(call) && ts.isIdentifier(callee) && ts.isCallExpression(pipe) && memberName(pipe.expression) === 'pipe') {
      const binding = this.operatorParameters(pipe, call, pipe.arguments.indexOf(call) + 1, method, env)[paramIndex];
      if (binding) {
        this.visitBound(binding, param, path, mode);
        return true;
      }
    }
    if (method === 'then' && recv && paramIndex === 0) {
      this.visitAny(recv, env, this.extend(path, 'reactive', call, 'resolved value passed to then()'), mode);
      return true;
    }
    if (['map', 'forEach', 'filter', 'find', 'some', 'every', 'flatMap', 'findLast'].includes(method) && recv && paramIndex === 0
      && !ts.isIdentifier(callee)) {
      this.visit(recv, env, select(this.approx(this.extend(path, 'transform', call, `element passed to ${method}()`), 'collection element (element-insensitive)'), '*'));
      return true;
    }
    if (method === 'update' && recv && paramIndex === 0 && this.signalDeclaration(recv)) {
      this.visitSignal(recv, env, path);
      return true;
    }
    return false;
  }

  /** Value emitted by `obs` (optionally only the first `upto` pipe operators), consumed as value or observable. */
  private visitEmittedValue(obs: ts.Expression, env: Env, path: Path, upto: number | undefined, mode: Mode, param: ts.ParameterDeclaration) {
    if (mode === 'value') return this.visitEmitted(obs, env, path, upto);
    this.unresolved(`observable passed through callback parameter '${nameOf(param) ?? '?'}'`, param);
  }

  // ---------------------------------------------------------------- calls

  private visitCall(call: ts.CallExpression, env: Env, selected: Path) {
    const callee = skipOuter(call.expression);
    const info = this.symbols.callee(call);
    const name = info?.name;
    const recv = memberObject(callee);
    const arg0 = call.arguments[0];
    // Only calls that keep the structure of a value continue with the selection.
    const path = whole(selected);

    const member = this.stores.storeMember(callee);
    if (member) return this.stores.visitMember(member.def, member.keys, [...call.arguments], env, call, selected);
    if (ts.isCallExpression(callee) && memberName(callee.expression) === 'selectSignal' && this.stores.isStore(memberObject(callee.expression)!)) {
      return this.stores.visitSelect(callee, env, selected); // store.selectSignal(selector)()
    }

    const sanitizer = this.matchSanitizer(call, info);
    if (sanitizer) {
      if (sanitizer === 'numeric') return this.constant();
      if (sanitizer.contexts.includes(this.state.context)) {
        this.state.sanitized.push({ reason: sanitizer.description, location: locationOf(call) });
        return;
      }
      if (arg0) {
        const p = this.extend(path, 'transform', call, `${sanitizer.description} (not a sanitizer for this context)`);
        // URL encoding is not HTML escaping: `'` ( ) ! * survive and break out of single-quoted attributes.
        return this.visit(sanitizer.valueArg ?? arg0, env, sanitizer.partial ? this.approx(p, sanitizer.partial) : p);
      }
    }
    if (name?.startsWith('bypassSecurityTrust') && arg0) {
      return this.visit(arg0, env, this.extend(path, 'trust-bypass', call, `marked as trusted by ${name}() (no sanitization)`));
    }
    if (call.arguments.length === 0 && this.signalDeclaration(callee)) return this.visitSignal(callee, env, selected);
    if (name === 'asReadonly' && recv && this.signalDeclaration(recv)) return this.visitSignal(recv, env, selected);

    if (name && (name === 'firstValueFrom' || name === 'lastValueFrom') && arg0 && (!info?.origin || info.origin.module === 'rxjs')) {
      return this.visitEmitted(arg0, env, this.extend(selected, 'reactive', call, `awaited via ${name}()`), undefined);
    }

    if (!recv && name && NODE_PATH_FUNCTIONS.has(name) && NODE_PATH_MODULES.has(info?.origin?.module ?? '')) {
      const p = this.extend(path, 'transform', call, `path.${name}()`);
      for (const a of call.arguments) this.visit(a, env, p);
      return;
    }
    if (name && FS_READ.test(recv ? name : info?.origin?.name ?? name) && this.isFileSystemCall(recv, info?.origin?.module)) return this.unresolved(`file content returned by ${name}()`, call);
    const libFn = !recv && (!info?.origin || info.origin.module === 'lib' || info.origin.module === 'dom');
    if (name && libFn && GLOBAL_PASSTHROUGH.has(name) && arg0) {
      return this.visit(arg0, env, this.extend(path, 'transform', call, `transformed by ${name}()`));
    }
    if (recv && this.stores.isEntityAdapter(recv)) return this.unsupported('@ngrx/entity adapter', call);
    if (recv && name) {
      const ro = this.symbols.typeOrigin(recv);
      if (ro && (ro.module === 'lib' || ro.module === 'dom')) {
        if (ro.name === 'JSON' && (name === 'parse' || name === 'stringify') && arg0) {
          return this.visit(arg0, env, this.extend(path, 'transform', call, `transformed by JSON.${name}()`));
        }
        if (ro.name === 'Math') return this.constant();
        if ((ro.name === 'Promise' || ro.name === 'PromiseConstructor') && name === 'resolve' && arg0) return this.visit(arg0, env, selected);
        if ((ro.name === 'ObjectConstructor' || ro.name === 'Object') && ['assign', 'values', 'entries', 'freeze', 'fromEntries'].includes(name)) {
          const keeps = selected.sel.length > 0 && (name === 'assign' || name === 'freeze');
          const p = keeps ? selected : this.approx(path, `Object.${name}() (field-insensitive)`);
          for (const a of call.arguments) this.visit(a, env, p);
          return;
        }
        if (Object.hasOwn(RECEIVER_PASSTHROUGH, ro.name) && RECEIVER_PASSTHROUGH[ro.name]!.has(name)) {
          return this.visit(recv, env, this.extend(path, 'transform', call, `${ro.name}.${name}()`));
        }
      }
      if (STRING_METHODS.has(name) && this.isStringLike(recv)) {
        const p = this.extend(path, 'transform', call, `transformed by .${name}()`);
        this.visit(recv, env, p);
        if (name === 'replace' || name === 'replaceAll') {
          if (call.arguments[1]) this.visit(call.arguments[1], env, p);
        } else if (name === 'concat') for (const a of call.arguments) this.visit(a, env, p);
        return;
      }
      // Node `path` functions (`path.join(dir, name)`): every argument flows into the result.
      if (NODE_PATH_FUNCTIONS.has(name) && NODE_PATH_MODULES.has(info?.receiver?.module ?? '')) {
        const p = this.extend(path, 'transform', call, `path.${name}()`);
        for (const a of call.arguments) this.visit(a, env, p);
        return;
      }
      if (this.isArrayLike(recv)) {
        if (ARRAY_PASSTHROUGH.has(name)) {
          const q = this.extend(selected, 'transform', call, `.${name}()`);
          const p = name === 'join' || name === 'flat' ? whole(q) : ARRAY_ELEMENT.has(name) ? select(q, '*') : anyElement(q);
          this.visit(recv, env, p);
          if (name === 'concat') for (const a of call.arguments) this.visit(a, env, p);
          return;
        }
        if ((name === 'map' || name === 'flatMap') && arg0) {
          const fn = this.flow.resolveFunction(arg0);
          if (fn) return this.visitCallback(fn, recv, env, this.extend(name === 'map' ? inside(selected) : anyElement(selected), 'transform', call, `.${name}()`));
        }
      }
      if (name === 'then' && arg0) {
        const fn = this.flow.resolveFunction(arg0);
        if (fn) return this.visitReturns(fn, [[recv]], env, this.extend(selected, 'reactive', call, 'then()'), 'value');
      }
      if ((name === 'catch' || name === 'finally') && this.isPromiseLike(recv)) return this.visit(recv, env, selected);
      if ((name === 'toString' || name === 'valueOf') && call.arguments.length === 0) {
        return this.visit(recv, env, this.extend(path, 'transform', call, `.${name}()`));
      }
    }

    if (info?.declaration) {
      return this.visitReturns(info.declaration, call.arguments.map((a) => [a]), env, this.extend(selected, 'return', call, `returned from ${name}()`, name), 'value');
    }
    // ParamMap / URLSearchParams / Map style lookups: the result derives from the container.
    if (recv && (name === 'get' || name === 'getAll')) {
      const key = call.arguments[0] ? this.symbols.constantString(call.arguments[0]) : undefined;
      return this.visit(recv, env, this.extend(path, 'transform', call, `${name}(${key ? `'${key}'` : '…'}) lookup`));
    }
    const decl = this.symbols.declarationOf(callee);
    if (decl && this.symbols.isProjectNode(decl) && (ts.isMethodSignature(decl) || ts.isPropertySignature(decl))) {
      return this.unresolved(`${name}() is declared on an interface; implementation not resolved`, call);
    }
    // Unmodeled library call: propagate from arguments with reduced confidence.
    if (call.arguments.length) {
      const p = this.approx(this.extend(path, 'transform', call, `through unmodeled call ${name ?? shortText(callee, 30)}()`), `unmodeled call ${name ?? '?'}()`);
      for (const a of call.arguments) this.visit(a, env, p);
      if (recv) this.visit(recv, env, p);
      return;
    }
    if (recv && name) {
      return this.visit(recv, env, this.approx(this.extend(path, 'transform', call, `.${name}()`), `unmodeled method ${name}()`));
    }
    this.unresolved(`return value of ${name ?? shortText(callee, 30)}()`, call);
  }

  /** `fs.x()`, `fs.promises.x()`, `handle.x()` or an imported `x()` of Node's file system modules. */
  private isFileSystemCall(receiver: ts.Expression | undefined, imported: string | undefined): boolean {
    if (!receiver) return FS_MODULES.has(imported ?? '');
    const owner = memberName(receiver) === 'promises' ? memberObject(receiver)! : receiver;
    if ([receiver, owner].some((e) => FS_MODULES.has(this.symbols.typeOrigin(e)?.module ?? ''))) return true;
    // `const fs = require('fs')`
    const decl = this.symbols.declarationOf(owner);
    const init = decl && ts.isVariableDeclaration(decl) && decl.initializer ? skipOuter(decl.initializer) : undefined;
    return !!init && ts.isCallExpression(init) && ts.isIdentifier(init.expression) && init.expression.text === 'require'
      && !!init.arguments[0] && FS_MODULES.has(this.symbols.constantString(init.arguments[0]) ?? '');
  }

  private visitNew(e: ts.NewExpression, env: Env, path: Path) {
    const o = this.symbols.typeOrigin(e);
    const arg0 = e.arguments?.[0];
    if (o && (o.module === 'dom' || o.module === 'lib') && ['URL', 'URLSearchParams', 'String'].includes(o.name) && arg0) {
      return this.visit(arg0, env, this.extend(path, 'transform', e, `new ${o.name}()`));
    }
    if (o && (o.module === 'dom' || o.module === 'lib') && ['Date', 'RegExp', 'Map', 'Set', 'Error', 'Number'].includes(o.name)) return this.constant();
    this.unresolved(`constructed value new ${shortText(e.expression, 30)}()`, e);
  }

  /** `items.map((item) => …)`: the parameter is an element of `items`. */
  private visitCallback(fn: ts.SignatureDeclaration, items: ts.Expression, env: Env, path: Path) {
    const inner = new Env(ts.isArrowFunction(fn) || ts.isFunctionExpression(fn) ? env : undefined);
    if (fn.parameters[0]) inner.bindings.set(fn.parameters[0], { kind: 'element', items, env });
    const returns = returnExpressions(fn);
    if (!returns.length) return this.constant();
    for (const x of returns) this.visit(x, inner, path);
  }

  /** Input `transform` function applied to a bound value. */
  visitTransform(transform: ts.Expression, value: Arg, path: Path) {
    const name = shortText(transform, 30);
    const imported = ts.isIdentifier(skipOuter(transform)) ? this.symbols.importOrigin(skipOuter(transform) as ts.Identifier) : undefined;
    if (imported?.module === '@angular/core' && ['booleanAttribute', 'numberAttribute'].includes(imported.name)) return this.constant();
    const p = this.extend(path, 'transform', transform, 'input transform');
    const fn = this.flow.resolveFunction(transform);
    if (!fn) return this.visitArg(value, EMPTY_ENV, this.approx(p, `unmodeled input transform ${name}`), 'value');
    const trusted = this.trustedSanitizer(fn);
    if (trusted) return this.sanitizedBy(trusted, transform);
    this.visitReturns(fn, [[value]], EMPTY_ENV, p, 'value');
  }

  /** Environment of a call: parameters bound to `args`, evaluated in `env`. */
  bindArguments(fn: ts.SignatureDeclaration, args: Arg[][], env: Env): Env {
    const lexical = ts.isArrowFunction(fn) || ts.isFunctionExpression(fn) ? env : undefined;
    // Parameterless callees add no bindings: reuse the environment so equivalent visits deduplicate.
    const callee = fn.parameters.length ? new Env(lexical) : (lexical ?? EMPTY_ENV);
    fn.parameters.forEach((p, i) => {
      const exprs = p.dotDotDotToken ? args.slice(i).flat() : args[i] ?? (p.initializer ? [p.initializer] : []);
      callee.bindings.set(p, { kind: 'expr', exprs, env, mode: 'value' });
    });
    return callee;
  }

  visitReturns(fn: ts.SignatureDeclaration, args: Arg[][], env: Env, path: Path, mode: Mode) {
    const callee = this.bindArguments(fn, args, env);
    const returns = returnExpressions(fn);
    if (!returns.length) return this.constant();
    for (const r of returns) this.visitAny(r, callee, path, mode);
  }

  private matchSanitizer(call: ts.CallExpression, info: ReturnType<Symbols['callee']>):
    { description: string; contexts: SinkContext[]; valueArg?: ts.Expression; partial?: string } | 'numeric' | undefined {
    if (!info) return undefined;
    const { name, receiver, origin } = info;
    const recvExpr = memberObject(skipOuter(call.expression));
    if (!recvExpr && NUMERIC.has(name) && (!origin || origin.module === 'lib')) return 'numeric';
    if (name === 'sanitize' && originIs(receiver, ['@angular/platform-browser', '@angular/core'], 'DomSanitizer', 'Sanitizer')) {
      const ctxArg = call.arguments[0];
      const ctxName = ctxArg ? memberName(ctxArg) ?? this.symbols.constantString(ctxArg) : undefined;
      const map: Record<string, SinkContext[]> = { HTML: ['html'], '1': ['html'], URL: ['url'], '4': ['url'], RESOURCE_URL: ['resource-url'], '5': ['resource-url'], SCRIPT: ['script'], '3': ['script'] };
      const valueArg = call.arguments[1];
      return { description: `DomSanitizer.sanitize(SecurityContext.${ctxName ?? '?'})`, contexts: ctxName && Object.hasOwn(map, ctxName) ? map[ctxName]! : [], ...(valueArg ? { valueArg } : {}) };
    }
    if (name === 'sanitize' && recvExpr && (['dompurify', 'isomorphic-dompurify'].includes(receiver?.module ?? '')
      || (ts.isIdentifier(skipOuter(recvExpr)) && (skipOuter(recvExpr) as ts.Identifier).text === 'DOMPurify'))) {
      return { description: 'DOMPurify.sanitize()', contexts: ['html'] };
    }
    if (!recvExpr && name === 'encodeURIComponent' && (!origin || origin.module === 'lib')) {
      // URL contexts only. It is NOT HTML escaping (see `partial`).
      return { description: 'encodeURIComponent()', contexts: ['url', 'resource-url'], partial: 'URL-encoded (encodeURIComponent) but not HTML-escaped' };
    }
    if (!recvExpr && name === 'encodeURI' && (!origin || origin.module === 'lib')) {
      // Keeps `:` and `/`, so `javascript:` URLs pass; not an HTML escape either.
      return { description: 'encodeURI()', contexts: [], partial: 'URL-encoded (encodeURI) but not HTML-escaped or scheme-validated' };
    }
    const trusted = info.declaration && this.trustedSanitizer(info.declaration);
    return trusted ? { description: trusted, contexts: ['html', 'url', 'resource-url', 'script', 'code'] } : undefined;
  }

  /** Description of the sanitizer when `trustedSanitizers` names this function. */
  trustedSanitizer(fn: ts.SignatureDeclaration): string | undefined {
    if (!this.trustedSanitizers.length) return undefined;
    const fnName = nameOf(fn) ?? (ts.isVariableDeclaration(fn.parent) ? nameOf(fn.parent) : undefined);
    const file = fn.getSourceFile().fileName.replace(/\\/g, '/');
    const trusted = this.trustedSanitizers.some((t) => {
      const [f, n] = t.includes('#') ? t.split('#') as [string, string] : [undefined, t];
      return n === fnName && (!f || file.endsWith(f.replace(/^\.\//, '')));
    });
    return trusted ? `trusted sanitizer ${fnName}() (configured)` : undefined;
  }

  /** A trusted sanitizer covers every context except `generic`. */
  sanitizedBy(description: string, at: Ref) {
    this.state.sanitized.push({ reason: description, location: refLocation(at) });
  }

  // ---------------------------------------------------------------- signals

  private signalDeclaration(expr: ts.Expression, depth = 0): SignalInfo | undefined {
    const e = skipOuter(expr);
    if (depth > 5 || (!ts.isIdentifier(e) && !ts.isPropertyAccessExpression(e))) return undefined;
    return this.signalOf(this.symbols.symbolAt(e), depth);
  }

  signalOf(sym: ts.Symbol | undefined, depth = 0): SignalInfo | undefined {
    const decl = sym?.valueDeclaration;
    if (!sym || !decl || !(ts.isPropertyDeclaration(decl) || ts.isVariableDeclaration(decl)) || !decl.initializer) return undefined;
    const init = skipOuter(decl.initializer);
    if (!ts.isCallExpression(init)) {
      return ts.isIdentifier(init) || ts.isPropertyAccessExpression(init) ? this.signalDeclaration(init, depth + 1) : undefined;
    }
    const callee = skipOuter(init.expression);
    if (memberName(callee) === 'selectSignal' && this.stores.isStore(memberObject(callee)!)) return { factory: 'selectSignal', init, sym };
    const base = ts.isPropertyAccessExpression(callee) ? skipOuter(callee.expression) : callee;
    if (!ts.isIdentifier(base)) return undefined;
    const factory = ts.isPropertyAccessExpression(callee) ? `${base.text}.${callee.name.text}` : base.text;
    if (!['signal', 'computed', 'toSignal', 'linkedSignal', 'input', 'input.required', 'model', 'model.required'].includes(factory)) return undefined;
    const imp = this.symbols.importOrigin(base);
    if (imp ? !SIGNAL_MODULES.includes(imp.module) : this.symbols.declarationOf(base) && this.symbols.isProjectNode(this.symbols.declarationOf(base)!)) return undefined;
    return { factory, init, sym };
  }

  private visitSignal(expr: ts.Expression, env: Env, path: Path) {
    const member = this.stores.storeMember(expr);
    if (member) return this.stores.visitMember(member.def, member.keys, [], env, expr, path);
    const sig = this.signalDeclaration(expr);
    if (!sig) return this.unresolved('signal declaration not found', expr);
    this.visitSignalOf(sig, expr, path);
  }

  /** `set()` / `update()` calls and template writes. */
  private visitSignalWrites(sym: ts.Symbol, p: Path): boolean {
    let found = false;
    for (const c of this.index.methodCallsOn(sym)) {
      const m = memberName(c.expression);
      if (m === 'set' && c.arguments[0]) {
        found = true;
        this.visit(c.arguments[0], EMPTY_ENV, this.extend(p, 'signal', c, `written via ${sym.name}.set()`));
      }
      const fn = m === 'update' && c.arguments[0] ? this.flow.resolveFunction(c.arguments[0]) : undefined;
      for (const r of fn ? returnExpressions(fn) : []) {
        found = true;
        this.visit(r, EMPTY_ENV, this.extend(p, 'signal', c, `written via ${sym.name}.update()`));
      }
    }
    found = this.templates.visitPushes(sym, ['set'], p) || found;
    return this.templates.visitWrites(sym, p, 'value') || found;
  }

  /** Values a child component emits through an output member (`output()`, `EventEmitter`, `model()`). */
  visitOutputMember(member: ts.PropertyDeclaration, path: Path) {
    const sym = this.symbols.checker.getSymbolAtLocation(member.name);
    const init = member.initializer && skipOuter(member.initializer);
    if (!sym || !init) return this.unresolved(`output '${nameOf(member) ?? '?'}' is not modeled`, member);
    if (!this.budget(path, `o:${nodeKey(member)}`)) return;
    let found: boolean;
    if (this.signalOf(sym)) found = this.visitSignalWrites(sym, path);
    else {
      const factory = ts.isCallExpression(init) && ts.isIdentifier(skipOuter(init.expression)) ? (skipOuter(init.expression) as ts.Identifier).text : undefined;
      if (factory === 'outputFromObservable' && ts.isCallExpression(init) && init.arguments[0]) return this.visitEmitted(init.arguments[0], EMPTY_ENV, path, undefined);
      if (factory !== 'output' && !ts.isNewExpression(init)) return this.visitEmitted(init, EMPTY_ENV, path, undefined);
      found = this.visitPushed(sym, path);
    }
    if (!found) this.unresolved(`output '${sym.name}' has no visible emit()`, member);
  }

  visitSignalOf({ factory, init, sym }: SignalInfo, ref: Ref, path: Path) {
    const p = this.extend(path, 'signal', ref, `read from signal '${sym.name}'`, sym.name);
    const fresh = EMPTY_ENV;
    const a0 = init.arguments[0];
    switch (factory) {
      case 'signal':
        if (a0) this.visit(a0, fresh, p);
        else this.constant();
        this.visitSignalWrites(sym, p);
        return;
      case 'computed':
      case 'linkedSignal': {
        const fnArg = a0 && ts.isObjectLiteralExpression(skipOuter(a0))
          ? (skipOuter(a0) as ts.ObjectLiteralExpression).properties.find((m) => nameOf(m) === 'computation')
          : a0;
        const fn = fnArg && this.flow.resolveFunction(ts.isPropertyAssignment(fnArg) ? fnArg.initializer : fnArg as ts.Expression);
        if (!fn) return this.unresolved(`${factory}() computation not resolved`, init);
        for (const r of returnExpressions(fn)) this.visit(r, fresh, this.extend(p, 'signal', r, `computed in ${sym.name}`));
        if (factory === 'linkedSignal') this.visitSignalWrites(sym, p);
        return;
      }
      case 'selectSignal':
        return this.stores.visitSelect(init, fresh, p);
      case 'toSignal': {
        if (a0) this.visitEmitted(a0, fresh, this.extend(p, 'signal', init, 'converted by toSignal()'), undefined);
        const opts = init.arguments[1] && skipOuter(init.arguments[1]);
        const initial = opts && ts.isObjectLiteralExpression(opts) ? opts.properties.find((m) => nameOf(m) === 'initialValue') : undefined;
        if (initial && ts.isPropertyAssignment(initial)) this.visit(initial.initializer, fresh, p);
        return;
      }
      default: { // input(), input.required(), model(), model.required()
        if (a0 && !factory.endsWith('.required')) this.visit(a0, fresh, p);
        if (factory.startsWith('model')) this.visitSignalWrites(sym, p);
        const decl = sym.valueDeclaration!;
        if (ts.isClassDeclaration(decl.parent)) this.templates.visitInput(decl.parent, sym.name, decl, p, 'value');
        else this.unresolved(`signal '${sym.name}' is a component ${factory.split('.')[0]}() outside a class`, ref);
      }
    }
  }

  // ---------------------------------------------------------------- observables

  private visitSubjectWrites(sym: ts.Symbol, path: Path): boolean {
    const decl = sym.valueDeclaration;
    const init = decl && (ts.isPropertyDeclaration(decl) || ts.isVariableDeclaration(decl)) && decl.initializer ? skipOuter(decl.initializer) : undefined;
    if (!init || !ts.isNewExpression(init)) return false;
    const cls = skipOuter(init.expression);
    if (!ts.isIdentifier(cls) || !['Subject', 'BehaviorSubject', 'ReplaySubject', 'AsyncSubject', 'EventEmitter'].includes(cls.text)) return false;
    let found = false;
    if (cls.text === 'BehaviorSubject' && init.arguments?.[0]) {
      found = true;
      this.visit(init.arguments[0], EMPTY_ENV, path);
    }
    return this.visitPushed(sym, path) || found;
  }

  /** `next()` / `emit()` arguments, from code and from templates. */
  private visitPushed(sym: ts.Symbol, path: Path): boolean {
    let found = this.templates.visitPushes(sym, ['emit', 'next'], path);
    for (const c of this.index.methodCallsOn(sym)) {
      const m = memberName(c.expression);
      if ((m === 'next' || m === 'emit') && c.arguments[0]) {
        found = true;
        this.visit(c.arguments[0], EMPTY_ENV, this.extend(path, 'reactive', c, `pushed via ${sym.name}.${m}()`));
      }
    }
    return found;
  }

  private visitEmitted(obs: ts.Expression, env: Env, path: Path, upto: number | undefined): void {
    const e = skipOuter(obs);
    if (!this.budget(path, `e:${nodeKey(e)}:${upto ?? 'all'}:${env.id}`)) return;
    const src = matchObservableSource(e, this.symbols);
    if (src) return this.addSource(src, e, path);

    if (this.stores.isStore(e)) return this.stores.visitState(path, e);
    if (ts.isIdentifier(e)) return this.visitIdentifier(e, env, path, 'emitted');
    if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) return this.visitMember(e, env, path, 'emitted');
    if (!ts.isCallExpression(e)) return this.unsupported(`observable expression ${ts.SyntaxKind[e.kind]}`, e);

    const callee = skipOuter(e.expression);
    const name = ts.isIdentifier(callee) ? callee.text : memberName(callee);
    const recv = memberObject(callee);

    if (name === 'pipe' && recv) {
      const n = upto ?? e.arguments.length;
      return n === 0 ? this.visitEmitted(recv, env, path, undefined) : this.visitOperator(e, n, env, path);
    }
    if (name === 'asObservable' && recv) return this.visitEmitted(recv, env, path, undefined);
    if (name === 'select' && recv && this.stores.isStore(recv)) return this.stores.visitSelect(e, env, path);
    if (ts.isIdentifier(callee)) {
      if (name === 'of') {
        for (const a of e.arguments) this.visit(a, env, path);
        if (!e.arguments.length) this.constant();
        return;
      }
      if (name === 'from' && e.arguments[0]) return this.visit(e.arguments[0], env, select(this.approx(path, 'from() element'), '*'));
      if (name && COMBINATORS.has(name) && e.arguments.length) {
        const p = this.extend(path, 'reactive', e, `combined by ${name}()`);
        if (name !== 'combineLatest' && name !== 'forkJoin' && name !== 'zip') {
          for (const a of e.arguments) this.visitEmitted(a, env, p, undefined);
          return;
        }
        // combineLatest([a, b]) / forkJoin({ a, b }) / zip(a, b)
        const first = skipOuter(e.arguments[0]!);
        const inputs = new Map<string, ts.Expression>();
        if (ts.isObjectLiteralExpression(first)) {
          for (const m of first.properties) if (nameOf(m) && (ts.isPropertyAssignment(m) || ts.isShorthandPropertyAssignment(m))) inputs.set(nameOf(m)!, ts.isPropertyAssignment(m) ? m.initializer : m.name);
        } else (ts.isArrayLiteralExpression(first) ? first.elements : e.arguments).forEach((a, i) => inputs.set(String(i), a));
        const chosen = inputs.get(path.sel[0] ?? '');
        if (chosen) return this.visitEmitted(chosen, env, inside(this.approx(p, `${name}() tuple element`)), undefined);
        for (const input of inputs.values()) this.visitEmitted(input, env, inside(this.approx(p, `${name}() tuple element (element-insensitive)`)), undefined);
        return;
      }
      if (name === 'toObservable' && e.arguments[0]) return this.visitSignal(e.arguments[0], env, this.extend(path, 'signal', e, 'converted by toObservable()'));
      if (name === 'defer' && e.arguments[0]) {
        const fn = this.flow.resolveFunction(e.arguments[0]);
        if (fn) for (const r of returnExpressions(fn)) this.visitEmitted(r, env, path, undefined);
        return;
      }
    }
    const info = this.symbols.callee(e);
    if (info?.declaration) {
      return this.visitReturns(info.declaration, e.arguments.map((a) => [a]), env, this.extend(path, 'return', e, `observable returned from ${info.name}()`, info.name), 'emitted');
    }
    this.unsupported(`observable factory ${name ?? shortText(callee, 30)}()`, e);
  }

  /** What the callback parameters of a pipe operator receive (`op` is operator number `n`, counted from 1). */
  private operatorParameters(pipe: ts.CallExpression, op: ts.CallExpression, n: number, name: string, env: Env): Binding[] {
    const source: Binding = { kind: 'emitted', obs: pipe, upto: n - 1, env };
    if (MAP_OPERATORS.has(name) || FLATTEN_OPERATORS.has(name) || PASSTHROUGH_OPERATORS.has(name)) return [source];
    // The accumulator is the operator's own previous output.
    if (ACCUMULATORS.has(name)) return [{ ...source, upto: n }, source];
    if (name === 'withLatestFrom') return [source, ...op.arguments.slice(0, -1).map((obs): Binding => ({ kind: 'emitted', obs, upto: undefined, env }))];
    return [];
  }

  /** Emissions of `pipe` after its first `n` operators. */
  private visitOperator(pipe: ts.CallExpression, n: number, env: Env, path: Path): void {
    const op = skipOuter(pipe.arguments[n - 1]!);
    const name = ts.isCallExpression(op) && ts.isIdentifier(skipOuter(op.expression)) ? (skipOuter(op.expression) as ts.Identifier).text : undefined;
    if (!name || !ts.isCallExpression(op)) return this.unsupported('non-call pipe operator', op);
    const source = (p: Path) => this.visitEmitted(pipe, env, p, n - 1);
    const selector = n === 1 && this.stores.isStore(memberObject(pipe.expression)!) ? this.stores.isSelectOperator(op) : undefined;
    if (selector) return this.stores.visitSelect(selector, env, path);
    const actions = this.stores.ofTypeActions(op);
    if (actions) return this.stores.visitActions(actions, this.extend(path, 'reactive', op, 'action selected by ofType()'));
    const a0 = op.arguments[0];

    if (PASSTHROUGH_OPERATORS.has(name)) return source(path);
    if (VALUE_ADDING_OPERATORS.has(name)) {
      for (const a of op.arguments) this.visit(a, env, path);
      return source(path);
    }
    if (name === 'catchError') {
      source(path);
      const fn = a0 && this.flow.resolveFunction(a0);
      if (fn) for (const r of returnExpressions(fn)) this.visitEmitted(r, new Env(env), path, undefined);
      return;
    }
    const p = this.extend(path, 'reactive', op, MAP_OPERATORS.has(name) || FLATTEN_OPERATORS.has(name) ? `transformed by ${name}()` : `through ${name}()`);
    if (MERGE_OPERATORS.has(name)) {
      source(p);
      for (const a of op.arguments) this.visitEmitted(a, env, p, undefined);
      return;
    }
    if (COLLECT_OPERATORS.has(name)) return source(this.approx(inside(p), `${name}() collects emissions (element-insensitive)`));
    if (name === 'pairwise') return source(selectedIndex(p) === undefined ? this.approx(inside(p), 'pairwise() tuple (element-insensitive)') : inside(p));

    const projection = MAP_OPERATORS.has(name) || FLATTEN_OPERATORS.has(name) || ACCUMULATORS.has(name) ? a0
      : name === 'withLatestFrom' ? op.arguments.find((a) => this.flow.resolveFunction(a)) : undefined;
    if (TUPLE_OPERATORS.has(name) && !projection) {
      // [source, …others]
      const index = selectedIndex(p);
      const q = index === undefined ? this.approx(inside(p), `${name}() tuple element (element-insensitive)`) : inside(p);
      if (index === undefined || index === 0) source(q);
      op.arguments.forEach((a, i) => {
        if (index === undefined || index === i + 1) this.visitEmitted(a, env, q, undefined);
      });
      return;
    }
    if (!projection) return this.unsupported(`RxJS operator ${name}()`, op);
    if (ts.isPropertyAccessExpression(skipOuter(projection)) && shortText(projection) === 'JSON.parse') return source(whole(p));
    const fn = this.flow.resolveFunction(projection);
    if (!fn) return this.unsupported(`${name}() with an unresolved projection`, op);
    const inner = new Env(ts.isArrowFunction(fn) || ts.isFunctionExpression(fn) ? env : undefined);
    const bindings = this.operatorParameters(pipe, op, n, name, env);
    fn.parameters.forEach((param, i) => {
      if (bindings[i]) inner.bindings.set(param, bindings[i]);
    });
    if (ACCUMULATORS.has(name)) {
      if (op.arguments[1]) this.visit(op.arguments[1], env, p); // seed
      else source(p); // without a seed the first emission is the first accumulator
    }
    const returns = returnExpressions(fn);
    if (!returns.length) return this.constant();
    for (const r of returns) {
      if (FLATTEN_OPERATORS.has(name) || name === 'mergeScan' || name === 'switchScan') this.visitEmitted(r, inner, p, undefined);
      else this.visit(r, inner, p);
    }
  }

  // ---------------------------------------------------------------- types

  private typeOf(e: ts.Expression): ts.Type | undefined {
    try {
      return this.symbols.checker.getTypeAtLocation(e);
    } catch {
      return undefined;
    }
  }

  private isStringLike(e: ts.Expression): boolean {
    const t = this.typeOf(e);
    if (!t) return false;
    if (t.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown)) return true;
    const nn = this.symbols.checker.getNonNullableType(t);
    if (nn.flags & ts.TypeFlags.StringLike) return true;
    return nn.isUnion() && nn.types.every((x) => !!(x.flags & ts.TypeFlags.StringLike));
  }

  private isArrayLike(e: ts.Expression): boolean {
    const t = this.typeOf(e);
    if (!t) return false;
    if (t.flags & ts.TypeFlags.Any) return true;
    const checker = this.symbols.checker;
    return checker.isArrayType(checker.getNonNullableType(t)) || checker.isTupleType(checker.getNonNullableType(t));
  }

  private isPromiseLike(e: ts.Expression): boolean {
    const t = this.typeOf(e);
    return !!t && (!!(t.flags & ts.TypeFlags.Any) || t.getSymbol()?.name === 'Promise');
  }
}

/** Fields without storage of their own: the value comes from the object they are read from. */
export function isStructural(decl: ts.Declaration): boolean {
  return ts.isPropertySignature(decl) || ts.isPropertyAssignment(decl) || ts.isShorthandPropertyAssignment(decl);
}

function nodeKey(n: ts.Node): string {
  return `${n.getSourceFile().fileName}:${n.getStart()}:${n.end}:${n.kind}`;
}

function sameLoc(a: TraceStep, b: TraceStep): boolean {
  return a.location.file === b.location.file && a.location.line === b.location.line && a.location.column === b.location.column;
}

function dedupeNotes(notes: OriginNote[]): OriginNote[] {
  const seen = new Set<string>();
  return notes.filter((n) => {
    const k = `${n.reason}@${n.location.file}:${n.location.line}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}
