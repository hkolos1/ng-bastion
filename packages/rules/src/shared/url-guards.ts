import type * as ts from 'typescript';
import type { AnalysisContext, SinkContext, TaintFlow } from '@ngbastion/plugin-api';
import { hasFixedOrigin, importedFrom, isGlobalCall, memberName, receiverOf, strip } from './common.js';
import { mutationsOf, writesTo } from './mutations.js';
import { hostPattern, protocolPattern, segmentPattern, urlPattern } from './url-patterns.js';

/**
 * What is proven about a value when it reaches a sink.
 * - host: `strong` (same-origin / allowlist / safe relative path), `weak` (substring or
 *   prefix checks that can be bypassed), `custom` (project validator or allowlist that cannot be verified).
 * - scheme: `strong` (protocol allowlist / fixed scheme / relative path), `custom`.
 * - exact: every untrusted part equals a member of a trusted constant list, whatever the sink does with it.
 * - segment: every untrusted part is limited to characters that cannot leave a URL / file path segment.
 *
 * `strong`, `exact` and `segment` hide findings, so they need a proof: a dominating check on the same
 * value (symbol identity, not names), a trusted right-hand side and no write between check and use.
 */
export interface UrlValidation {
  host?: 'strong' | 'weak' | 'custom';
  scheme?: 'strong' | 'custom';
  exact: boolean;
  segment: boolean;
  evidence: string[];
}

export interface ValidationOptions {
  /** Sink context used to decide whether a part of the value is untrusted at all (default `url`). */
  context?: SinkContext;
  /** Flows the rule cares about (default: all). Parts without a relevant flow need no validation. */
  relevant?: (flow: TaintFlow) => boolean;
  /**
   * Parts of unknown origin need validation too. Required when the rule also reports unresolved values, or
   * knows untrusted sources the taint engine does not (otherwise such a value would count as harmless).
   */
  strict?: boolean;
}

/** A member read that has no expression at the sink, e.g. the `url` of an intercepted request. */
export interface MemberRef {
  param: ts.ParameterDeclaration;
  member: string;
}

const NOTHING = 0, WEAK = 1, CUSTOM = 2, STRONG = 3;
type Level = 0 | 1 | 2 | 3;

interface Credit {
  host: Level;
  scheme: Level;
  exact: boolean;
  segment: boolean;
  why: string[];
}

const NONE: Credit = { host: NOTHING, scheme: NOTHING, exact: false, segment: false, why: [] };
/** The value carries nothing untrusted. */
const FULL: Credit = { host: STRONG, scheme: STRONG, exact: true, segment: true, why: [] };
const credit = (why: string, c: Partial<Credit>): Credit => ({ ...NONE, ...c, why: [why] });
const exactly = (why: string): Credit => ({ ...FULL, why: [why] });

/** Both hold. */
const join = (a: Credit, b: Credit): Credit => ({
  host: Math.max(a.host, b.host) as Level,
  scheme: Math.max(a.scheme, b.scheme) as Level,
  exact: a.exact || b.exact,
  segment: a.segment || b.segment,
  why: [...a.why, ...b.why],
});
/** Either may hold. */
const meet = (a: Credit, b: Credit): Credit => ({
  host: Math.min(a.host, b.host) as Level,
  scheme: Math.min(a.scheme, b.scheme) as Level,
  exact: a.exact && b.exact,
  segment: a.segment && b.segment,
  why: [...a.why, ...b.why],
});

/** Parameter bindings of the helper being evaluated; `elementOf` binds a callback parameter to a collection element. */
type Bound = { expr: ts.Expression } | { elementOf: ts.Expression };
type Env = ReadonlyMap<ts.Node, Bound>;
const EMPTY: Env = new Map();

interface Atom {
  e: ts.Expression;
  holds: boolean;
  env: Env;
  /** `switch (a) { case b: }` is `a === b`. */
  equals?: ts.Expression;
  /** Outermost project validator the fact comes from. */
  via?: Via;
}
interface Via {
  name: string;
  call: ts.CallExpression;
  env: Env;
  holds: boolean;
}
/** Disjunction of conjunctions. `[]` is unreachable, `[[]]` states nothing. */
type Facts = Atom[][];
const UNKNOWN: Facts = [[]];
const MAX_CASES = 64;
const MAX_CALLS = 3;
/** Conditions evaluated per sink; past it nothing more is proven. */
const MAX_STEPS = 5000;

const either = (a: Facts, b: Facts): Facts => (a.length + b.length > MAX_CASES ? UNKNOWN : [...a, ...b]);
// Dropping one side of a conjunction only forgets facts.
const both = (a: Facts, b: Facts): Facts => (a.length * b.length > MAX_CASES ? a : a.flatMap((x) => b.map((y) => [...x, ...y])));

interface Root {
  decl: ts.Node;
  node: ts.Node;
}
/** Identity of a side-effect free expression: equal keys denote the same value while the roots are not written. */
interface Ref {
  key: string;
  roots: Root[];
}
type Part = 'whole' | 'origin' | 'host' | 'hostname' | 'protocol';
const PARTS = new Set(['origin', 'host', 'hostname', 'protocol']);
interface Link extends Ref {
  part: Part;
  /** Case or whitespace was normalized on the way. */
  lossy: boolean;
}

/** Trusted right-hand side of a comparison / allowlist. */
interface Trusted {
  certain: boolean;
  /** Known values; undefined when only the origin (configuration) is known. */
  constants?: string[];
  ownOrigin?: boolean;
  /** Constant text around a dynamic trusted part. */
  head?: string;
  tail?: string;
}

const text = (n: ts.Node) => n.getText().replace(/\s+/g, '');
const short = (n: ts.Node) => n.getText().replace(/\s+/g, ' ').slice(0, 80);
const NORMALIZE = new Set(['trim', 'trimStart', 'trimEnd', 'toLowerCase', 'toUpperCase', 'toLocaleLowerCase', 'toLocaleUpperCase']);
const PURE_METHODS = new Set([...NORMALIZE, 'normalize', 'toString', 'toJSON', 'valueOf', 'slice', 'substring', 'substr', 'split', 'replace', 'replaceAll', 'at', 'charAt', 'concat', 'join', 'padStart', 'padEnd']);
const PURE_GLOBALS = ['String', 'Number', 'parseInt', 'parseFloat', 'decodeURIComponent', 'decodeURI', 'encodeURIComponent', 'encodeURI'];
const PATH_MODULES = /^(node:)?path(\/(posix|win32))?$/;
const SAFE_PROTOCOL = /^(https?|wss?|mailto|tel|sms|ftps?):$/i;
const OWN_URL = /^(new URL\()?((window|self|globalThis|document)\.)?(location(\.href)?|document\.(baseURI|URL|documentURI)|baseURI)\)?$/;
const OWN_ORIGIN = /^((window|self|globalThis|document)\.)?(location\.(origin|host|hostname|protocol)|origin)$/;
/** Absolute origin with a path separator: `https://host/` (prefix-safe). */
const FIXED_ORIGIN = /^(https?|wss?):\/\/[^/?#\s\\@]+[/?#]/i;
/** Unresolved origins that are configuration, not request data: injected settings, `process.env`, declared globals. */
const CONFIGURATION = /dependency injection|external value|could not be resolved|InjectionToken|declared on an interface|return value of inject/;

const ids = new WeakMap<ts.Node, number>();
let lastId = 0;
function idOf(decl: ts.Node): number {
  let id = ids.get(decl);
  if (!id) ids.set(decl, (id = ++lastId));
  return id;
}

function alwaysExits(ctx: AnalysisContext, s: ts.Statement | undefined): boolean {
  const t = ctx.ts;
  if (!s) return false;
  if (t.isReturnStatement(s) || t.isThrowStatement(s) || t.isBreakStatement(s) || t.isContinueStatement(s)) return true;
  if (t.isBlock(s)) return alwaysExits(ctx, s.statements[s.statements.length - 1]);
  return t.isIfStatement(s) && !!s.elseStatement && alwaysExits(ctx, s.thenStatement) && alwaysExits(ctx, s.elseStatement);
}

/** Evaluates what is known about one value at one sink. */
class Prover {
  private links: Link[] = [];
  private refs: Ref[] = [];
  private messageRoots = new Set<ts.Node>();
  private steps = 0;

  constructor(private readonly ctx: AnalysisContext, private readonly opts: ValidationOptions) {}

  // ---------------------------------------------------------------- value identity

  /** Declaration an identifier reads its value from (`{ url }` reads the variable, not the new property). */
  private declOf(e: ts.Expression): ts.Node | undefined {
    const t = this.ctx.ts;
    if (t.isShorthandPropertyAssignment(e.parent) && e.parent.name === e) {
      return this.ctx.checker.getShorthandAssignmentValueSymbol(e.parent)?.valueDeclaration;
    }
    return this.ctx.symbols.declarationOf(e);
  }

  private written(decl: ts.Node): boolean {
    return writesTo(this.ctx, decl).length > 0;
  }

  /** Initializer that is still the value of the variable / readonly field. */
  private initializer(decl: ts.Node | undefined): ts.Expression | undefined {
    const t = this.ctx.ts;
    if (!decl) return undefined;
    if (t.isVariableDeclaration(decl) && t.isVariableDeclarationList(decl.parent)) return decl.initializer && !this.written(decl) ? decl.initializer : undefined;
    if (t.isPropertyDeclaration(decl) && decl.modifiers?.some((m) => m.kind === t.SyntaxKind.ReadonlyKeyword)) return this.written(decl) ? undefined : decl.initializer;
    return undefined;
  }

  private bound(e: ts.Expression, env: Env): Bound | undefined {
    if (!env.size || !this.ctx.ts.isIdentifier(e)) return undefined;
    const d = this.declOf(e);
    const b = d && env.get(d);
    return b && !this.written(d) ? b : undefined;
  }

  private ref(expr: ts.Expression, env: Env, depth = 0): Ref | undefined {
    const t = this.ctx.ts;
    const e = strip(this.ctx, expr);
    if (depth > 12) return undefined;
    const sub = (x: ts.Expression) => this.ref(x, env, depth + 1);
    const all = (label: string, xs: readonly ts.Expression[]): Ref | undefined => {
      const rs = xs.map(sub);
      return rs.every((r) => !!r) ? { key: `${label}(${rs.map((r) => r!.key).join(',')});`, roots: rs.flatMap((r) => r!.roots) } : undefined;
    };
    if (t.isStringLiteralLike(e) || t.isNumericLiteral(e)) return { key: JSON.stringify(e.text), roots: [] };
    if (t.isRegularExpressionLiteral(e)) return { key: e.text, roots: [] };
    if (e.kind === t.SyntaxKind.NullKeyword || (t.isIdentifier(e) && e.text === 'undefined')) return { key: 'null', roots: [] };
    if (t.isIdentifier(e)) {
      const b = this.bound(e, env);
      const viaArg = b && 'expr' in b ? sub(b.expr) : undefined;
      if (viaArg) return viaArg;
      const decl = this.declOf(e);
      return decl && { key: `#${idOf(decl)};`, roots: [{ decl, node: e }] };
    }
    if (t.isPropertyAccessExpression(e) || t.isElementAccessExpression(e)) {
      const name = t.isPropertyAccessExpression(e) ? e.name.text : this.ctx.symbols.constantString(e.argumentExpression);
      if (name === undefined) return undefined;
      const decl = this.ctx.symbols.declarationOf(e);
      if (decl && t.isGetAccessor(decl) && !decl.getSourceFile().isDeclarationFile) return undefined; // may differ on every read
      if (strip(this.ctx, e.expression).kind === t.SyntaxKind.ThisKeyword) return decl && { key: `#${idOf(decl)};`, roots: [{ decl, node: e }] };
      const r = sub(e.expression);
      return r && { key: `${r.key}.${name};`, roots: r.roots };
    }
    if (t.isCallExpression(e)) {
      const callee = strip(this.ctx, e.expression);
      if (!e.arguments.length && this.isSignal(callee)) {
        const r = sub(callee);
        return r && { key: `${r.key}();`, roots: r.roots };
      }
      const info = this.ctx.symbols.callee(e);
      if (!info || info.declaration) return undefined;
      const recv = receiverOf(this.ctx, callee);
      if (PATH_MODULES.test((recv ? info.receiver : info.origin)?.module ?? '') || (recv && this.isPathNamespace(recv))) return all(`path.${info.name}`, e.arguments);
      if (!recv) return isGlobalCall(info, ...PURE_GLOBALS) ? all(info.name, e.arguments) : undefined;
      const fresh = (info.name === 'pop' || info.name === 'shift') && t.isCallExpression(strip(this.ctx, recv));
      const lookup = info.name === 'get' && e.arguments.length === 1 && (/^(ParamMap|URLSearchParams|Map|ReadonlyMap)$/.test(info.receiver?.name ?? '') || /params?(map)?$/i.test(text(recv)));
      return PURE_METHODS.has(info.name) || fresh || lookup ? all(info.name, [recv, ...e.arguments]) : undefined;
    }
    if (t.isNewExpression(e) && this.isUrlCtor(e, 'URL', 'URLSearchParams')) return all(text(e.expression), e.arguments ?? []);
    if (t.isBinaryExpression(e)) {
      const k = e.operatorToken.kind;
      if (k === t.SyntaxKind.PlusToken || k === t.SyntaxKind.QuestionQuestionToken || k === t.SyntaxKind.BarBarToken) return all(e.operatorToken.getText(), [e.left, e.right]);
    }
    if (t.isTemplateExpression(e)) return all(`\`${[e.head, ...e.templateSpans.map((s) => s.literal)].map((x) => JSON.stringify(x.text)).join()}`, e.templateSpans.map((s) => s.expression));
    return undefined;
  }

  private isPathNamespace(recv: ts.Expression): boolean {
    const t = this.ctx.ts;
    const x = strip(this.ctx, recv);
    const d = t.isIdentifier(x) ? this.ctx.checker.getSymbolAtLocation(x)?.declarations?.[0] : undefined;
    const imp = d && (t.isImportClause(d) ? d.parent : t.isNamespaceImport(d) ? d.parent.parent : undefined);
    return !!imp && t.isStringLiteral(imp.moduleSpecifier) && PATH_MODULES.test(imp.moduleSpecifier.text);
  }

  private isSignal(callee: ts.Expression): boolean {
    const t = this.ctx.ts;
    const o = this.ctx.symbols.typeOrigin(callee);
    if (o?.module === '@angular/core' && /Signal(OptionalRequired)?/.test(o.name)) return true;
    const d = this.ctx.symbols.declarationOf(callee);
    const init = d && (t.isPropertyDeclaration(d) || t.isVariableDeclaration(d)) && d.initializer ? strip(this.ctx, d.initializer) : undefined;
    if (!init || !t.isCallExpression(init)) return false;
    const f = strip(this.ctx, init.expression);
    const base = t.isPropertyAccessExpression(f) ? f.expression : f;
    return t.isIdentifier(base) && (['signal', 'computed', 'input', 'model', 'linkedSignal'].some((n) => importedFrom(this.ctx, base, '@angular/core', n)) || importedFrom(this.ctx, base, '@angular/core/rxjs-interop', 'toSignal'));
  }

  private isUrlCtor(e: ts.NewExpression, ...names: string[]): boolean {
    const c = strip(this.ctx, e.expression);
    if (!this.ctx.ts.isIdentifier(c) || !(names.length ? names : ['URL']).includes(c.text)) return false;
    const d = this.ctx.symbols.declarationOf(c);
    return !d || d.getSourceFile().isDeclarationFile;
  }

  private isUrl(expr: ts.Expression, env: Env, depth = 0): boolean {
    const e = strip(this.ctx, expr);
    if (this.ctx.ts.isNewExpression(e)) return this.isUrlCtor(e);
    const o = this.ctx.symbols.typeOrigin(e);
    if (o?.name === 'URL' && (o.module === 'dom' || o.module === 'lib' || /^(node:)?url$|node/.test(o.module))) return true;
    if (depth > 4) return false;
    const b = this.bound(e, env);
    const next = b ? ('expr' in b ? b.expr : undefined) : this.ctx.ts.isIdentifier(e) ? this.initializer(this.declOf(e)) : undefined;
    return !!next && this.isUrl(next, env, depth + 1);
  }

  private nullish(e: ts.Expression): boolean {
    const x = strip(this.ctx, e);
    return x.kind === this.ctx.ts.SyntaxKind.NullKeyword || (this.ctx.ts.isIdentifier(x) && x.text === 'undefined');
  }

  /** The same value one step back: through constants, helper arguments, `String()`, `new URL()`, `.href`, URL parts, defaults. */
  private back(expr: ts.Expression, env: Env): { e: ts.Expression; part?: Part; lossy?: boolean } | undefined {
    const t = this.ctx.ts;
    const e = strip(this.ctx, expr);
    if (t.isIdentifier(e)) {
      const b = this.bound(e, env);
      if (b) return 'expr' in b ? { e: b.expr } : undefined;
      const d = this.declOf(e);
      if (d && t.isBindingElement(d)) {
        // `const { hostname } = new URL(u)`
        const v = d.parent.parent;
        const name = (d.propertyName ?? d.name).getText();
        if (t.isVariableDeclaration(v) && v.initializer && t.isObjectBindingPattern(d.parent) && !d.initializer && !this.written(d) && this.isUrl(v.initializer, env)) {
          return PARTS.has(name) ? { e: v.initializer, part: name as Part } : name === 'href' ? { e: v.initializer } : undefined;
        }
        return undefined;
      }
      const init = this.initializer(d);
      return init && { e: init };
    }
    if (t.isPropertyAccessExpression(e)) {
      if (e.expression.kind === t.SyntaxKind.ThisKeyword) {
        const init = this.initializer(this.ctx.symbols.declarationOf(e));
        return init && { e: init };
      }
      if (!this.isUrl(e.expression, env)) return undefined;
      return e.name.text === 'href' ? { e: e.expression } : PARTS.has(e.name.text) ? { e: e.expression, part: e.name.text as Part } : undefined;
    }
    if (t.isAwaitExpression(e)) return { e: e.expression };
    if (t.isCallExpression(e)) {
      const name = memberName(this.ctx, e.expression);
      const recv = receiverOf(this.ctx, e.expression);
      const info = this.ctx.symbols.callee(e);
      if (info?.declaration) return undefined;
      if (recv && name && NORMALIZE.has(name)) return { e: recv, lossy: true };
      if (recv && (name === 'toString' || name === 'toJSON' || name === 'valueOf') && !e.arguments.length) return { e: recv };
      if (!recv && isGlobalCall(info, 'String') && e.arguments[0]) return { e: e.arguments[0] };
      return undefined;
    }
    if (t.isNewExpression(e) && this.isUrlCtor(e) && e.arguments?.[0]) return !e.arguments[1] || this.harmless(e.arguments[1]) ? { e: e.arguments[0] } : undefined;
    if (t.isBinaryExpression(e) && (e.operatorToken.kind === t.SyntaxKind.QuestionQuestionToken || e.operatorToken.kind === t.SyntaxKind.BarBarToken)) {
      return this.nullish(e.right) || this.constant(e.right) !== undefined ? { e: e.left } : undefined;
    }
    if (t.isTemplateExpression(e) && !e.head.text && e.templateSpans.length === 1 && !e.templateSpans[0]!.literal.text) return { e: e.templateSpans[0]!.expression };
    return undefined;
  }

  /** Expressions denoting the same URL as `expr`, nearest first, with the part of it that `expr` reads. */
  private chain(expr: ts.Expression, env: Env): { links: Link[]; part: Part; last: ts.Expression } {
    const links: Link[] = [];
    let part: Part = 'whole';
    let lossy = false;
    let e = expr;
    for (let i = 0; i < 16; i++) {
      const r = this.ref(e, env);
      if (r) links.push({ ...r, part, lossy });
      const next = this.back(e, env);
      if (!next || (next.part && part !== 'whole')) break;
      if (next.part) part = next.part;
      lossy ||= !!next.lossy;
      e = next.e;
    }
    return { links, part, last: strip(this.ctx, e) };
  }

  /** Compile-time string whose variable / property is never reassigned. */
  private constant(e: ts.Expression): string | undefined {
    const x = strip(this.ctx, e);
    const c = this.ctx.symbols.constantString(x);
    if (c === undefined || !(this.ctx.ts.isIdentifier(x) || this.ctx.ts.isPropertyAccessExpression(x))) return c;
    const d = this.ctx.symbols.declarationOf(x);
    return d && this.written(d) ? undefined : c;
  }

  /** No untrusted (or, in strict mode, unknown) data reaches this expression. */
  private harmless(e: ts.Expression): boolean {
    if (this.constant(e) !== undefined || this.nullish(e)) return true;
    const r = this.ctx.taint.trace(e, { context: this.opts.context ?? 'url' });
    return !r.truncated && !r.flows.some((f) => this.opts.relevant?.(f) ?? true) && !(this.opts.strict && r.unresolved.length);
  }

  /** The variable read at `a` still has the same value at `b`. */
  private stable(a: Root, b: Root): boolean {
    const t = this.ctx.ts;
    const writes = writesTo(this.ctx, a.decl);
    const fn = this.ctx.flow.enclosingFunction(a.node);
    if (a.node.getSourceFile() !== b.node.getSourceFile() || fn !== this.ctx.flow.enclosingFunction(b.node)) return !writes.length;
    const [first, last] = a.node.pos <= b.node.pos ? [a.node, b.node] : [b.node, a.node];
    const field = t.isPropertyDeclaration(a.decl);
    let elsewhere = false;
    for (const w of writes) {
      if (this.ctx.flow.enclosingFunction(w) !== fn || w.getSourceFile() !== first.getSourceFile()) {
        if (!field) return false;
        elsewhere = true;
        continue;
      }
      // An assignment takes effect after its right-hand side was read.
      if (w.end > first.pos && w.end <= last.pos) return false;
      if (w.end > last.pos) {
        for (let p: ts.Node | undefined = w.parent; p && p !== fn; p = p.parent) {
          if (t.isIterationStatement(p, false) && p.pos <= last.pos && p.end >= last.end && !(p.pos <= first.pos && p.end >= first.end)) return false;
        }
      }
    }
    // Code running in between may change a field, or the object the value is read from.
    const object = !this.isPrimitive(a.node);
    if (!elsewhere && !object) return true;
    let safe = true;
    const visit = (n: ts.Node): void => {
      if (!safe || n.end <= first.end || n.pos >= last.pos) return;
      if (n.pos >= first.pos && n.end <= last.pos) {
        if (elsewhere && (t.isAwaitExpression(n) || t.isYieldExpression(n))) safe = false;
        if (t.isCallExpression(n)) {
          const info = this.ctx.symbols.callee(n);
          const project = !info || !!info.declaration || (!info.receiver && !info.origin);
          if (project && (elsewhere || n.arguments.some((x) => t.isIdentifier(strip(this.ctx, x)) && this.declOf(strip(this.ctx, x)) === a.decl))) safe = false;
        }
      }
      t.forEachChild(n, visit);
    };
    visit(fn ?? first.getSourceFile());
    return safe;
  }

  private isPrimitive(n: ts.Node): boolean {
    const t = this.ctx.ts;
    const type = this.ctx.checker.getNonNullableType(this.ctx.checker.getTypeAtLocation(n));
    const flags = t.TypeFlags.StringLike | t.TypeFlags.NumberLike | t.TypeFlags.BooleanLike;
    return (type.isUnion() ? type.types : [type]).every((x) => !!(x.flags & flags));
  }

  private same(a: Ref, b: Ref): boolean {
    return a.key === b.key && a.roots.every((r, i) => !!b.roots[i] && b.roots[i].decl === r.decl && this.stable(r, b.roots[i]));
  }

  /** Whether `expr` reads the traced value (or a part of its URL); `loose` when it is only derived from the same variable. */
  private subject(expr: ts.Expression, env: Env): { part: Part | 'sender'; lossy: boolean; loose?: boolean } | undefined {
    const s = this.chain(expr, env);
    for (const l of s.links) {
      // A part read from a part (`target.hostname` vs `target.hostname`) compares the parts as whole values.
      if (this.links.some((v) => this.same(v, l))) return { part: l.part, lossy: l.lossy };
    }
    if (this.isSender(expr)) return { part: 'sender', lossy: false };
    return this.mentions(expr, env) && !/(\.length|^typeof.*)$/.test(text(expr)) ? { part: s.part, lossy: s.links.some((l) => l.lossy), loose: true } : undefined;
  }

  /** `event.origin` of the message the value was taken from: a trusted sender vouches for its data. */
  private isSender(expr: ts.Expression): boolean {
    const t = this.ctx.ts;
    const e = strip(this.ctx, expr);
    if (t.isPropertyAccessExpression(e) && e.name.text === 'origin' && this.ctx.symbols.typeOrigin(e.expression)?.name === 'MessageEvent') {
      const d = this.ctx.symbols.declarationOf(e.expression);
      return !!d && this.messageRoots.has(d);
    }
    if (!t.isIdentifier(e)) return false;
    const d = this.declOf(e);
    return !!d && t.isBindingElement(d) && (d.propertyName ?? d.name).getText() === 'origin' && this.messageRoots.has(d.parent.parent);
  }

  /** Side-effect free reads below `n`, following constants. */
  private reads(n: ts.Node, env: Env, out: Ref[] = [], depth = 0): Ref[] {
    const t = this.ctx.ts;
    if (t.isExpression(n) && !t.isLiteralExpression(n)) {
      const r = this.ref(n, env);
      if (r?.roots.length) {
        out.push(r);
        if (depth < 5) {
          for (const x of r.roots) {
            const init = this.initializer(x.decl) ?? (t.isBindingElement(x.decl) && t.isVariableDeclaration(x.decl.parent.parent) ? x.decl.parent.parent.initializer : undefined);
            if (init) this.reads(init, env, out, depth + 1);
          }
        }
        return out;
      }
    }
    t.forEachChild(n, (c) => {
      if (!(t.isPropertyAccessExpression(n) && c === n.name)) this.reads(c, env, out, depth);
    });
    return out;
  }

  private mentions(expr: ts.Expression, env: Env): boolean {
    const own: Ref[] = [];
    const collect = (n: ts.Node): void => {
      const r = this.ctx.ts.isExpression(n) && !this.ctx.ts.isLiteralExpression(n) ? this.ref(n, env) : undefined;
      if (r?.roots.length) own.push(r);
      else this.ctx.ts.forEachChild(n, (c) => (this.ctx.ts.isPropertyAccessExpression(n) && c === n.name ? undefined : collect(c)));
    };
    collect(expr);
    const inside = (a: string, b: string) => a.includes(b) || b.includes(a);
    return own.some((r) => this.refs.some((v) => inside(v.key, r.key)
      && r.roots.every((x) => v.roots.every((y) => x.decl !== y.decl || this.stable(x, y)))));
  }

  // ---------------------------------------------------------------- facts

  private atom(e: ts.Expression, holds: boolean, env: Env, via: Via | undefined, equals?: ts.Expression): Facts {
    return [[{ e, holds, env, ...(via ? { via } : {}), ...(equals ? { equals } : {}) }]];
  }

  /** Cases in which `cond` evaluates to truthy (`holds`) / falsy. */
  private facts(cond: ts.Expression, holds: boolean, env: Env, via?: Via, stack: readonly ts.Node[] = []): Facts {
    const t = this.ctx.ts;
    const K = t.SyntaxKind;
    const e = strip(this.ctx, cond);
    const go = (x: ts.Expression, h: boolean, en = env) => this.facts(x, h, en, via, stack);
    if (stack.length > 24 || ++this.steps > MAX_STEPS) return UNKNOWN;
    if (e.kind === K.TrueKeyword) return holds ? UNKNOWN : [];
    if (e.kind === K.FalseKeyword || this.nullish(e)) return holds ? [] : UNKNOWN;
    if (t.isPrefixUnaryExpression(e) && e.operator === K.ExclamationToken) return go(e.operand, !holds);
    if (t.isConditionalExpression(e)) return either(both(go(e.condition, true), go(e.whenTrue, holds)), both(go(e.condition, false), go(e.whenFalse, holds)));
    if (t.isBinaryExpression(e)) {
      const k = e.operatorToken.kind;
      const and = k === K.AmpersandAmpersandToken;
      if (and || k === K.BarBarToken) return and === holds ? both(go(e.left, holds), go(e.right, holds)) : either(go(e.left, holds), go(e.right, holds));
      // `isSafe(u) === true`
      const eq = k === K.EqualsEqualsEqualsToken || k === K.EqualsEqualsToken;
      if (eq || k === K.ExclamationEqualsEqualsToken || k === K.ExclamationEqualsToken) {
        for (const [x, lit] of [[e.left, e.right], [e.right, e.left]] as const) {
          const l = strip(this.ctx, lit).kind;
          // Only "is true" / "is false" itself is decided; `x !== true` says nothing about non-booleans.
          if ((l === K.TrueKeyword || l === K.FalseKeyword) && eq === holds) return go(x, l === K.TrueKeyword);
        }
      }
    }
    if (t.isIdentifier(e)) {
      const b = this.bound(e, env);
      if (b && 'expr' in b) return this.facts(b.expr, holds, env, via, [...stack, e]);
      const init = this.initializer(this.declOf(e));
      if (init && !this.links.some((l) => l.key === this.ref(e, env)?.key)) return this.facts(init, holds, env, via, [...stack, e]);
    }
    const awaited = t.isAwaitExpression(e);
    const call = awaited ? strip(this.ctx, e.expression) : e;
    if (t.isCallExpression(call)) {
      const info = this.ctx.symbols.callee(call);
      if (!info?.declaration && isGlobalCall(info, 'Boolean') && call.arguments[0]) return go(call.arguments[0], holds);
      const recv = receiverOf(this.ctx, call.expression);
      const name = memberName(this.ctx, call.expression);
      // `ALLOWED.some((a) => u.startsWith(a))`: the callback held for one element.
      if (holds && recv && call.arguments[0] && !info?.declaration && (name === 'some' || name === 'find' || (name === 'every' && !!this.contents(recv, env)?.constants?.length))) {
        const cb = this.ctx.flow.resolveFunction(call.arguments[0]);
        const p = cb?.parameters[0];
        if (cb && p && this.kind(recv, env) !== 'string') return this.outcome(cb, true, new Map([...env, [p, { elementOf: recv }]]), via, [...stack, cb]);
      }
      if (info?.declaration) return this.callFacts(call, info.declaration, holds, awaited, env, via, stack);
    }
    return this.atom(e, holds, env, via);
  }

  private bind(fn: ts.SignatureDeclaration, call: ts.CallExpression, env: Env): Env | undefined {
    if (call.arguments.some((a) => this.ctx.ts.isSpreadElement(a))) return undefined;
    const out = new Map(env);
    fn.parameters.forEach((p, i) => {
      if (call.arguments[i] && !p.dotDotDotToken) out.set(p, { expr: call.arguments[i] });
    });
    return out;
  }

  private modifiers(fn: ts.SignatureDeclaration): { async: boolean; generator: boolean; body: ts.Node | undefined } {
    const t = this.ctx.ts;
    const f = fn as ts.FunctionLikeDeclaration;
    return { async: !!t.canHaveModifiers(f) && !!t.getModifiers(f)?.some((m) => m.kind === t.SyntaxKind.AsyncKeyword), generator: !!f.asteriskToken, body: f.body };
  }

  private callFacts(call: ts.CallExpression, fn: ts.SignatureDeclaration, holds: boolean, awaited: boolean, env: Env, via: Via | undefined, stack: readonly ts.Node[]): Facts {
    const m = this.modifiers(fn);
    const self: Via = via ?? { name: this.ctx.symbols.callee(call)?.name ?? 'function', call, env, holds };
    // A promise is always truthy: `if (isSafeAsync(u))` checks nothing.
    if (m.generator || (m.async && !awaited)) return holds ? UNKNOWN : [];
    const inner = this.bind(fn, call, env);
    if (!m.body || !inner || stack.includes(fn) || stack.filter((n) => this.ctx.ts.isFunctionLike(n)).length >= MAX_CALLS) return this.atom(call, holds, env, self);
    return this.outcome(fn, holds, inner, self, [...stack, fn]);
  }

  private returnStatements(body: ts.Node): ts.ReturnStatement[] {
    const t = this.ctx.ts;
    const out: ts.ReturnStatement[] = [];
    const visit = (n: ts.Node): void => {
      if (t.isFunctionLike(n) || t.isClassLike(n)) return;
      if (t.isReturnStatement(n)) out.push(n);
      t.forEachChild(n, visit);
    };
    t.forEachChild(body, visit);
    return out;
  }

  /** Cases in which a function returns a truthy / falsy value; `undefined` = completes without throwing. */
  private outcome(fn: ts.SignatureDeclaration, holds: boolean | undefined, env: Env, via: Via | undefined, stack: readonly ts.Node[]): Facts {
    const t = this.ctx.ts;
    const body = this.modifiers(fn).body;
    if (!body) return UNKNOWN;
    if (!t.isBlock(body)) return holds === undefined ? UNKNOWN : this.facts(body as ts.Expression, holds, env, via, stack);
    let out: Facts = [];
    for (const r of this.returnStatements(body)) {
      const value: Facts = holds === undefined ? UNKNOWN : r.expression ? this.facts(r.expression, holds, env, via, stack) : holds ? [] : UNKNOWN;
      if (value.length) out = either(out, both(value, this.guards(r, env, via, stack)));
    }
    // Falling off the end returns undefined.
    if (holds !== true && !alwaysExits(this.ctx, body)) out = either(out, this.before(body.statements, body.statements.length, env, via, stack, true));
    return out;
  }

  /** Facts established by the statements before `index`: early exits (when asked) and assertion calls. */
  private before(statements: readonly ts.Statement[], index: number, env: Env, via: Via | undefined, stack: readonly ts.Node[], exits: boolean): Facts {
    const t = this.ctx.ts;
    let out = UNKNOWN;
    for (const s of statements.slice(0, index)) {
      if (exits && t.isIfStatement(s) && !s.elseStatement && alwaysExits(this.ctx, s.thenStatement)) out = both(out, this.facts(s.expression, false, env, via, stack));
      if (!t.isExpressionStatement(s)) continue;
      const x = strip(this.ctx, s.expression);
      const awaited = t.isAwaitExpression(x);
      const call = awaited ? strip(this.ctx, x.expression) : x;
      if (!t.isCallExpression(call) || !call.arguments.length) continue;
      const fn = this.ctx.symbols.callee(call)?.declaration;
      const m = fn && this.modifiers(fn);
      if (!fn || !m?.body || m.generator || (m.async && !awaited) || stack.includes(fn) || stack.filter((n) => t.isFunctionLike(n)).length >= MAX_CALLS || !/\bthrow\b/.test(m.body.getText())) continue;
      const inner = this.bind(fn, call, env);
      if (inner) out = both(out, this.outcome(fn, undefined, inner, via ?? { name: this.ctx.symbols.callee(call)!.name, call, env, holds: true }, [...stack, fn]));
    }
    return out;
  }

  /** Conditions that hold whenever `node` runs, within its function. */
  private guards(node: ts.Node, env: Env, via?: Via, stack: readonly ts.Node[] = [], seen?: Set<string>): Facts {
    const t = this.ctx.ts;
    let out = UNKNOWN;
    const once = (n: ts.Node, tag: string) => {
      const key = `${idOf(n)}:${tag}`;
      if (seen?.has(key)) return false;
      seen?.add(key);
      return true;
    };
    for (const g of this.ctx.flow.guards(node)) if (once(g.condition, String(g.whenTrue))) out = both(out, this.facts(g.condition, g.whenTrue, env, via, stack));
    for (let child = node, p = node.parent; p && !t.isFunctionLike(child); child = p, p = p.parent) {
      if (t.isBlock(p) || t.isSourceFile(p) || t.isCaseOrDefaultClause(p)) {
        const at = (p.statements as readonly ts.Statement[]).indexOf(child as ts.Statement);
        if (at > 0 && once(child, 'before')) out = both(out, this.before(p.statements, at, env, via, stack, false));
      }
      if (t.isCaseClause(p) && child !== p.expression && once(p, 'case')) out = both(out, this.caseFacts(p, env, via));
      if (t.isFunctionLike(p)) break;
    }
    return out;
  }

  /** `case A: case B: …` runs for A, B and every clause that falls through into it. */
  private caseFacts(clause: ts.CaseClause, env: Env, via: Via | undefined): Facts {
    const t = this.ctx.ts;
    const clauses = clause.parent.clauses;
    const subject = clause.parent.parent.expression;
    let out: Facts = [];
    for (let i = clauses.indexOf(clause); i >= 0; i--) {
      const c = clauses[i]!;
      if (c !== clause && alwaysExits(this.ctx, c.statements[c.statements.length - 1])) break;
      if (!t.isCaseClause(c)) return UNKNOWN;
      out = either(out, this.atom(subject, true, env, via, c.expression));
    }
    return out;
  }

  // ---------------------------------------------------------------- trusted values

  /** Collection kind from the type, then from the declaration. Undefined when it could also be a string. */
  private kind(expr: ts.Expression, env: Env, depth = 0): 'array' | 'set' | 'map' | 'string' | undefined {
    const t = this.ctx.ts;
    const e = strip(this.ctx, expr);
    const checker = this.ctx.checker;
    const type = checker.getNonNullableType(checker.getTypeAtLocation(e));
    if (!(type.flags & (t.TypeFlags.Any | t.TypeFlags.Unknown))) {
      const types = type.isUnion() ? type.types : [type];
      if (types.every((x) => checker.isArrayType(x) || checker.isTupleType(x))) return 'array';
      if (types.every((x) => !!(x.flags & t.TypeFlags.StringLike))) return 'string';
      const names = new Set(types.map((x) => (x.getSymbol()?.declarations?.every((d) => d.getSourceFile().isDeclarationFile) ? x.getSymbol()!.name : '')));
      if ([...names].every((n) => n === 'Set' || n === 'ReadonlySet')) return 'set';
      if ([...names].every((n) => n === 'Map' || n === 'ReadonlyMap')) return 'map';
      return undefined;
    }
    if (t.isArrayLiteralExpression(e)) return 'array';
    if (t.isNewExpression(e)) return text(e.expression) === 'Set' ? 'set' : text(e.expression) === 'Map' ? 'map' : undefined;
    const b = this.bound(e, env);
    const init = b ? ('expr' in b ? b.expr : undefined) : t.isIdentifier(e) || t.isPropertyAccessExpression(e) ? this.initializer(this.ctx.symbols.declarationOf(e)) : undefined;
    return init && depth < 4 ? this.kind(init, env, depth + 1) : undefined;
  }

  private merge(list: (Trusted | undefined)[]): Trusted | undefined {
    if (list.some((x) => !x)) return undefined;
    const all = list as Trusted[];
    return { certain: all.every((x) => x.certain), ...(all.every((x) => x.constants) ? { constants: all.flatMap((x) => x.constants!) } : {}) };
  }

  /** Members of an allowlist (keys of Maps and, with `keys`, of objects), when none of them can come from untrusted data. */
  private contents(expr: ts.Expression, env: Env, keys = false, depth = 0): Trusted | undefined {
    const t = this.ctx.ts;
    const e = strip(this.ctx, expr);
    if (depth > 6) return undefined;
    const next = (x: ts.Expression, k = keys) => this.contents(x, env, k, depth + 1);
    const b = this.bound(e, env);
    if (b) return 'expr' in b ? next(b.expr) : undefined;
    if (t.isArrayLiteralExpression(e)) return this.merge(e.elements.map((x) => (t.isSpreadElement(x) ? next(x.expression) : this.trusted(x, env, depth + 1))));
    if (t.isNewExpression(e) && ['Set', 'Map'].includes(text(e.expression))) {
      const arg = e.arguments?.[0] && strip(this.ctx, e.arguments[0]);
      if (!arg) return { certain: true, constants: [] };
      if (text(e.expression) === 'Set') return next(arg);
      if (!t.isArrayLiteralExpression(arg)) return undefined;
      return this.merge(arg.elements.map((x) => {
        const entry = strip(this.ctx, x);
        return t.isArrayLiteralExpression(entry) && entry.elements[0] ? this.trusted(entry.elements[0], env, depth + 1) : undefined;
      }));
    }
    if (t.isObjectLiteralExpression(e)) {
      return this.merge(e.properties.map((p) => {
        if (t.isSpreadAssignment(p)) return next(p.expression);
        if (!keys) return t.isPropertyAssignment(p) ? this.trusted(p.initializer, env, depth + 1) : t.isShorthandPropertyAssignment(p) ? this.trusted(p.name, env, depth + 1) : undefined;
        if (!p.name) return undefined;
        return t.isComputedPropertyName(p.name) ? this.trusted(p.name.expression, env, depth + 1) : { certain: true, constants: [t.isStringLiteralLike(p.name) || t.isIdentifier(p.name) ? p.name.text : p.name.getText()] };
      }));
    }
    if (t.isCallExpression(e) && e.arguments[0]) {
      const callee = text(e.expression);
      if (callee === 'Object.freeze' || (callee === 'Array.from' && e.arguments.length === 1)) return next(e.arguments[0]);
      if (callee === 'Object.keys') return next(e.arguments[0], true);
      if (callee === 'Object.values') return next(e.arguments[0], false);
    }
    if (t.isIdentifier(e) || t.isPropertyAccessExpression(e)) {
      const d = this.ctx.symbols.declarationOf(e);
      if (d && t.isEnumDeclaration(d)) return { certain: true, constants: d.members.map((m) => (keys ? m.name.getText() : m.initializer && t.isStringLiteralLike(m.initializer) ? m.initializer.text : m.name.getText())) };
      if (d && (t.isVariableDeclaration(d) || t.isPropertyDeclaration(d) || t.isPropertyAssignment(d)) && (d.initializer || this.written(d))) {
        const parts = d.initializer ? [next(d.initializer)] : [];
        for (const w of writesTo(this.ctx, d)) {
          if (!t.isBinaryExpression(w) || w.operatorToken.kind !== t.SyntaxKind.EqualsToken) return undefined;
          const left = strip(this.ctx, w.left);
          if (this.ctx.symbols.declarationOf(left) === d) parts.push(next(w.right));
          else if (t.isElementAccessExpression(left) || t.isPropertyAccessExpression(left)) {
            // `ALLOWED[k] = v`
            const key = t.isElementAccessExpression(left) ? this.trusted(left.argumentExpression, env, depth + 1) : { certain: true, constants: [left.name.text] };
            parts.push(keys ? key : this.trusted(w.right, env, depth + 1));
          } else return undefined;
        }
        for (const m of mutationsOf(this.ctx, d)) {
          const name = memberName(this.ctx, m.expression);
          const args = name === 'splice' ? m.arguments.slice(2) : name === 'set' || name === 'fill' ? m.arguments.slice(0, 1) : name === 'assign' ? m.arguments.slice(1) : m.arguments;
          for (const a of args) parts.push(t.isSpreadElement(a) ? next(a.expression) : name === 'assign' ? next(a) : this.trusted(a, env, depth + 1));
        }
        return this.merge(parts);
      }
    }
    const r = this.traced(e);
    // The taint engine does not look inside Sets and Maps.
    return r && ['set', 'map'].includes(this.kind(e, env) ?? '') && this.ctx.taint.trace(e, { context: 'generic' }).constant ? { certain: false } : r;
  }

  /** Decides trust with the taint engine: constants and configuration, never attacker-controlled data. */
  private traced(e: ts.Expression): Trusted | undefined {
    const r = this.ctx.taint.trace(e, { context: 'generic' });
    if (r.truncated || r.flows.some((f) => f.source.kind !== 'http-response')) return undefined;
    if (r.flows.length || r.sanitized.length) return { certain: false };
    if (r.constant) return r.constants.length && r.constants.every((c) => !c) ? undefined : { certain: true };
    return { certain: this.isAmbient(e) || r.unresolved.every((u) => CONFIGURATION.test(u.reason)) };
  }

  /** `declare const environment: …`: provided by the build. */
  private isAmbient(e: ts.Expression): boolean {
    const t = this.ctx.ts;
    let x = strip(this.ctx, e);
    while (t.isPropertyAccessExpression(x)) x = strip(this.ctx, x.expression);
    const d = t.isIdentifier(x) ? this.ctx.symbols.declarationOf(x) : undefined;
    return !!d && t.isVariableDeclaration(d) && !!(t.getCombinedModifierFlags(d) & t.ModifierFlags.Ambient) && !this.written(d);
  }

  /** A comparison value that no attacker controls. */
  private trusted(expr: ts.Expression, env: Env, depth = 0): Trusted | undefined {
    const t = this.ctx.ts;
    const e = strip(this.ctx, expr);
    if (depth > 8) return undefined;
    const constant = this.constant(e);
    if (constant !== undefined) return { certain: true, constants: [constant] };
    if (this.nullish(e)) return { certain: true, constants: [''] };
    const b = this.bound(e, env);
    if (b) return 'expr' in b ? this.trusted(b.expr, env, depth + 1) : this.contents(b.elementOf, env, false, depth + 1);
    if (this.isOwnOrigin(e)) return { certain: true, ownOrigin: true };
    const s = this.chain(e, env);
    if (s.part !== 'whole' && OWN_URL.test(s.last.getText()) && !this.isProjectValue(s.last)) return { certain: true, ownOrigin: true };
    if (t.isIdentifier(e)) {
      const d = this.declOf(e);
      if (d && t.isVariableDeclaration(d) && t.isForOfStatement(d.parent.parent)) return this.contents(d.parent.parent.expression, env, false, depth + 1);
      const init = this.initializer(d);
      if (init) return this.trusted(init, env, depth + 1);
    }
    const parts = this.concat(e);
    if (parts) {
      const list = parts.map((p) => (typeof p === 'string' ? { certain: true, constants: [p] } : this.trusted(p, env, depth + 1)));
      const m = this.merge(list);
      if (!m) return undefined;
      if (m.constants && list.every((l) => l!.constants!.length === 1)) return { certain: true, constants: [m.constants.join('')] };
      const [head, tail] = [parts[0], parts[parts.length - 1]];
      return { certain: m.certain, ...(typeof head === 'string' ? { head } : {}), ...(typeof tail === 'string' ? { tail } : {}) };
    }
    return this.traced(e);
  }

  private isOwnOrigin(e: ts.Expression): boolean {
    if (OWN_ORIGIN.test(text(e))) return !this.isProjectValue(e);
    const o = this.ctx.ts.isPropertyAccessExpression(e) && PARTS.has(e.name.text) ? this.ctx.symbols.typeOrigin(e.expression) : undefined;
    return o?.module === 'dom' && o.name === 'Location';
  }

  /** The leftmost name is declared in the project (a shadowed `location` / `origin`). */
  private isProjectValue(e: ts.Expression): boolean {
    const t = this.ctx.ts;
    let x = strip(this.ctx, e);
    while (t.isPropertyAccessExpression(x) || t.isNewExpression(x)) x = strip(this.ctx, t.isNewExpression(x) ? x.arguments![0]! : x.expression);
    const d = this.ctx.symbols.declarationOf(x);
    return !!d && !d.getSourceFile().isDeclarationFile;
  }

  /** Constant and dynamic parts of a template literal / `+` chain. */
  private concat(expr: ts.Expression): (string | ts.Expression)[] | undefined {
    const t = this.ctx.ts;
    const out: (string | ts.Expression)[] = [];
    const add = (x: ts.Expression | string) => {
      const c = typeof x === 'string' ? x : this.constant(x);
      if (c === undefined) {
        const inner = this.concat(x as ts.Expression);
        if (inner) inner.forEach((i) => add(i));
        else out.push(x);
      } else if (typeof out[out.length - 1] === 'string') out[out.length - 1] += c;
      else if (c) out.push(c);
    };
    const e = strip(this.ctx, expr);
    if (t.isTemplateExpression(e)) {
      add(e.head.text);
      for (const s of e.templateSpans) {
        add(s.expression);
        add(s.literal.text);
      }
      return out;
    }
    if (t.isBinaryExpression(e) && e.operatorToken.kind === t.SyntaxKind.PlusToken) {
      add(e.left);
      add(e.right);
      return out;
    }
    return undefined;
  }

  // ---------------------------------------------------------------- classification

  /** The checked part equals one of the trusted values. */
  private equal(s: { part: Part | 'sender'; lossy: boolean }, v: Trusted | undefined, what: string, src: string): Credit {
    if (!v || (v.constants && !v.constants.length)) return NONE;
    const level = v.certain ? STRONG : CUSTOM;
    const values = v.constants ?? [];
    switch (s.part) {
      case 'whole':
        if (!v.certain) return credit(`${what} \`${src}\` against values that are not verified`, { host: CUSTOM, scheme: CUSTOM });
        return s.lossy ? credit(`exact ${what} \`${src}\``, { host: STRONG, scheme: STRONG, segment: true }) : exactly(`exact ${what} \`${src}\``);
      case 'sender':
        return values.some((x) => !x || x === 'null' || x === '*') ? NONE : credit(`sender origin ${what} \`${src}\``, { host: level, scheme: level });
      case 'origin':
        // `new URL('javascript:…').origin` is the string 'null'.
        return values.some((x) => !x || x === 'null') ? NONE : credit(`${v.ownOrigin ? 'same-origin' : 'origin'} ${what} \`${src}\``, { host: level, scheme: level });
      case 'protocol':
        return values.every((x) => SAFE_PROTOCOL.test(x)) ? credit(`protocol ${what} \`${src}\``, { scheme: level }) : NONE;
      default:
        // `new URL('javascript:…').hostname` is ''.
        return values.some((x) => !x) ? NONE : credit(`host ${what} \`${src}\``, { host: level });
    }
  }

  private prefix(s: { part: Part | 'sender' }, arg: ts.Expression, env: Env, src: string): Credit & { relative?: boolean } {
    const v = this.trusted(arg, env);
    const weak = credit(`prefix check \`${src}\``, { host: WEAK });
    if (s.part === 'protocol') return v?.constants?.length && v.constants.every((c) => /^https?/i.test(c)) ? credit(`protocol prefix check \`${src}\``, { scheme: STRONG }) : NONE;
    if (s.part !== 'whole') return weak;
    if (!v) return NONE;
    if (v.constants) {
      if (!v.constants.length || v.constants.some((c) => !c)) return NONE;
      if (v.constants.every((c) => c === '/')) return { ...credit(`relative-path check \`${src}\``, { scheme: STRONG }), relative: true };
      return v.constants.map((c): Credit => {
        if (/^\/[^/\\]/.test(c)) return credit(`internal path prefix \`${src}\``, { host: STRONG, scheme: STRONG });
        if (FIXED_ORIGIN.test(c)) return credit(`fixed origin prefix \`${src}\``, { host: STRONG, scheme: STRONG });
        if (/^(https?|wss?):/i.test(c)) return credit(`scheme prefix check \`${src}\``, { host: WEAK, scheme: STRONG });
        return weak;
      }).reduce(meet);
    }
    if (v.tail?.startsWith('/') && v.head === undefined) return credit(`prefix check against configured origin \`${src}\``, { host: v.certain ? STRONG : CUSTOM, scheme: v.certain ? STRONG : CUSTOM });
    if (v.head && FIXED_ORIGIN.test(v.head)) return credit(`fixed origin prefix \`${src}\``, { host: STRONG, scheme: STRONG });
    // `https://app.example.com` is also a prefix of `https://app.example.com.evil.example`.
    if (v.ownOrigin) return credit(`prefix check without a trailing slash \`${src}\``, { host: WEAK, scheme: STRONG });
    const element = this.bound(strip(this.ctx, arg), env);
    if (v.head === undefined && ((element && 'elementOf' in element) || /(api|base|backend|origin|server|host)\w*(url|uri|origin)?$/i.test(text(arg)))) {
      return credit(`prefix check against configured origin \`${src}\``, { host: v.certain ? STRONG : CUSTOM, scheme: v.certain ? STRONG : CUSTOM });
    }
    return weak;
  }

  private regex(e: ts.Expression | undefined, depth = 0): string | undefined {
    const t = this.ctx.ts;
    const x = e && strip(this.ctx, e);
    if (!x) return undefined;
    if (t.isRegularExpressionLiteral(x)) return x.text;
    return depth < 3 && (t.isIdentifier(x) || t.isPropertyAccessExpression(x)) ? this.regex(this.initializer(this.ctx.symbols.declarationOf(x)), depth + 1) : undefined;
  }

  private pattern(part: Part | 'sender', re: string): Credit {
    if (part === 'protocol') return protocolPattern(re) ? credit(`protocol pattern ${re}`, { scheme: STRONG }) : NONE;
    if (part === 'host' || part === 'hostname') return credit(`host pattern ${re}`, { host: hostPattern(re) === 'strong' ? STRONG : WEAK });
    const p = urlPattern(re);
    if (part !== 'whole') return credit(`origin pattern ${re}`, { host: p.host === 'strong' ? STRONG : WEAK, scheme: p.host === 'strong' ? STRONG : NOTHING });
    const segment = segmentPattern(re);
    return credit(p.host === 'strong' ? `anchored origin pattern ${re}` : segment ? `identifier pattern ${re}` : p.scheme ? `scheme pattern ${re}` : `unanchored pattern ${re}`, {
      host: p.host === 'strong' ? STRONG : WEAK,
      scheme: p.scheme ? STRONG : NOTHING,
      segment,
    });
  }

  /** `list.indexOf(x) <op> n` that is only true when x is a member; `atStart` for `s.indexOf(x) === 0`. */
  private indexCheck(a: Atom): { call: ts.CallExpression; atStart: boolean } | 'other' | undefined {
    const t = this.ctx.ts;
    const K = t.SyntaxKind;
    const e = a.e as ts.BinaryExpression;
    const number = (x: ts.Expression) => {
      const s = text(strip(this.ctx, x));
      return /^-?\d+$/.test(s) ? Number(s) : undefined;
    };
    const isIndexOf = (x: ts.Expression): x is ts.CallExpression => t.isCallExpression(x) && memberName(this.ctx, x.expression) === 'indexOf' && x.arguments.length === 1;
    const [l, r] = [strip(this.ctx, e.left), strip(this.ctx, e.right)];
    const call = isIndexOf(l) ? l : isIndexOf(r) ? r : undefined;
    const n = call && number(call === l ? r : l);
    if (!call) return undefined;
    if (n === undefined) return 'other';
    const test = (i: number) => {
      const [x, y] = call === l ? [i, n] : [n, i];
      switch (e.operatorToken.kind) {
        case K.EqualsEqualsToken: case K.EqualsEqualsEqualsToken: return x === y;
        case K.ExclamationEqualsToken: case K.ExclamationEqualsEqualsToken: return x !== y;
        case K.GreaterThanToken: return x > y;
        case K.GreaterThanEqualsToken: return x >= y;
        case K.LessThanToken: return x < y;
        case K.LessThanEqualsToken: return x <= y;
        default: return undefined;
      }
    };
    if (test(-1) === undefined || test(-1) === a.holds) return 'other';
    return { call, atStart: test(1) !== a.holds };
  }

  /** `undefined`: the fact is not understood. */
  private classify(a: Atom): (Credit & { relative?: boolean; notProtocolRelative?: boolean; loose?: boolean }) | undefined {
    const t = this.ctx.ts;
    const K = t.SyntaxKind;
    const { e, env, holds } = a;
    const src = short(e);
    const finish = (s: { loose?: boolean }, c: Credit) => (s.loose ? { ...c, loose: true } : c);

    if (a.equals) {
      const s = this.subject(e, env);
      return s && finish(s, this.equal(s, this.trusted(a.equals, env), 'comparison', `${src} === ${short(a.equals)}`));
    }
    if (t.isBinaryExpression(e) && !this.ref(e, env)) {
      const k = e.operatorToken.kind;
      const idx = this.indexCheck(a);
      if (idx === 'other') return NONE;
      if (idx) return this.membership(idx.call, a, src, idx.atStart);
      if (k === K.InKeyword) return holds ? this.lookup(e.left, e.right, a, src) : NONE;
      const eq = k === K.EqualsEqualsEqualsToken || k === K.EqualsEqualsToken;
      if (!eq && k !== K.ExclamationEqualsEqualsToken && k !== K.ExclamationEqualsToken) return undefined;
      for (const [x, y] of [[e.left, e.right], [e.right, e.left]] as const) {
        if (t.isTypeOfExpression(strip(this.ctx, x))) return NONE;
        const s = this.subject(x, env);
        if (!s) continue;
        if (eq !== holds) return NONE;
        const c = this.equal(s, this.trusted(y, env), 'comparison', src);
        if (c !== NONE) return finish(s, c);
      }
      return this.mentions(e.left, env) || this.mentions(e.right, env) ? NONE : undefined;
    }
    // `ALLOWED[u]`
    if (t.isElementAccessExpression(e) && this.subject(e.argumentExpression, env) && !this.mentions(e.expression, env)) return holds ? this.lookup(e.argumentExpression, e.expression, a, src) : NONE;
    if (!t.isCallExpression(e) || this.ref(e, env)) {
      const s = this.subject(e, env);
      if (!s) return undefined;
      // A falsy value is empty.
      return !holds && s.part === 'whole' && !s.loose ? exactly('empty value') : NONE;
    }

    const callee = strip(this.ctx, e.expression);
    const name = memberName(this.ctx, callee) ?? (t.isIdentifier(callee) ? callee.text : undefined);
    const recv = receiverOf(this.ctx, callee);
    const arg0 = e.arguments[0];
    if (this.ctx.symbols.callee(e)?.declaration) return undefined;
    if (name === 'startsWith' && arg0 && recv && e.arguments.length === 1) {
      const s = this.subject(recv, env);
      if (!s) return undefined;
      if (holds) return finish(s, this.prefix(s, arg0, env, src));
      const c = this.constant(arg0);
      return s.part === 'whole' && !s.loose && (c === '//' || c === '/\\') ? { ...credit(`excludes protocol-relative URLs \`${src}\``, {}), notProtocolRelative: true } : NONE;
    }
    if ((name === 'includes' || name === 'has') && arg0 && recv) return holds ? this.membership(e, a, src, false) : this.subject(arg0, env) || this.subject(recv, env) ? NONE : undefined;
    if (name === 'hasOwn' && recv && text(recv) === 'Object' && arg0 && e.arguments[1]) return holds ? this.lookup(e.arguments[1], arg0, a, src, true) : NONE;
    if (name === 'hasOwnProperty' && recv && arg0) return holds ? this.lookup(arg0, recv, a, src, true) : NONE;
    if (name === 'call' && recv && /^(Object\.prototype|\{\})\.hasOwnProperty$/.test(text(recv)) && arg0 && e.arguments[1]) return holds ? this.lookup(e.arguments[1], arg0, a, src, true) : NONE;
    if (name === 'test' && recv && arg0) {
      const s = this.subject(arg0, env);
      if (!s) return undefined;
      if (!holds) return NONE;
      const re = this.regex(recv);
      return re ? finish(s, this.pattern(s.part, re)) : undefined;
    }
    if (recv && (name === 'match' || name === 'search' || name === 'indexOf' || name === 'endsWith')) {
      const s = this.subject(recv, env);
      if (!s) return undefined;
      if (!holds) return NONE;
      const re = name === 'match' ? this.regex(arg0) : undefined;
      if (re) return finish(s, this.pattern(s.part, re));
      if (name === 'endsWith' && arg0 && (s.part === 'host' || s.part === 'hostname')) {
        const v = this.trusted(arg0, env);
        const dotted = v?.constants ? v.constants.length > 0 && v.constants.every((c) => /^\.[\w-]+\.[\w.-]+$/.test(c)) : v?.head?.startsWith('.');
        if (v && dotted) return finish(s, credit(`sub-domain check \`${src}\``, { host: v.certain ? STRONG : CUSTOM }));
      }
      return finish(s, credit(`weak string check \`${src}\``, { host: WEAK }));
    }
    return undefined;
  }

  private membership(call: ts.CallExpression, a: Atom, src: string, atStart: boolean): Credit | undefined {
    const recv = receiverOf(this.ctx, call.expression)!;
    const arg = call.arguments[0]!;
    const s = this.subject(arg, a.env);
    const kind = this.kind(recv, a.env);
    const finish = (x: { loose?: boolean }, c: Credit) => (x.loose ? { ...c, loose: true } : c) as Credit;
    if (s) {
      if (call.arguments.length === 1 && kind && kind !== 'string') return finish(s, this.equal(s, this.contents(recv, a.env, false), 'allowlist', src));
      // `'https://a.example,https://b.example'.includes(u)` or an untyped receiver.
      if (this.trusted(recv, a.env) === undefined) return NONE;
      return finish(s, credit(`substring check \`${src}\``, { host: WEAK }));
    }
    const own = this.subject(recv, a.env);
    if (!own) return undefined;
    if (atStart) return finish(own, this.prefix(own, arg, a.env, src));
    return finish(own, credit(`substring check \`${src}\``, { host: WEAK }));
  }

  /** Object keys. Inherited names (`constructor`) pass `in` and truthiness checks, so those only prove a harmless URL. */
  private lookup(key: ts.Expression, object: ts.Expression, a: Atom, src: string, own = false): Credit | undefined {
    const s = this.subject(key, a.env);
    if (!s) return undefined;
    const c = this.equal(s, this.contents(object, a.env, true), 'allowlist', src);
    const limited = own ? c : { ...c, exact: false, segment: false, ...(s.part === 'whole' ? {} : { host: Math.min(c.host, WEAK) as Level, scheme: NOTHING as Level }) };
    return s.loose ? ({ ...limited, loose: true } as Credit) : limited;
  }

  private evaluate(cases: Facts): Credit {
    if (!cases.length) return NONE;
    let total: Credit | undefined;
    // Cases share most of their facts.
    const known = new Map<Atom, ReturnType<Prover['classify']>>();
    for (const c of cases) {
      let sum = NONE;
      let relative = false;
      let notProtocolRelative = false;
      for (const a of c) {
        if (!known.has(a)) known.set(a, this.classify(a));
        let r = known.get(a);
        if (!r && a.via?.holds && this.concerns(a)) r = credit(`custom validator ${a.via.name}() is not fully understood`, { host: CUSTOM, scheme: CUSTOM });
        if (!r) continue;
        if (r.loose) r = { ...NONE, host: r.host === STRONG ? WEAK : r.host, scheme: r.scheme === CUSTOM ? CUSTOM : NOTHING, why: r.why };
        else {
          relative ||= !!r.relative;
          notProtocolRelative ||= !!r.notProtocolRelative;
        }
        sum = join(sum, r);
      }
      if (relative) sum = join(sum, { ...NONE, host: notProtocolRelative ? STRONG : WEAK });
      total = total ? meet(total, sum) : sum;
    }
    return total!;
  }

  /** An unclassified fact inside a validator still involves the value (directly, or through a mutable result variable). */
  private concerns(a: Atom): boolean {
    if (this.mentions(a.e, a.env)) return true;
    const t = this.ctx.ts;
    const opaque = a.e === a.via!.call || (t.isIdentifier(a.e) && !!this.declOf(a.e) && this.written(this.declOf(a.e)!)) || t.isAwaitExpression(a.e);
    return opaque && a.via!.call.arguments.some((x) => this.mentions(x, a.via!.env));
  }

  // ---------------------------------------------------------------- values

  /** Credit for a value: harmless, guarded on the way to `at`, or assembled from proven parts. */
  prove(expr: ts.Expression, env: Env, at: readonly { node: ts.Node; env: Env }[], calls: readonly ts.Node[] = [], depth = 0): Credit {
    if (depth > 12 || ++this.steps > MAX_STEPS) return NONE;
    const e = strip(this.ctx, expr);
    if (this.harmless(e)) return FULL;
    const places = [...at, { node: e, env }];
    this.focus(e, env);
    const guarded = this.guardCredit(places);
    if (guarded.exact) return guarded;
    return join(guarded, this.structure(e, env, places, calls, depth));
  }

  proveMember(m: MemberRef, sink: ts.Node): Credit {
    const key = `#${idOf(m.param)};.${m.member};`;
    this.links = [{ key, roots: [{ decl: m.param, node: sink }], part: 'whole', lossy: false }];
    this.refs = this.links;
    this.messageRoots = new Set();
    return this.guardCredit([{ node: sink, env: EMPTY }]);
  }

  private focus(e: ts.Expression, env: Env) {
    this.links = this.chain(e, env).links;
    this.refs = this.reads(e, env);
    const flows = this.ctx.taint.trace(e, { context: this.opts.context ?? 'url' }).flows;
    this.messageRoots = new Set(flows.length && flows.every((f) => f.source.kind === 'message')
      ? this.refs.flatMap((r) => r.roots.map((x) => (this.ctx.ts.isBindingElement(x.decl) ? x.decl.parent.parent : x.decl))) : []);
  }

  private guardCredit(places: readonly { node: ts.Node; env: Env }[]): Credit {
    const seen = new Set<string>();
    let cases = UNKNOWN;
    for (const p of [...places].reverse()) cases = both(cases, this.guards(p.node, p.env, undefined, [], seen));
    return this.evaluate(cases);
  }

  private structure(e: ts.Expression, env: Env, at: readonly { node: ts.Node; env: Env }[], calls: readonly ts.Node[], depth: number): Credit {
    const t = this.ctx.ts;
    const K = t.SyntaxKind;
    const go = (x: ts.Expression) => this.prove(x, env, at, calls, depth + 1);
    if (t.isConditionalExpression(e)) return meet(go(e.whenTrue), go(e.whenFalse));
    if (t.isBinaryExpression(e)) {
      const k = e.operatorToken.kind;
      if (k === K.QuestionQuestionToken || k === K.BarBarToken) return meet(go(e.left), go(e.right));
      if (k === K.AmpersandAmpersandToken) return go(e.right);
    }
    const parts = this.concat(e);
    if (parts) return this.assemble(parts, env, go);
    const awaited = t.isAwaitExpression(e);
    const call = awaited ? strip(this.ctx, e.expression) : e;
    if (t.isCallExpression(call)) {
      const fn = this.ctx.symbols.callee(call)?.declaration;
      if (fn) {
        const m = this.modifiers(fn);
        const inner = this.bind(fn, call, env);
        if (!m.body || !inner || m.generator || m.async !== awaited || calls.includes(fn) || calls.length >= MAX_CALLS) return NONE;
        const values = t.isBlock(m.body) ? this.returnStatements(m.body).flatMap((r) => (r.expression ? [r.expression] : [])) : [m.body as ts.Expression];
        return values.map((v) => this.prove(v, inner, at, [...calls, fn], depth + 1)).reduce(meet, FULL);
      }
    }
    if (t.isIdentifier(e) && !this.bound(e, env)) {
      const d = this.declOf(e);
      // `let target = '/'; if (ok(u)) target = u;`
      if (d && t.isVariableDeclaration(d) && t.isVariableDeclarationList(d.parent) && !t.isForOfStatement(d.parent.parent) && !t.isForInStatement(d.parent.parent) && this.written(d)) {
        const writes = writesTo(this.ctx, d);
        const plain = writes.every((w): w is ts.BinaryExpression => t.isBinaryExpression(w) && w.operatorToken.kind === K.EqualsToken && t.isIdentifier(strip(this.ctx, w.left)));
        // Facts at the sink are about its final value, not about each assigned one.
        return plain ? [...(d.initializer ? [d.initializer] : []), ...writes.map((w) => (w as ts.BinaryExpression).right)].map((x) => this.prove(x, env, [], calls, depth + 1)).reduce(meet, FULL) : NONE;
      }
    }
    const back = this.back(e, env);
    if (!back) return NONE;
    const inner = this.prove(back.e, env, at, calls, depth + 1);
    return back.part ? { ...inner, scheme: NOTHING, segment: inner.exact } : inner;
  }

  /** `prefix + value + suffix`: later parts must not be able to extend the origin. */
  private assemble(parts: (string | ts.Expression)[], env: Env, go: (x: ts.Expression) => Credit): Credit {
    const credits = parts.map((p) => (typeof p === 'string' ? FULL : go(p)));
    const sum = credits.reduce(meet, FULL);
    let host: Level = NOTHING;
    let scheme: Level = NOTHING;
    const closed = (i: number) => i >= parts.length || (typeof parts[i] === 'string' && /^(:\d+)?([/?#]|$)/.test(parts[i]) && (i + 1 >= parts.length || /[/?#]/.test(parts[i])));
    const [first, second] = parts;
    if (typeof first === 'string') {
      if (hasFixedOrigin(first) || FIXED_ORIGIN.test(first) || /^\/[^/\\]/.test(first)) host = scheme = STRONG;
      else if (first === '/' && credits[1]?.segment) host = scheme = STRONG;
      else if (/^(https?|wss?):/i.test(first)) {
        scheme = STRONG;
        // `https://${host}/…` needs a host, not a URL that happens to be relative.
        const isHost = /:\/\/$/.test(first) && second !== undefined && typeof second !== 'string' && (credits[1]!.exact || ['host', 'hostname'].includes(this.chain(second, env).part));
        if (isHost && closed(2)) host = credits[1]!.host;
      }
    } else if (first && (closed(1) || this.serialized(first, env))) ({ host, scheme } = credits[0]!);
    return { host, scheme, exact: sum.exact, segment: sum.segment, why: sum.why };
  }

  /** `url.href` / `url.toString()`: always has a `/` after the host. */
  private serialized(expr: ts.Expression, env: Env): boolean {
    const e = strip(this.ctx, expr);
    const name = memberName(this.ctx, this.ctx.ts.isCallExpression(e) ? e.expression : e);
    const recv = receiverOf(this.ctx, this.ctx.ts.isCallExpression(e) ? e.expression : e);
    return this.isUrl(e, env) || (!!recv && (name === 'href' || name === 'toString') && this.isUrl(recv, env));
  }
}

function result(c: Credit): UrlValidation {
  const host = ([undefined, 'weak', 'custom', 'strong'] as const)[c.host];
  const scheme = c.scheme === STRONG ? 'strong' : c.scheme === CUSTOM ? 'custom' : undefined;
  return { ...(host ? { host } : {}), ...(scheme ? { scheme } : {}), exact: c.exact, segment: c.segment, evidence: [...new Set(c.why)] };
}

/** What is proven about `value` when `sink` runs. `value` may be anywhere on the data path to the sink. */
export function urlValidation(ctx: AnalysisContext, sink: ts.Node, value: ts.Expression | MemberRef, opts: ValidationOptions = {}): UrlValidation {
  const p = new Prover(ctx, opts);
  return result('param' in value ? p.proveMember(value, sink) : p.prove(value, EMPTY, [{ node: sink, env: EMPTY }]));
}

/**
 * Every untrusted part of `value` is a member of a trusted constant list (`ALLOWED.includes(x) ? x : 'a'`),
 * so the attacker only picks among values the developer wrote. Safe for every kind of sink.
 */
export function exactlyAllowed(ctx: AnalysisContext, sink: ts.Node, value: ts.Expression, opts: ValidationOptions = {}): boolean {
  return urlValidation(ctx, sink, value, opts).exact;
}
