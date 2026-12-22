import type * as ts from 'typescript';
import type { AnalysisContext, RuleFinding, SourceLocation, TaintFlow, TypeOrigin } from '@ngbastion/plugin-api';
import { domElement, memberName, methodCall, receiverOf, strip } from './common.js';
import { returns } from './functions.js';
import { flowFinding, taintedFlow } from './server-flow.js';

/** A third-party library: npm packages (entry points and `@types/*` included) and its CDN global. */
export interface Library {
  modules: readonly string[];
  globals?: readonly string[];
}

const typesPackage = (m: string) => `@types/${m.startsWith('@') ? m.slice(1).replace('/', '__') : m}`;

function moduleMatches(module: string, lib: Library): boolean {
  return lib.modules.some((m) => module === m || module.startsWith(`${m}/`) || module === typesPackage(m));
}

const isAmbient = (ctx: AnalysisContext, d: ts.Declaration) =>
  d.getSourceFile().isDeclarationFile || !!(ctx.ts.getCombinedModifierFlags(d) & ctx.ts.ModifierFlags.Ambient);

/** Module specifier of `require('m')` / `import('m')`. */
function loadedModule(ctx: AnalysisContext, call: ts.CallExpression): string | undefined {
  const t = ctx.ts;
  const c = call.expression;
  if (c.kind !== t.SyntaxKind.ImportKeyword && !(t.isIdentifier(c) && c.text === 'require')) return undefined;
  const a = call.arguments[0];
  return a && t.isStringLiteralLike(a) ? a.text : undefined;
}

function rootOfType(ctx: AnalysisContext, type: ts.TypeNode | undefined): ts.Identifier | undefined {
  const t = ctx.ts;
  if (!type) return undefined;
  if (t.isUnionTypeNode(type)) {
    for (const x of type.types) {
      const r = rootOfType(ctx, x);
      if (r) return r;
    }
    return undefined;
  }
  if (!t.isTypeReferenceNode(type)) return undefined;
  let n = type.typeName;
  while (t.isQualifiedName(n)) n = n.left;
  return n;
}

/**
 * Whether the value of `expr` comes from `lib`: by type when types are installed, otherwise by walking
 * the chain (`L.marker(p).addTo(map)`, `new mapboxgl.Popup()`, `this.popup`) to the import it starts from.
 * `certain` is false when only the name of an undeclared / ambient global (`declare const L: any`) matches.
 */
export function fromLibrary(ctx: AnalysisContext, expr: ts.Expression, lib: Library, depth = 0): { certain: boolean } | undefined {
  const t = ctx.ts;
  if (depth > 15) return undefined;
  const e = strip(ctx, expr);
  const o: TypeOrigin | undefined = ctx.symbols.typeOrigin(e);
  if (o && moduleMatches(o.module, lib)) return { certain: true };
  // A known type from somewhere else (string, DOM element, project class). Types attributed to another package
  // are not conclusive: sweetalert2 and others also declare the global `JQuery` interface.
  const elsewhere = o?.resolvedBy === 'type-checker' && (o.module === 'dom' || o.module === 'lib' || /[/\\]/.test(o.module.replace(/^@[^/]+\//, '')));
  if (elsewhere && !['any', 'Promise', 'Window', 'globalThis'].includes(o.name)) return undefined;
  const next = (x: ts.Expression | undefined) => (x ? fromLibrary(ctx, x, lib, depth + 1) : undefined);

  if (t.isAwaitExpression(e)) return next(e.expression);
  if (t.isNewExpression(e)) return next(e.expression);
  if (t.isCallExpression(e)) {
    const m = loadedModule(ctx, e);
    if (m) return moduleMatches(m, lib) ? { certain: true } : undefined;
    return ctx.symbols.callee(e)?.declaration ? undefined : next(e.expression);
  }
  if (!t.isIdentifier(e) && !t.isPropertyAccessExpression(e) && !t.isElementAccessExpression(e)) return undefined;
  if (t.isIdentifier(e) && o?.resolvedBy === 'declaration') return undefined; // imported from another module
  const d = ctx.symbols.declarationOf(e);
  if (t.isIdentifier(e) && (!d || isAmbient(ctx, d))) return lib.globals?.includes(e.text) ? { certain: false } : undefined;
  if (d && !isAmbient(ctx, d)) {
    if (t.isVariableDeclaration(d) || t.isPropertyDeclaration(d) || t.isParameter(d)) {
      return next(rootOfType(ctx, d.type)) ?? next(d.initializer);
    }
    if (t.isBindingElement(d)) {
      let p: ts.Node = d;
      while (t.isBindingElement(p) || t.isObjectBindingPattern(p) || t.isArrayBindingPattern(p)) p = p.parent;
      return t.isVariableDeclaration(p) ? next(p.initializer) : undefined;
    }
    return undefined;
  }
  const obj = receiverOf(ctx, e);
  if (!obj) return undefined;
  if (/^(window|globalThis|self)$/.test(strip(ctx, obj).getText())) {
    const name = memberName(ctx, e);
    return name && lib.globals?.includes(name) ? { certain: false } : undefined;
  }
  return next(obj);
}

/** The project (or just `sf`) imports one of the library's packages. */
export function importsLibrary(ctx: AnalysisContext, lib: Library, sf?: ts.SourceFile): boolean {
  const t = ctx.ts;
  return (sf ? [sf] : ctx.sourceFiles).some((f) => f.statements.some((s) =>
    t.isImportDeclaration(s) && t.isStringLiteral(s.moduleSpecifier) && moduleMatches(s.moduleSpecifier.text, lib)));
}

// ------------------------------------------------------------------ configuration objects

/** Declaration of the value an identifier stands for; `{ html }` names the variable, not the property. */
export function valueDeclaration(ctx: AnalysisContext, e: ts.Expression): ts.Declaration | undefined {
  const p = e.parent as ts.Node | undefined;
  if (!p || !ctx.ts.isShorthandPropertyAssignment(p) || p.name !== e) return ctx.symbols.declarationOf(e);
  let s = ctx.checker.getShorthandAssignmentValueSymbol(p);
  if (s && s.flags & ctx.ts.SymbolFlags.Alias) s = ctx.checker.getAliasedSymbol(s);
  return s?.valueDeclaration;
}

/** Object literal behind an expression: inline, `const`, class property, `Object.freeze(…)`. */
export function configObject(ctx: AnalysisContext, e: ts.Expression | undefined, depth = 0): ts.ObjectLiteralExpression | undefined {
  const t = ctx.ts;
  if (!e || depth > 5) return undefined;
  const x = strip(ctx, e);
  if (t.isObjectLiteralExpression(x)) return x;
  if (t.isCallExpression(x) && x.expression.getText() === 'Object.freeze') return configObject(ctx, x.arguments[0], depth + 1);
  if (!t.isIdentifier(x) && !t.isPropertyAccessExpression(x)) return undefined;
  const d = valueDeclaration(ctx, x);
  return d && (t.isVariableDeclaration(d) || t.isPropertyDeclaration(d) || t.isPropertyAssignment(d)) ? configObject(ctx, d.initializer, depth + 1) : undefined;
}

export interface ConfigEntry {
  node: ts.ObjectLiteralElementLike;
  /** Undefined for methods (`sanitizeHtml(html) { … }`). */
  value?: ts.Expression;
}

/** Last entry named `name`, following `...spread` objects. */
export function configEntry(ctx: AnalysisContext, obj: ts.ObjectLiteralExpression | undefined, name: string, depth = 0): ConfigEntry | undefined {
  const t = ctx.ts;
  let found: ConfigEntry | undefined;
  for (const p of obj?.properties ?? []) {
    if (t.isSpreadAssignment(p)) {
      if (depth < 4) found = configEntry(ctx, configObject(ctx, p.expression), name, depth + 1) ?? found;
      continue;
    }
    const key = t.isIdentifier(p.name) || t.isStringLiteralLike(p.name) ? p.name.text : undefined;
    if (key !== name) continue;
    if (t.isPropertyAssignment(p)) found = { node: p, value: strip(ctx, p.initializer) };
    else if (t.isShorthandPropertyAssignment(p)) found = { node: p, value: p.name };
    else found = { node: p };
  }
  return found;
}

/** `true` / `false` value of an entry (also through a `const`). */
export function configBool(ctx: AnalysisContext, entry: ConfigEntry | undefined): boolean | undefined {
  const t = ctx.ts;
  let v = entry?.value;
  if (v && t.isIdentifier(v)) {
    const d = valueDeclaration(ctx, v);
    if (d && t.isVariableDeclaration(d) && d.initializer && t.getCombinedNodeFlags(d) & t.NodeFlags.Const) v = strip(ctx, d.initializer);
  }
  if (v?.kind === t.SyntaxKind.TrueKeyword) return true;
  return v?.kind === t.SyntaxKind.FalseKeyword ? false : undefined;
}

// ------------------------------------------------------------------ HTML values

/** Steps that escape or sanitize (engine step descriptions), by function name. */
const ESCAPED = /(through unmodeled call|returned from) \w*(escape|saniti[sz]|purif|encodeHtml|htmlEncode|striptags|strip_tags)\w*\(\)/i;
const NODE_FACTORIES = /^(createElement|createElementNS|createTextNode|createDocumentFragment|cloneNode|importNode)$/;

/** The value is a DOM node, which these APIs insert without parsing. */
function isNode(ctx: AnalysisContext, e: ts.Expression): boolean {
  const t = ctx.ts;
  const x = strip(ctx, e);
  if (ctx.symbols.typeOrigin(x)?.module === 'dom') return /(Element|Text|Node|Fragment|Comment|NodeList\w*|HTMLCollection)$/.test(ctx.symbols.typeOrigin(x)!.name);
  return t.isCallExpression(x) && NODE_FACTORIES.test(memberName(ctx, x.expression) ?? '');
}

/**
 * Untrusted data traced into an HTML-parsing library sink. `value` may also be a callback returning the
 * HTML. Values that pass an `escape…` / `sanitize…` function and DOM nodes are not reported.
 */
export function untrustedHtml(ctx: AnalysisContext, sink: ts.Node, value: ts.Expression | undefined, what: string, opts: { certain?: boolean; evidence?: string[]; skip?: (f: TaintFlow) => boolean } = {}): RuleFinding[] {
  const t = ctx.ts;
  if (!value) return [];
  const v = strip(ctx, value);
  const fn = t.isArrowFunction(v) || t.isFunctionExpression(v) || t.isIdentifier(v) || t.isPropertyAccessExpression(v) ? ctx.flow.resolveFunction(v) : undefined;
  for (const e of fn ? returns(ctx, fn) : [v]) {
    if (isNode(ctx, e)) continue;
    const tv = taintedFlow(ctx, e, { context: 'html', sanitizers: ESCAPED, ...(opts.skip ? { skip: opts.skip } : {}) });
    if (!tv) continue;
    const finding = flowFinding(ctx, sink, tv, `${what} parses the value as HTML`,
      `Untrusted data (${tv.flow.source.description}) is rendered as HTML by ${what} without escaping or sanitization.`,
      { evidence: [...(opts.evidence ?? []), ...(opts.certain === false ? ['library identified by its global name only'] : [])] });
    if (opts.certain === false) finding.confidence = finding.confidence === 'high' ? 'medium' : 'low';
    return [finding];
  }
  return [];
}

const STRING_METHODS = new Set(['replace', 'replaceAll', 'trim', 'trimStart', 'trimEnd', 'slice', 'substring', 'substr', 'concat', 'toString', 'toLowerCase', 'toUpperCase', 'normalize', 'padStart', 'padEnd']);

/**
 * Expressions whose text reaches `expr` unchanged or concatenated: follows `+`, templates, `??`, `?:`,
 * string methods, local variables, class properties and (with `calls`) project functions. A
 * `.replace(/</g, …)` counts as escaping and ends the walk; anything else is returned as a leaf.
 */
export function textLeaves(ctx: AnalysisContext, expr: ts.Expression, opts: { calls?: boolean } = {}): ts.Expression[] {
  const t = ctx.ts;
  const out: ts.Expression[] = [];
  const seen = new Set<ts.Node>();
  const visit = (raw: ts.Expression, depth: number): void => {
    const e = strip(ctx, raw);
    if (seen.has(e)) return;
    seen.add(e);
    if (depth > 12) return void out.push(e);
    const go = (x: ts.Expression) => visit(x, depth + 1);
    if (t.isStringLiteralLike(e) || t.isNumericLiteral(e)) return;
    if (t.isAwaitExpression(e)) return go(e.expression);
    if (t.isTemplateExpression(e)) return e.templateSpans.forEach((s) => go(s.expression));
    if (t.isConditionalExpression(e)) return go(e.whenTrue), go(e.whenFalse);
    if (t.isBinaryExpression(e)) {
      const k = e.operatorToken.kind;
      if (k === t.SyntaxKind.PlusToken || k === t.SyntaxKind.QuestionQuestionToken || k === t.SyntaxKind.BarBarToken) return go(e.left), go(e.right);
      if (k === t.SyntaxKind.AmpersandAmpersandToken) return go(e.right);
      return; // arithmetic / comparison
    }
    if (t.isCallExpression(e)) {
      const callee = strip(ctx, e.expression);
      const name = memberName(ctx, callee);
      const recv = receiverOf(ctx, callee);
      if (t.isIdentifier(callee) && callee.text === 'String' && e.arguments[0]) return go(e.arguments[0]);
      if (recv && name && STRING_METHODS.has(name)) {
        if (name.startsWith('replace') && /</.test(e.arguments[0]?.getText() ?? '') && !/<\\?\w/.test(e.arguments[0]?.getText() ?? '')) return;
        go(recv);
        if (name === 'concat') e.arguments.forEach(go);
        return;
      }
      const fn = opts.calls ? ctx.symbols.callee(e)?.declaration : undefined;
      if (fn) return returns(ctx, fn).forEach(go);
      return void out.push(e);
    }
    if (t.isIdentifier(e) || t.isPropertyAccessExpression(e)) {
      const d = ctx.symbols.declarationOf(e);
      if (d && (t.isVariableDeclaration(d) || t.isPropertyDeclaration(d)) && !isAmbient(ctx, d)) {
        const values = [...(d.initializer ? [d.initializer] : []), ...ctx.index.assignments.filter((a) => sameName(ctx, a.left, d) && ctx.symbols.declarationOf(a.left) === d).map((a) => a.right)];
        if (values.length) return values.forEach(go);
      }
    }
    out.push(e);
  };
  visit(expr, 0);
  return out;
}

/** Cheap pre-filter before resolving symbols. */
function sameName(ctx: AnalysisContext, left: ts.Expression, d: ts.VariableDeclaration | ts.PropertyDeclaration): boolean {
  const l = strip(ctx, left);
  return (ctx.ts.isIdentifier(l) ? l.text : memberName(ctx, l)) === d.name.getText();
}

/** Leftmost expression of a member / call chain: `params.data.name` → `params`. */
export function chainRoot(ctx: AnalysisContext, expr: ts.Expression, throughCalls?: ReadonlySet<string>): ts.Expression {
  const t = ctx.ts;
  let e = strip(ctx, expr);
  for (;;) {
    if (t.isPropertyAccessExpression(e) || t.isElementAccessExpression(e)) e = strip(ctx, e.expression);
    else if (t.isCallExpression(e) && throughCalls?.has(memberName(ctx, e.expression) ?? '')) e = strip(ctx, receiverOf(ctx, e.expression)!);
    else return e;
  }
}

export interface HtmlSink {
  node: ts.Node;
  value: ts.Expression;
  what: string;
}

const HTML_PROPERTIES = new Set(['innerHTML', 'outerHTML', 'srcdoc']);

/** Places where a string is parsed as HTML without Angular's sanitizer: trust bypass and raw DOM sinks. */
export function rawHtmlSinks(ctx: AnalysisContext): HtmlSink[] {
  const out: HtmlSink[] = [];
  for (const a of ctx.index.assignments) {
    const prop = memberName(ctx, a.left);
    if (prop && HTML_PROPERTIES.has(prop) && domElement(ctx, receiverOf(ctx, a.left)!)) out.push({ node: a, value: a.right, what: `${prop} assignment` });
  }
  for (const call of ctx.index.calls) {
    const name = memberName(ctx, call.expression);
    const [a0, a1, a2] = call.arguments;
    if (!name || !a0) continue;
    if (name === 'bypassSecurityTrustHtml') {
      if (methodCall(ctx, call, ['@angular/platform-browser', '@angular/core'], ['DomSanitizer'], [name])) out.push({ node: call, value: a0, what: `${name}()` });
    } else if (name === 'insertAdjacentHTML' && a1) {
      if (domElement(ctx, receiverOf(ctx, call.expression)!)) out.push({ node: call, value: a1, what: `${name}()` });
    } else if (name === 'setHTMLUnsafe') {
      if (domElement(ctx, receiverOf(ctx, call.expression)!)) out.push({ node: call, value: a0, what: `${name}()` });
    } else if (name === 'setProperty' && a2 && HTML_PROPERTIES.has(ctx.symbols.constantString(a1!) ?? '')) {
      if (methodCall(ctx, call, '@angular/core', ['Renderer2'], [name])) out.push({ node: call, value: a2, what: `Renderer2.setProperty('${ctx.symbols.constantString(a1!)}')` });
    }
  }
  return out;
}

export interface FoundConfig {
  object: ts.ObjectLiteralExpression;
  /** Set when the object is written inside a template, whose nodes have no TypeScript location. */
  location?: SourceLocation;
}

/**
 * Object bound to `<tag [input]="…">`: a class property of the component, or an object literal written in
 * the template.
 */
export function templateConfigs(ctx: AnalysisContext, tag: string, input: string): FoundConfig[] {
  const t = ctx.ts;
  const out: FoundConfig[] = [];
  for (const tpl of ctx.templates) {
    for (const el of tpl.elements) {
      const attr = el.name === tag ? el.attributes.find((a) => a.bound && a.name === input) : undefined;
      if (!attr) continue;
      const value = attr.value.trim();
      if (value.startsWith('{')) {
        const stmt = t.createSourceFile('binding.ts', `(${value})`, t.ScriptTarget.Latest, true).statements[0];
        const e = stmt && t.isExpressionStatement(stmt) ? strip(ctx, stmt.expression) : undefined;
        if (e && t.isObjectLiteralExpression(e)) out.push({ object: e, location: attr.location });
        continue;
      }
      const member = tpl.classNode.members.find((m) => m.name && t.isIdentifier(m.name) && m.name.text === value.replace(/^this\./, ''));
      const object = member && t.isPropertyDeclaration(member) ? configObject(ctx, member.initializer) : undefined;
      if (object) out.push({ object });
    }
  }
  return out;
}

/** Object literals whose variable / property is annotated with a type from the library (`cfg: AngularEditorConfig = { … }`). */
export function typedConfigs(ctx: AnalysisContext, lib: Library): FoundConfig[] {
  const t = ctx.ts;
  const out: FoundConfig[] = [];
  for (const sf of ctx.sourceFiles) {
    if (!importsLibrary(ctx, lib, sf)) continue;
    const visit = (n: ts.Node): void => {
      if ((t.isVariableDeclaration(n) || t.isPropertyDeclaration(n)) && n.type && n.initializer) {
        const root = rootOfType(ctx, n.type);
        const object = root && fromLibrary(ctx, root, lib) ? configObject(ctx, n.initializer) : undefined;
        if (object) out.push({ object });
      }
      t.forEachChild(n, visit);
    };
    visit(sf);
  }
  return out;
}
