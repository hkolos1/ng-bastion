import path from 'node:path';
import ts from 'typescript';
import {
  parseTemplate,
  Binary,
  Call,
  ImplicitReceiver,
  PropertyRead,
  RecursiveAstVisitor,
  SafePropertyRead,
  ThisReceiver,
  TmplAstRecursiveVisitor,
  TmplAstTemplate,
  tmplAstVisitAll,
  type AbsoluteSourceSpan,
  type AST,
  type ASTWithSource,
  type ParseSourceSpan,
  type SafeCall,
  type TmplAstBoundAttribute,
  type TmplAstBoundEvent,
  type TmplAstBoundText,
  type TmplAstElement,
  type TmplAstForLoopBlock,
  type TmplAstIfBlockBranch,
  type TmplAstLetDeclaration,
  type TmplAstReference,
  type TmplAstTextAttribute,
  type TmplAstVariable,
} from '@angular/compiler';
import type { AnalysisDiagnostic, ComponentTemplate, SourceLocation, TemplateElement } from '@ngbastion/plugin-api';
import type { Symbols } from './symbols.js';
import { locationAt, skipOuter } from './util.js';

/** A binding that writes user input, unless a project directive on `node` declares the output `event`. */
export interface UserInputBinding {
  location: SourceLocation;
  node: TemplateNode;
  event: string;
  /** Handler expression carrying the input (absent for two-way bindings). */
  ast?: AST;
}

/** Template-originated user input reaching component members. */
export interface TemplateUserInput {
  /** Component properties written from user input (`[(ngModel)]="p"`, `(input)="p = $event.target.value"`). */
  properties: Map<string, UserInputBinding[]>;
  /** Component methods called with user input (`(input)="search($event.target.value)"`). */
  methodArgs: Map<string, (UserInputBinding & { argIndex: number })[]>;
}

/** A template expression together with the template variables visible to it. */
export interface TemplateValue {
  ast: AST;
  scope: Scope;
}

export type ScopeVar =
  /** `@let x = v`, `@if (v; as x)`, `*ngIf="v as x"`. */
  | { kind: 'value'; value: TemplateValue }
  /** `@for (x of v)`, `*ngFor="let x of v"`. */
  | { kind: 'element'; value: TemplateValue }
  /** `$index`, `$count`, … */
  | { kind: 'constant' }
  /** `$event` in a handler of `node`. */
  | { kind: 'event'; node: TemplateNode; event: string }
  /** `#x` */
  | { kind: 'ref'; node: TemplateNode }
  /** `<ng-template #ref let-x="key">`: supplied by the outlets that render the template. */
  | { kind: 'outlet'; template: TmplAstTemplate; key: string }
  | { kind: 'unknown' };

/** Template variables of one embedded view. */
export class Scope {
  readonly vars = new Map<string, ScopeVar>();
  constructor(readonly model: TemplateModel, private readonly parent?: Scope) {}
  lookup(name: string): ScopeVar | undefined {
    return this.vars.get(name) ?? this.parent?.lookup(name);
  }
}

export interface TemplateNode {
  raw: TmplAstElement | TmplAstTemplate;
  scope: Scope;
}

/** `method(args)` or `target = value` inside a template expression. */
export interface TemplateCall extends TemplateValue { ast: Call | SafeCall }
export interface TemplateWrite extends TemplateValue { ast: Binary }

/** Parsed template with what the taint engine needs to evaluate its expressions. */
export interface TemplateModel {
  readonly id: number;
  readonly cls: ts.ClassDeclaration;
  readonly component: string;
  readonly nodes: TemplateNode[];
  /** Calls with arguments, by method name. */
  readonly calls: Map<string, TemplateCall[]>;
  /** Assignments in event handlers, by target name. */
  readonly writes: Map<string, TemplateWrite[]>;
  locate(span: AbsoluteSourceSpan | ParseSourceSpan): SourceLocation;
}

/** Attributes that belong to the node itself: `*dir="…"` attributes for a structural template. */
export function nodeAttributes(raw: TemplateNode['raw']): (TmplAstBoundAttribute | TmplAstTextAttribute)[] {
  return raw instanceof TmplAstTemplate && raw.templateAttrs.length ? raw.templateAttrs : [...raw.attributes, ...raw.inputs];
}

const INPUT_EVENTS = new Set(['input', 'change', 'keyup', 'keydown', 'keypress', 'paste', 'blur', 'ngModelChange', 'valueChange']);
export const BINDING_PROPERTY = 0;
const BINDING_ATTRIBUTE = 1;
export const BINDING_TWO_WAY = 5;

/** Metadata object of an Angular class decorator (`@Component({…})`, `@Pipe({…})`, …). */
export function classDecorator(cls: ts.ClassDeclaration, symbols: Symbols, ...names: string[]): ts.ObjectLiteralExpression | undefined {
  for (const d of ts.getDecorators(cls) ?? []) {
    const call = d.expression;
    if (!ts.isCallExpression(call) || !ts.isIdentifier(call.expression) || !names.includes(call.expression.text)) continue;
    const origin = symbols.importOrigin(call.expression);
    if (origin && origin.module !== '@angular/core') continue;
    const arg = call.arguments[0] && skipOuter(call.arguments[0]);
    if (arg && ts.isObjectLiteralExpression(arg)) return arg;
  }
  return undefined;
}

export function getComponentDecorator(cls: ts.ClassDeclaration, symbols: Symbols): ts.ObjectLiteralExpression | undefined {
  return classDecorator(cls, symbols, 'Component');
}

/** Initializer of a property assignment in an object literal. */
export function prop(obj: ts.ObjectLiteralExpression, name: string): ts.Expression | undefined {
  for (const p of obj.properties) {
    if (ts.isPropertyAssignment(p) && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) && p.name.text === name) return p.initializer;
  }
  return undefined;
}

export function extractTemplates(
  classes: readonly ts.ClassDeclaration[],
  symbols: Symbols,
  readFile: (file: string) => string | undefined,
  report: (d: AnalysisDiagnostic) => void,
): { templates: ComponentTemplate[]; userInput: Map<ts.ClassDeclaration, TemplateUserInput>; models: TemplateModel[] } {
  const models: TemplateModel[] = [];
  const templates: ComponentTemplate[] = [];
  const userInput = new Map<ts.ClassDeclaration, TemplateUserInput>();

  for (const cls of classes) {
    const meta = getComponentDecorator(cls, symbols);
    if (!meta) continue;
    const sf = cls.getSourceFile();
    const component = cls.name?.text ?? '<anonymous>';
    let text: string | undefined;
    let file = sf.fileName;
    let inline = true;
    /** Location of a pair of offsets into the template text. */
    let locate: (start: number, end: number) => SourceLocation;

    const tpl = prop(meta, 'template');
    const tplUrl = prop(meta, 'templateUrl');
    if (tpl) {
      const lit = skipOuter(tpl);
      if (ts.isStringLiteral(lit) || ts.isNoSubstitutionTemplateLiteral(lit)) {
        text = lit.text;
        const base = lit.getStart(sf) + 1;
        locate = (start, end) => locationAt(sf, base + start, base + end);
      } else {
        report({ code: 'unsupported-template', level: 'info', message: `${component}: template is not a static string literal; template analysis skipped`, file });
        continue;
      }
    } else if (tplUrl) {
      const url = symbols.constantString(tplUrl);
      if (!url) {
        report({ code: 'unsupported-template', level: 'info', message: `${component}: templateUrl is not a constant string; template analysis skipped`, file });
        continue;
      }
      file = path.resolve(path.dirname(sf.fileName), url);
      text = readFile(file);
      inline = false;
      if (text === undefined) {
        report({ code: 'template-not-found', level: 'warning', message: `${component}: template ${url} not found`, file: sf.fileName });
        continue;
      }
      locate = offsetLocator(file, text);
    } else continue;

    const parsed = parseTemplate(text, file, { preserveWhitespaces: false });
    if (parsed.errors?.length) {
      report({
        code: 'template-parse-error',
        level: 'warning',
        message: `${component}: template has ${parsed.errors.length} parse error(s) (first: ${parsed.errors[0]!.msg}); results for this template may be incomplete`,
        file,
      });
    }

    const elements: TemplateElement[] = [];
    const input: TemplateUserInput = { properties: new Map(), methodArgs: new Map() };
    const loc = (span: ParseSourceSpan) => locate(span.start.offset, span.end.offset);
    const model: TemplateModel = {
      id: models.length, cls, component, nodes: [], calls: new Map(), writes: new Map(),
      locate: (span) => (typeof span.start === 'number' ? locate(span.start, span.end as number) : loc(span as ParseSourceSpan)),
    };

    tmplAstVisitAll(new TemplateVisitor(model, elements, input, loc), parsed.nodes);
    templates.push({ component, classNode: cls, file, inline, elements });
    userInput.set(cls, input);
    models.push(model);
  }
  return { templates, userInput, models };
}

/** Line / column lookup for a template file (CR LF aware through the line feed). */
function offsetLocator(file: string, text: string): (start: number, end: number) => SourceLocation {
  const starts = [0];
  for (let i = text.indexOf('\n'); i >= 0; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
  const at = (offset: number) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid]! <= offset) lo = mid;
      else hi = mid - 1;
    }
    return { line: lo + 1, column: offset - starts[lo]! + 1 };
  };
  return (start, end) => {
    const e = at(end);
    return { file, ...at(start), endLine: e.line, endColumn: e.column };
  };
}

/** Collects calls and assignments of template expressions. */
class ExpressionVisitor extends RecursiveAstVisitor {
  constructor(private readonly model: TemplateModel) {
    super();
  }
  private call(ast: Call | SafeCall, scope: Scope) {
    // Calls without arguments (signal reads) never bind a parameter.
    if (ast.args.length && (ast.receiver instanceof PropertyRead || ast.receiver instanceof SafePropertyRead)) {
      addTo(this.model.calls, ast.receiver.name, { ast, scope });
    }
  }
  override visitCall(ast: Call, scope: Scope): void {
    this.call(ast, scope);
    super.visitCall(ast, scope);
  }
  override visitSafeCall(ast: SafeCall, scope: Scope): void {
    this.call(ast, scope);
    super.visitSafeCall(ast, scope);
  }
  override visitBinary(ast: Binary, scope: Scope): void {
    if (Binary.isAssignmentOperation(ast.operation) && ast.left instanceof PropertyRead) addTo(this.model.writes, ast.left.name, { ast, scope });
    super.visitBinary(ast, scope);
  }
}

class TemplateVisitor extends TmplAstRecursiveVisitor {
  private scope: Scope;
  private readonly expressions: ExpressionVisitor;
  constructor(
    private readonly model: TemplateModel,
    private readonly elements: TemplateElement[],
    private readonly input: TemplateUserInput,
    private readonly loc: (span: ParseSourceSpan) => SourceLocation,
  ) {
    super();
    this.scope = new Scope(model);
    this.expressions = new ExpressionVisitor(model);
  }

  private within(scope: Scope, visit: () => void) {
    const outer = this.scope;
    this.scope = scope;
    visit();
    this.scope = outer;
  }
  private node(raw: TemplateNode['raw'], references: TmplAstReference[]): TemplateNode {
    const node = { raw, scope: this.scope };
    this.model.nodes.push(node);
    for (const r of references) this.scope.vars.set(r.name, { kind: 'ref', node });
    return node;
  }
  private value(ast: AST): TemplateValue {
    return { ast, scope: this.scope };
  }

  override visitElement(el: TmplAstElement): void {
    const { input, loc } = this;
    const node = this.node(el, el.references);
    const attributes = el.attributes.map((a) => ({ name: a.name, value: a.value, bound: false, location: loc(a.sourceSpan) }));
    for (const b of el.inputs) {
      this.visitBoundAttribute(b);
      if (b.type !== BINDING_PROPERTY && b.type !== BINDING_ATTRIBUTE && b.type !== BINDING_TWO_WAY) continue;
      attributes.push({ name: b.name, value: (b.value as ASTWithSource).source ?? '', bound: true, location: loc(b.sourceSpan) });
      if (b.type === BINDING_TWO_WAY) {
        const target = memberRead((b.value as ASTWithSource).ast);
        if (target) addTo(input.properties, target, { location: loc(b.sourceSpan), node, event: `${b.name}Change` });
      }
    }
    for (const o of el.outputs) this.handler(o, node);
    this.elements.push({ name: el.name, attributes, location: loc(el.startSourceSpan) });
    tmplAstVisitAll(this, el.children);
  }

  private handler(o: TmplAstBoundEvent, node: TemplateNode) {
    if (INPUT_EVENTS.has(o.name)) recordHandler(o.handler as ASTWithSource, node, o.name, this.loc(o.sourceSpan), this.input);
    const scope = new Scope(this.model, this.scope);
    scope.vars.set('$event', { kind: 'event', node, event: o.name });
    this.expressions.visit(o.handler, scope);
  }

  override visitTemplate(t: TmplAstTemplate): void {
    const node = this.node(t, t.references);
    for (const a of nodeAttributes(t)) a.visit(this);
    // Outputs of a structural template are copies of the element's own.
    if (!t.templateAttrs.length) for (const o of t.outputs) this.handler(o, node);
    const inner = new Scope(this.model, this.scope);
    for (const v of t.variables) inner.vars.set(v.name, this.templateVariable(t, v));
    this.within(inner, () => tmplAstVisitAll(this, t.children));
  }

  private templateVariable(t: TmplAstTemplate, v: TmplAstVariable): ScopeVar {
    const attrs = nodeAttributes(t);
    const bound = (name: string) => {
      const a = attrs.find((x) => x.name === name)?.value;
      return a && typeof a !== 'string' ? this.value(a) : undefined;
    };
    const key = v.value || '$implicit';
    const items = bound('ngForOf');
    if (items) return key === '$implicit' ? { kind: 'element', value: items } : key === 'ngForOf' ? { kind: 'value', value: items } : { kind: 'constant' };
    const condition = bound('ngIf');
    if (condition) return { kind: 'value', value: condition };
    return !t.templateAttrs.length && t.references.length ? { kind: 'outlet', template: t, key } : { kind: 'unknown' };
  }

  override visitForLoopBlock(block: TmplAstForLoopBlock): void {
    this.expressions.visit(block.expression, this.scope);
    const inner = new Scope(this.model, this.scope);
    inner.vars.set(block.item.name, { kind: 'element', value: this.value(block.expression) });
    for (const v of block.contextVariables) inner.vars.set(v.name, { kind: 'constant' });
    this.within(inner, () => tmplAstVisitAll(this, block.children));
    block.empty?.visit(this);
  }

  override visitIfBlockBranch(block: TmplAstIfBlockBranch): void {
    if (block.expression) this.expressions.visit(block.expression, this.scope);
    const inner = new Scope(this.model, this.scope);
    if (block.expression && block.expressionAlias) inner.vars.set(block.expressionAlias.name, { kind: 'value', value: this.value(block.expression) });
    this.within(inner, () => tmplAstVisitAll(this, block.children));
  }

  override visitLetDeclaration(decl: TmplAstLetDeclaration): void {
    this.scope.vars.set(decl.name, { kind: 'value', value: this.value(decl.value) });
    this.expressions.visit(decl.value, this.scope);
  }
  override visitBoundAttribute(attribute: TmplAstBoundAttribute): void {
    this.expressions.visit(attribute.value, this.scope);
  }
  override visitBoundText(text: TmplAstBoundText): void {
    this.expressions.visit(text.value, this.scope);
  }
}

function memberRead(ast: AST): string | undefined {
  // Unwrap ASTWithSource
  const a = (ast as unknown as { ast?: AST }).ast ?? ast;
  if (a instanceof PropertyRead && (a.receiver instanceof ImplicitReceiver || a.receiver instanceof ThisReceiver)) return a.name;
  return undefined;
}

function recordHandler(handler: ASTWithSource, node: TemplateNode, eventName: string, location: SourceLocation, input: TemplateUserInput) {
  const source = handler.source ?? '';
  const textOf = (ast: AST) => source.slice(ast.span.start, ast.span.end);
  const carriesInput = (ast: AST) => {
    const t = textOf(ast);
    return t.includes('$event') && (eventName === 'ngModelChange' || eventName === 'valueChange' || /\.value\b/.test(t));
  };
  const visit = (ast: AST) => {
    if (ast instanceof Binary && ast.operation === '=') {
      const target = memberRead(ast.left);
      if (target && carriesInput(ast.right)) addTo(input.properties, target, { location, node, event: eventName, ast: ast.right });
    } else if (ast instanceof Call) {
      const method = memberRead(ast.receiver);
      if (method) {
        ast.args.forEach((arg, argIndex) => {
          if (carriesInput(arg)) addTo(input.methodArgs, method, { argIndex, location, node, event: eventName, ast: arg });
        });
      }
    }
  };
  const root = handler.ast;
  // Multiple statements `a(); b()` are represented as a Chain.
  const exprs = (root as unknown as { expressions?: AST[] }).expressions ?? [root];
  exprs.forEach(visit);
}

function addTo<V>(map: Map<string, V[]>, key: string, v: V) {
  const list = map.get(key);
  if (list) list.push(v);
  else map.set(key, [v]);
}
