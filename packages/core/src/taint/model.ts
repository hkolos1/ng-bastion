import type ts from 'typescript';
import type { SourceLocation, TraceStep } from '@ngbastion/plugin-api';
import type { TemplateValue } from '../templates.js';
import { locationOf } from '../util.js';

/** `value`: the expression itself. `emitted`: what the observable it denotes emits. */
export type Mode = 'value' | 'emitted';

/** A value the engine can trace: TypeScript, or an expression of an Angular template. */
export type Arg = ts.Expression | TemplateValue;

export const isTemplateValue = (x: Arg): x is TemplateValue => 'scope' in x;

/** Where a step happens: a TypeScript node, or a location in a template. */
export type Ref = ts.Node | SourceLocation;

export const refLocation = (ref: Ref): SourceLocation => ('kind' in ref ? locationOf(ref) : ref);

export type Binding =
  | { kind: 'expr'; exprs: Arg[]; env: Env; mode: Mode }
  /** An element of the collection `items`. */
  | { kind: 'element'; items: ts.Expression; env: Env }
  /** Part of a store state, action payload or selector result; the path selects which. */
  | { kind: 'state'; visit(path: Path): void }
  /** What `obs` emits (after its first `upto` pipe operators). */
  | { kind: 'emitted'; obs: ts.Expression; upto: number | undefined; env: Env };

let envIds = 0;
/** Environment with no parameter bindings. Shared so equivalent visits deduplicate. */
export class Env {
  readonly id = ++envIds;
  readonly bindings = new Map<ts.ParameterDeclaration, Binding>();
  constructor(readonly parent?: Env) {}
  lookup(p: ts.ParameterDeclaration): Binding | undefined {
    for (let e: Env | undefined = this as Env; e; e = e.parent) {
      const b = e.bindings.get(p);
      if (b) return b;
    }
    return undefined;
  }
}

export const EMPTY_ENV = new Env();

/**
 * Part of the traced value that reaches the sink, outermost key first: `['1', 'html']` while tracing
 * `x` for `x[1].html`. `'*'` is any element. Empty: the whole value. A longer selection is cut to its
 * outermost keys, which only makes it cover more.
 */
export type Selection = readonly string[];
const MAX_SELECTION = 4;
const WHOLE: Selection = [];

export interface Path {
  sel: Selection;
  step?: TraceStep;
  approx?: string;
  parent?: Path;
  depth: number;
  hops: number;
  file: string;
}

/** Path for reading `key` of the value traced next. */
export const select = (path: Path, ...keys: string[]): Path => ({ ...path, sel: [...keys, ...path.sel].slice(0, MAX_SELECTION) });
/** Path for a value whose structure is unrelated to what was selected so far. */
export const whole = (path: Path): Path => (path.sel.length ? { ...path, sel: WHOLE } : path);
/** Path below the outermost selected key. */
export const inside = (path: Path): Path => ({ ...path, sel: path.sel.slice(1) });
/** Path through an operation that moves elements of a collection around. */
export const anyElement = (path: Path): Path => (path.sel.length ? { ...path, sel: ['*', ...path.sel.slice(1)] } : path);
/** Index selected in a tuple, if exactly one element is. */
export const selectedIndex = (path: Path): number | undefined => (/^\d+$/.test(path.sel[0] ?? '') ? Number(path.sel[0]) : undefined);
