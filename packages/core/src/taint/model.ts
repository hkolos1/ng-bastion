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

export interface Path {
  step?: TraceStep;
  approx?: string;
  parent?: Path;
  depth: number;
  hops: number;
  file: string;
}
