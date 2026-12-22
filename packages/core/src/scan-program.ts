import ts from 'typescript';
import { scanSteps, type ScanOptions, type ScanResult } from './scan.js';

export interface ScanProgramOptions extends Omit<ScanOptions, 'files' | 'program'> {
  program: ts.Program;
}

/**
 * Analyzes a program someone else created (a linter or a language service), synchronously.
 * Runs the same pipeline as `scan`; only program creation differs. Rules that return a
 * promise are reported as `rule-failed`, all built-in rules are synchronous.
 */
export function scanProgram(options: ScanProgramOptions): ScanResult {
  assertCompatibleProgram(options.program);
  const steps = scanSteps(options);
  let step = steps.next();
  while (!step.done) {
    if (Array.isArray(step.value)) step = steps.next(step.value);
    else {
      step.value.catch(() => {}); // Already reported as unsupported; do not crash the host process as well.
      step = steps.throw(new Error('asynchronous rules are not supported when analyzing an existing program'));
    }
  }
  return step.value;
}

/**
 * Nodes are recognized by numeric `SyntaxKind`, and those numbers move between TypeScript releases.
 * With a program from a different release the analysis would silently miss or misread code, so refuse it.
 */
function assertCompatibleProgram(program: ts.Program): void {
  const checker = program.getTypeChecker();
  const sf = program.getSourceFiles()[0];
  // SourceFile is one of the last kinds: an insertion or removal anywhere before it shifts it.
  const compatible = (!sf || sf.kind === ts.SyntaxKind.SourceFile)
    && checker.getStringType().flags === ts.TypeFlags.String
    && checker.getNeverType().flags === ts.TypeFlags.Never;
  if (!compatible) {
    throw new Error(`The program was created by a different TypeScript release than the one NgBastion uses (${ts.version}). Make sure only one version of 'typescript' is installed (see 'npm ls typescript').`);
  }
}
