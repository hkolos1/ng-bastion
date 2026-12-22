import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { resolveConfigSync } from '@ngbastion/config';
import type { SecurityRule } from '@ngbastion/plugin-api';
import { createInMemoryProgram, scanProgram } from '../src/index.js';
import { ROOT } from './helpers.js';

const rule = (id: string, extra: Pick<SecurityRule, 'analyze'> & Partial<SecurityRule>): SecurityRule => ({
  meta: { id, name: id, category: 'test', defaultSeverity: 'high', docs: { description: '', rationale: '', patterns: [], limitations: [], falsePositives: [], remediation: '', example: { unsafe: '', safe: '' } } },
  ...extra,
});
const program = createInMemoryProgram({ 'a.ts': 'export const f = (x: string) => x; f("a");', 'b.ts': 'import { f } from "./a"; f("b");' }, ROOT);
const run = (rules: SecurityRule[], focusFile?: string) => scanProgram({
  program,
  cwd: ROOT,
  rules,
  config: resolveConfigSync({ extends: [], rules: Object.fromEntries(rules.map((r) => [r.meta.id, 'error'])) }, { cwd: ROOT }),
  ...(focusFile ? { focusFile: path.join(ROOT, focusFile) } : {}),
});

describe('scanProgram', () => {
  it('narrows the index to focusFile, except for wholeProgram rules', () => {
    const analyze: SecurityRule['analyze'] = (ctx) => ctx.index.calls.map((node) => ({ node, message: node.getText(), confidence: 'high', evidenceKind: 'pattern' }));
    const rules = [rule('TEST001', { analyze }), rule('TEST002', { wholeProgram: true, analyze })];
    const found = (focus?: string) => run(rules, focus).findings.map((f) => `${f.ruleId} ${f.message}`).sort();
    expect(found()).toEqual(['TEST001 f("a")', 'TEST001 f("b")', 'TEST002 f("a")', 'TEST002 f("b")']);
    expect(found('b.ts')).toEqual(['TEST001 f("b")', 'TEST002 f("a")', 'TEST002 f("b")']);
  });

  it('reports asynchronous rules as failed and still runs the others', () => {
    const r = run([rule('TEST001', { analyze: async () => [] }), rule('TEST002', { analyze: () => [] })]);
    expect(r.diagnostics.find((d) => d.code === 'rule-failed')?.message).toMatch(/^TEST001 failed: .*asynchronous rules/);
    expect(r.ruleCoverage?.evaluated).toEqual(['TEST002']);
  });

  it('refuses a program built by a TypeScript release with other node kinds', () => {
    const [sf] = program.getSourceFiles();
    const foreign = { ...program, getSourceFiles: () => [{ ...sf!, kind: sf!.kind - 1 }] } as unknown as typeof program;
    expect(() => scanProgram({ program: foreign, cwd: ROOT, rules: [], config: resolveConfigSync({}, { cwd: ROOT }) })).toThrow(/different TypeScript release/);
  });
});
