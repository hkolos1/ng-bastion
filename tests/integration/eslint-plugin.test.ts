import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ESLint, type Linter } from 'eslint';
import tseslint from 'typescript-eslint';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { loadConfig, resolveConfigSync } from '@ngbastion/config';
import { createProjectProgram, discoverWorkspace, scan, scanProgram, type Finding } from '@ngbastion/core';
import type * as Core from '@ngbastion/core';
import plugin from '@ngbastion/eslint-plugin';
import { builtinRules } from '@ngbastion/rules';

vi.mock('@ngbastion/core', async (original) => {
  const core = await original<typeof Core>();
  return { ...core, scanProgram: vi.fn(core.scanProgram) };
});
const scans = vi.mocked(scanProgram);
beforeEach(() => { scans.mockClear(); });
afterEach(() => { vi.unstubAllEnvs(); });

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const example = (name: string) => path.join(repo, 'examples', name);
const installed = (name: string) => existsSync(path.join(example(name), 'node_modules/@angular/core'));

const temporary: string[] = [];
afterAll(() => temporary.forEach((dir) => rmSync(dir, { recursive: true, force: true })));

/** Writes a workspace to disk; typescript-eslint's project service needs real files. */
function workspace(files: Record<string, string>): string {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), 'ngbastion-eslint-')));
  temporary.push(dir);
  const all = { 'tsconfig.json': JSON.stringify({ compilerOptions: { target: 'ES2022', module: 'preserve', strict: true, types: [] }, include: ['src'] }), ...files };
  for (const [name, text] of Object.entries(all)) {
    mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    writeFileSync(path.join(dir, name), text);
  }
  return dir;
}

function eslint(cwd: string, ...extra: Linter.Config[]): ESLint {
  return new ESLint({
    cwd,
    overrideConfigFile: true,
    overrideConfig: [
      { files: ['**/*.ts'], languageOptions: { parser: tseslint.parser as Linter.Parser, parserOptions: { projectService: true, tsconfigRootDir: cwd } } },
      plugin.configs.recommended,
      ...extra,
    ],
  });
}

const flatten = (cwd: string, results: ESLint.LintResult[]) => results.flatMap((r) => r.messages.map((m) => ({ ...m, file: path.relative(cwd, r.filePath).split(path.sep).join('/') })));
const key = (ruleId: string, file: string, line: number, column: number) => `${ruleId} ${file}:${line}:${column}`;

const SOURCE = `import { inject, Injectable } from '@angular/core';
import { ActivatedRoute } from '@angular/router';
@Injectable({ providedIn: 'root' })
export class Query {
  private route = inject(ActivatedRoute);
  message() { return this.route.snapshot.queryParams['msg']; }
}
`;
const SINK = `import { ElementRef, inject } from '@angular/core';
import { Query } from './query';
export class Banner {
  private host = inject(ElementRef);
  private query = inject(Query);
  show() {
    this.host.nativeElement.innerHTML = this.query.message();
  }
}
`;

describe('ESLint plugin', () => {
  it('reports a cross-file flow with one scan for all rules and files', async () => {
    const cwd = workspace({ 'src/query.ts': SOURCE, 'src/banner.ts': SINK });
    const messages = flatten(cwd, await eslint(cwd).lintFiles(['src']));
    expect(messages).toEqual([expect.objectContaining({ ruleId: '@ngbastion/ngb003', file: 'src/banner.ts', line: 7, column: 5, severity: 2 })]);
    expect(messages[0]!.message).toMatch(/query parameter.*\(high severity, \w+ confidence\)$/);
    expect(scans).toHaveBeenCalledTimes(1);
  });

  it('honours justified inline suppressions, eslint-disable, exclusions and minConfidence', async () => {
    const sink = '    this.host.nativeElement.innerHTML';
    const cwd = workspace({
      'src/query.ts': SOURCE,
      'src/justified.ts': SINK.replace(sink, `    // ngbastion-ignore-next-line NGB003 -- reviewed\n${sink}`),
      'src/unjustified.ts': SINK.replace(sink, `    // ngbastion-ignore-next-line NGB003\n${sink}`),
      'src/disabled.ts': SINK.replace(sink, `    // eslint-disable-next-line @ngbastion/ngb003\n${sink}`),
      'src/banner.spec.ts': SINK,
      'src/unknown.ts': 'export function show(el: HTMLElement, html: string) { el.innerHTML = html; }\n',
    });
    const files = async (...extra: Linter.Config[]) => flatten(cwd, await eslint(cwd, ...extra).lintFiles(['src'])).map((m) => m.file).sort();
    expect(await files()).toEqual(['src/unjustified.ts']);
    expect(await files({ settings: { ngbastion: { minConfidence: 'low' } } })).toEqual(['src/unjustified.ts', 'src/unknown.ts']);
    expect(await files({ settings: { ngbastion: { exclude: ['src/unj*.ts'] } } })).toEqual([]);
    await expect(files({ settings: { ngbastion: { minConfidence: 'maximum' } } })).rejects.toThrow(/invalid settings\.ngbastion\s+minConfidence/);
  });

  it('reports findings of an external template at the component', async () => {
    const cwd = workspace({
      'src/embed.component.ts': `import { Component } from '@angular/core';\n@Component({ selector: 'app-embed', templateUrl: './embed.component.html' })\nexport class EmbedComponent {}\n`,
      'src/embed.component.html': '<p>x</p>\n<iframe src="https://example.com" sandbox="allow-scripts allow-same-origin"></iframe>\n',
    });
    const [message, ...rest] = flatten(cwd, await eslint(cwd).lintFiles(['src']));
    expect(rest).toEqual([]);
    expect(message).toMatchObject({ ruleId: '@ngbastion/ngb010', file: 'src/embed.component.ts', line: 3, column: 14 });
    expect(message!.message).toMatch(/Found in src\/embed\.component\.html:2:\d+\.$/);
  });

  it('analyzes only the edited file when an editor re-creates the program', async () => {
    // With CI=true typescript-eslint assumes a single run and keeps the first program; an editor does not.
    vi.stubEnv('TSESTREE_SINGLE_RUN', 'false');
    const cwd = workspace({ 'src/query.ts': SOURCE, 'src/banner.ts': SINK });
    const linter = eslint(cwd);
    const banner = path.join(cwd, 'src/banner.ts');
    const lint = async (text: string, filePath: string) => flatten(cwd, await linter.lintText(text, { filePath })).map((m) => `${m.ruleId}:${m.line}`);
    const focus = () => scans.mock.calls.map(([o]) => o.focusFile && path.basename(o.focusFile));

    expect(await lint(SINK, banner)).toEqual(['@ngbastion/ngb003:7']);
    expect(await lint(`\n${SINK}`, banner)).toEqual(['@ngbastion/ngb003:8']);
    expect(focus()).toEqual([undefined, 'banner.ts']);
    // A second file on the same program: complete analysis, reused by every further file.
    expect(await lint(SOURCE, path.join(cwd, 'src/query.ts'))).toEqual([]);
    expect(await lint(`\n${SINK}`, banner)).toEqual(['@ngbastion/ngb003:8']);
    expect(focus()).toEqual([undefined, 'banner.ts', undefined]);
  });

  describe.each(['angular-22', 'vulnerable-showcase'])('%s', (name) => {
    const cwd = example(name);

    it.runIf(installed(name))('reports what the CLI reports for TypeScript files and component templates', async () => {
      const { config } = await loadConfig({ cwd });
      const cli = (await scan({ cwd, config, rules: builtinRules })).findings;
      const messages = flatten(cwd, await eslint(cwd).lintFiles(['src/**/*.ts']));
      expect(scans).toHaveBeenCalledTimes(1);

      const { externalTemplates } = scans.mock.results[0]!.value as ReturnType<typeof scanProgram>;
      const expected = cli.flatMap((f) => {
        // Only files that were linted: `tools/**/capacitor.config.ts` is outside the glob.
        const at = /^src\/.*\.ts$/.test(f.location.file) ? [f.location] : externalTemplates!.get(f.location.file) ?? [];
        return at.map((l) => key(`@ngbastion/${f.ruleId.toLowerCase()}`, l.file, l.line, l.column));
      });
      expect(expected.length).toBeGreaterThan(5);
      expect(messages.map((m) => key(m.ruleId!, m.file, m.line, m.column)).sort()).toEqual(expected.sort());
    });

    // Fails for a rule that derives project-wide facts from `index` without declaring `wholeProgram`.
    it.runIf(installed(name))('finds the same in single-file mode as in a complete analysis', () => {
      const config = resolveConfigSync({ extends: ['strict'] }, { cwd });
      const program = createProjectProgram(discoverWorkspace(cwd).projects[0]!, []);
      const full = scanProgram({ program, cwd, config, rules: builtinRules });
      const id = (f: Finding) => `${key(f.ruleId, f.location.file, f.location.line, f.location.column)} ${f.confidence} ${f.message}`;
      for (const sf of program.getSourceFiles()) {
        const file = path.relative(cwd, sf.fileName).split(path.sep).join('/');
        if (sf.isDeclarationFile || file.startsWith('..') || file.includes('node_modules')) continue;
        const inFile = (f: Finding) => f.location.file === file || full.externalTemplates!.get(f.location.file)?.some((l) => l.file === file);
        const focused = scanProgram({ program, cwd, config, rules: builtinRules, focusFile: sf.fileName });
        expect(focused.findings.filter(inFile).map(id).sort(), file).toEqual(full.findings.filter(inFile).map(id).sort());
      }
    });
  });
});
