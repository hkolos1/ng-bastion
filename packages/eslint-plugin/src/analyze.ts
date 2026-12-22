import { existsSync } from 'node:fs';
import path from 'node:path';
import { ConfigError, resolveConfigSync, validateConfig, type NgBastionConfig } from '@ngbastion/config';
import { scanProgram, type Finding, type RelativeLocation } from '@ngbastion/core';
import { builtinRules } from '@ngbastion/rules';
import type * as ts from 'typescript';

export interface Report {
  location: RelativeLocation;
  message: string;
}

export interface Analysis {
  /** Reports of one rule in one file (absolute path). */
  reports(ruleId: string, file: string): readonly Report[];
}

interface CacheEntry {
  /** Set when only one file was analyzed. */
  focusFile?: string;
  analysis: Analysis;
}

const cache = new WeakMap<ts.Program, Map<string, CacheEntry>>();
/** Projects (tsconfig and settings) that already had a complete analysis in this process. */
const analyzedProjects = new Set<string>();

/**
 * The analysis of a program, shared by all rules on all its files.
 *
 * A lint run keeps one program per project, so it pays for one complete analysis. An editor gets a new
 * program after every edit and lints one file with it: from the second program of a project on, the
 * first file is analyzed alone (its sinks, traced through the whole program). When a second file of
 * the same program is linted, the complete analysis runs after all, so N files never cost N analyses.
 */
export function analyze(program: ts.Program, settings: unknown, cwd: string, file: string): Analysis {
  let perProgram = cache.get(program);
  if (!perProgram) cache.set(program, (perProgram = new Map()));
  const key = JSON.stringify([cwd, settings]);
  const hit = perProgram.get(key);
  if (hit && (!hit.focusFile || hit.focusFile === file)) return hit.analysis;

  const project = JSON.stringify([program.getCompilerOptions().configFilePath ?? program.getRootFileNames(), key]);
  const focusFile = !hit && analyzedProjects.has(project) ? file : undefined;
  const analysis = run(program, settings, cwd, focusFile);
  perProgram.set(key, { analysis, ...(focusFile ? { focusFile } : {}) });
  if (!focusFile) analyzedProjects.add(project);
  return analysis;
}

function run(program: ts.Program, settings: unknown, cwd: string, focusFile: string | undefined): Analysis {
  const errors = validateConfig(settings);
  if (errors.length) throw new ConfigError(`invalid settings.ngbastion\n  ${errors.join('\n  ')}`);
  const root = workspaceRoot(program, cwd);
  const config = resolveConfigSync(settings as NgBastionConfig, { cwd: root });
  const { findings, diagnostics, externalTemplates } = scanProgram({ program, cwd: root, config, rules: builtinRules, ...(focusFile ? { focusFile } : {}) });

  const failed = new Map<string, string>();
  for (const d of diagnostics) {
    const id = d.code === 'rule-failed' && /^\S+/.exec(d.message)?.[0];
    if (id) failed.set(id, d.message.split('\n')[0]!);
  }
  const reports = new Map<string, Report[]>();
  const add = (ruleId: string, report: Report) => {
    const k = `${ruleId}\0${path.resolve(root, report.location.file)}`;
    reports.set(k, [...(reports.get(k) ?? []), report]);
  };
  for (const f of findings) {
    const components = externalTemplates?.get(f.location.file);
    if (!components) add(f.ruleId, { location: f.location, message: describe(f) });
    // ESLint cannot report on the .html file from here, so point at the component that uses it.
    for (const location of components ?? []) {
      add(f.ruleId, { location, message: `${describe(f)} Found in ${f.location.file}:${f.location.line}:${f.location.column}.` });
    }
  }
  return {
    reports: (ruleId, file) => {
      const failure = failed.get(ruleId);
      return failure
        ? [{ location: { file, line: 1, column: 1, endLine: 1, endColumn: 1 }, message: `NgBastion could not run this rule: ${failure}` }]
        : reports.get(`${ruleId}\0${path.resolve(file)}`) ?? [];
    },
  };
}

const describe = (f: Finding) => `${f.message} (${f.severity} severity, ${f.confidence} confidence)`;

/** The directory the CLI would scan: the closest one with an angular.json between the tsconfig and `cwd`, else `cwd`. */
function workspaceRoot(program: ts.Program, cwd: string): string {
  const { configFilePath } = program.getCompilerOptions();
  for (let dir = path.dirname(path.resolve(cwd, String(configFilePath ?? 'tsconfig.json'))); dir.startsWith(cwd + path.sep); dir = path.dirname(dir)) {
    if (existsSync(path.join(dir, 'angular.json'))) return dir;
  }
  return cwd;
}
