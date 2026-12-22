import { createRequire } from 'node:module';
import { resolveConfigSync } from '@ngbastion/config';
import { builtinRules, docsUrl } from '@ngbastion/rules';
import type { SecurityRule } from '@ngbastion/plugin-api';
import type { Linter, Rule } from 'eslint';
import type * as ts from 'typescript';
import { analyze } from './analyze.js';

const NAMESPACE = '@ngbastion';
const { name, version } = createRequire(import.meta.url)('../package.json') as { name: string; version: string };

function toEslintRule({ meta }: SecurityRule): Rule.RuleModule {
  return {
    meta: {
      type: 'problem',
      docs: { description: meta.name, url: docsUrl(meta.id) },
      schema: [],
    },
    create(context) {
      const program = (context.sourceCode.parserServices as { program?: ts.Program | null } | undefined)?.program;
      if (!program) {
        throw new Error(`${NAMESPACE} rules need type information, which is not available for ${context.filename}. Use the typescript-eslint parser with 'parserOptions.projectService: true', and enable the rules only for TypeScript files. See https://ngbastion.web.app/docs/eslint`);
      }
      return {
        Program() {
          for (const { location: l, message } of analyze(program, context.settings.ngbastion ?? {}, context.cwd, context.filename).reports(meta.id, context.filename)) {
            context.report({ message, loc: { start: { line: l.line, column: l.column - 1 }, end: { line: l.endLine, column: l.endColumn - 1 } } });
          }
        },
      };
    },
  };
}

type Preset = 'recommended' | 'strict';

const plugin = {
  meta: { name, version, namespace: NAMESPACE },
  rules: Object.fromEntries(builtinRules.map((rule) => [rule.meta.id.toLowerCase(), toEslintRule(rule)])) as Record<string, Rule.RuleModule>,
  configs: {} as Record<Preset, Linter.Config>,
};

/** An ESLint config with the rule levels, confidence threshold and exclusions of a NgBastion preset. */
function fromPreset(preset: Preset): Linter.Config {
  const { rules } = resolveConfigSync({ extends: [preset] }, { cwd: '.' });
  return {
    name: `${NAMESPACE}/${preset}`,
    files: ['**/*.ts'],
    plugins: { [NAMESPACE]: plugin },
    settings: { ngbastion: { extends: [preset] } },
    rules: Object.fromEntries(builtinRules.map(({ meta }) => [`${NAMESPACE}/${meta.id.toLowerCase()}`, rules[meta.id]?.level ?? 'off'])),
  };
}

// Assigned afterwards: the configs must reference this very object, ESLint rejects two objects for one namespace.
Object.assign(plugin.configs, { recommended: fromPreset('recommended'), strict: fromPreset('strict') });

export default plugin;
// `require('@ngbastion/eslint-plugin')` returns the plugin itself in CommonJS configs.
export { plugin as 'module.exports' };
