import { Linter } from 'eslint';
import { describe, expect, it } from 'vitest';
import { resolveConfig } from '@ngbastion/config';
import plugin from '@ngbastion/eslint-plugin';
import { builtinRules, docsUrl } from '@ngbastion/rules';

describe('@ngbastion/eslint-plugin', () => {
  it('exposes one ESLint rule per built-in rule, with its documentation URL', () => {
    expect(Object.keys(plugin.rules)).toEqual(builtinRules.map((r) => r.meta.id.toLowerCase()));
    expect(plugin.rules.ngb001!.meta?.docs?.url).toBe(docsUrl('NGB001'));
  });

  it.each(['recommended', 'strict'] as const)('derives the %s config from the preset', async (preset) => {
    const { rules } = await resolveConfig({ extends: [preset] }, { cwd: '/' });
    const config = plugin.configs[preset];
    expect(config.rules).toEqual(Object.fromEntries(builtinRules.map(({ meta }) => [`@ngbastion/${meta.id.toLowerCase()}`, rules[meta.id]!.level])));
    // ESLint refuses two different objects for one namespace, e.g. when a user registers the plugin as well.
    expect(config.plugins?.['@ngbastion']).toBe(plugin);
  });

  it('explains what to configure when type information is missing', () => {
    const lint = () => new Linter().verify('const a = 1;', [{ ...plugin.configs.recommended, files: ['**/*.js'] }], 'a.js');
    expect(lint).toThrow(/need type information.*projectService/s);
  });
});
