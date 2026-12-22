import { describe, expect, it } from 'vitest';
import { findings } from './helpers.js';

const MAIN = { 'src/main.ts': 'export {};' };
const TOKEN = ['npm', 'a1B2c3D4'.repeat(5).slice(0, 36)].join('_');

describe('NGB127 registry credential committed in package manager config', () => {
  it('reports literal tokens in .npmrc and .yarnrc.yml, redacted', async () => {
    const res = await findings('NGB127', {
      ...MAIN,
      '.npmrc': `registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=${TOKEN}\n//npm.acme.example/:_password="c3VwZXItc2VjcmV0"\n`,
      '.yarnrc.yml': `npmScopes:\n  acme:\n    npmAuthToken: "${TOKEN}" # ci\n`,
    });
    expect(res.map((f) => [f.location.file, f.location.line])).toEqual([['.npmrc', 2], ['.npmrc', 3], ['.yarnrc.yml', 3]]);
    expect(res.every((f) => f.severity === 'high' && f.confidence === 'high')).toBe(true);
    expect(JSON.stringify(res)).not.toContain(TOKEN);
  });

  it('safe: environment variables, placeholders, comments', async () => {
    expect(await findings('NGB127', {
      ...MAIN,
      '.npmrc': `//registry.npmjs.org/:_authToken=\${NPM_TOKEN}\n//a.example/:_authToken=\${NPM_TOKEN?}\n//b.example/:_authToken=<your-token>\n# //c.example/:_authToken=${TOKEN}\n; _auth=${TOKEN}\n//d.example/:_authToken=\n`,
      '.yarnrc.yml': 'npmAuthToken: "${NPM_TOKEN:-}"\n',
    })).toEqual([]);
  });

  it('false-positive regression: git-ignored files, unrelated keys, other files', async () => {
    expect(await findings('NGB127', { ...MAIN, '.gitignore': 'dist\n.npmrc\n', '.npmrc': `_authToken=${TOKEN}\n` })).toEqual([]);
    expect(await findings('NGB127', { ...MAIN, '.npmrc': 'always-auth=true\n//a.example/:username=ci-robot-account\nemail=dev@acme.example\n', 'notes.txt': `_authToken=${TOKEN}` })).toEqual([]);
  });
});
