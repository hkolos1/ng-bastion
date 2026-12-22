import path from 'node:path';
import { defineRule, type AnalysisContext, type RuleFinding } from '@ngbastion/plugin-api';
import { relative } from '../shared/common.js';
import { textLocation } from '../shared/files.js';
import { isPlaceholder, redact } from '../shared/secrets.js';
import { configFiles, rcEntries } from '../shared/workflows.js';

/** npm / yarn 1 (`//host/:_authToken`, `_auth`, `_password`) and yarn 2+ (`npmAuthToken`, `npmAuthIdent`). */
const CREDENTIAL = /(^|:)(_authToken|_auth|_password)$|^(npmAuthToken|npmAuthIdent)$/;

/** Environment references are resolved at install time; placeholders and templates carry no secret. */
function literalSecret(value: string): boolean {
  return value.length >= 8 && !/\$\{[^}]+\}|^\$\w+$|^%\w+%$|\{\{.*\}\}/.test(value) && !isPlaceholder(value);
}

/** The file is listed by name in the `.gitignore` next to it or in the workspace root, so it is local only. */
function gitIgnored(ctx: AnalysisContext, file: string): boolean {
  const name = path.basename(file);
  return [path.dirname(file), ctx.project.workspaceRoot].some((dir) => (ctx.readFile(path.join(dir, '.gitignore')) ?? '').split(/\r?\n/).some((l) => [name, `/${name}`, `**/${name}`].includes(l.trim())
    && (l.trim() !== `/${name}` || path.dirname(file) === dir)));
}

export const ngb127 = defineRule({
  meta: {
    id: 'NGB127',
    name: 'Registry credential committed in package manager config',
    category: 'supply-chain',
    defaultSeverity: 'high',
    cwe: ['CWE-798', 'CWE-312'],
    docs: {
      description:
        'Reads `.npmrc`, `.yarnrc` and `.yarnrc.yml` in the project and workspace and reports registry credentials written as literal values: `_authToken`, `_auth`, `_password`, `npmAuthToken` and `npmAuthIdent`. References to environment variables (`${NPM_TOKEN}`) and placeholders are safe. Values are always redacted.',
      rationale:
        'Everyone who can read the repository, its forks, its history or a CI cache can use the token. A token with publish rights allows an attacker to release a malicious version of your packages, which then runs on developer machines and in CI. A read token exposes private packages.',
      patterns: [
        '`//registry.example.com/:_authToken=<literal>`, `_authToken=…`, `_auth=…`, `//host/:_password=…` in `.npmrc` (npm and pnpm) and `.yarnrc`',
        '`npmAuthToken: <literal>` and `npmAuthIdent: <literal>` at any level of `.yarnrc.yml` (`npmRegistries`, `npmScopes`)',
        'Safe: values containing `${NAME}`, `${NAME?}` or `${NAME:-}`, placeholders such as `<token>`, and commented lines',
        'Files listed by name in the `.gitignore` of their own folder or the workspace root are skipped',
      ],
      limitations: [
        'Only the current files are read, not the Git history: a token removed in a later commit is still exposed and must be revoked.',
        'User-level configuration (`~/.npmrc`), inline client certificates and configuration of other package managers are not checked.',
        '`.gitignore` glob patterns are not evaluated.',
      ],
      falsePositives: [
        'Credentials of a local test registry (for example Verdaccio) that grant no access to anything else.',
      ],
      remediation:
        'Revoke the token, then reference an environment variable: `//registry.npmjs.org/:_authToken=${NPM_TOKEN}`. Provide it from the secret store of the CI system. For publishing, prefer trusted publishing (OIDC), which needs no stored token.',
      example: {
        unsafe: `//registry.npmjs.org/:_authToken=npm_…`,
        safe: '//registry.npmjs.org/:_authToken=${NPM_TOKEN}',
      },
      references: [
        { title: 'npm Docs — Using private packages in a CI/CD workflow', url: 'https://docs.npmjs.com/using-private-packages-in-a-ci-cd-workflow' },
        { title: 'npm Docs — .npmrc auth settings', url: 'https://docs.npmjs.com/cli/v11/configuring-npm/npmrc' },
        { title: 'Yarn — npmAuthToken', url: 'https://yarnpkg.com/configuration/yarnrc' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    for (const file of ['**/.npmrc', '**/.yarnrc', '**/.yarnrc.yml'].flatMap((g) => configFiles(ctx, g))) {
      const text = ctx.readFile(file);
      if (!text) continue;
      for (const e of rcEntries(text)) {
        if (!CREDENTIAL.test(e.key)) continue;
        const value = e.value.replace(/\s+[#;].*$/, '').replace(/^(["'])(.*)\1$/, '$2');
        if (!literalSecret(value) || gitIgnored(ctx, file)) continue;
        findings.push({
          location: textLocation(file, text, e.index, e.length),
          message: `${relative(ctx, file)} contains a registry credential (${e.key.replace(/^.*:/, '')}: ${redact(value)}); everyone with access to the repository can use it.`,
          confidence: 'high',
          evidenceKind: 'pattern',
          evidence: [`setting: ${e.key}`, 'value redacted in this report'],
          redactSnippet: true,
        });
      }
    }
    return findings;
  },
});
