# @ngbastion/eslint-plugin

[NgBastion](https://www.npmjs.com/package/ngbastion) security findings in ESLint, and so in VS Code, WebStorm and every other editor with ESLint support. The rules are Angular-aware and follow data across files.

```sh
npm install --save-dev @ngbastion/eslint-plugin eslint typescript typescript-eslint
```

```js
// eslint.config.mjs
import tseslint from 'typescript-eslint';
import ngbastion from '@ngbastion/eslint-plugin';

export default [
  {
    files: ['**/*.ts'],
    languageOptions: {
      parser: tseslint.parser,
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
  },
  ngbastion.configs.recommended, // or ngbastion.configs.strict
];
```

Requires ESLint 9 or 10 (flat config), typescript-eslint 8 with type information, and TypeScript 5.8 to 6.0.

The plugin reports on TypeScript files, including inline templates; findings in an external template appear at its component. Findings in JSON, YAML, `index.html` and CI workflows need the CLI: `npx ngbastion scan`. Keep the CLI in CI.

Options, editor setup, performance and limitations: https://ngbastion.web.app/docs/eslint
