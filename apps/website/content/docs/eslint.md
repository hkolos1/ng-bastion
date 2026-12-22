---
title: ESLint and editors
description: Show NgBastion findings in VS Code, WebStorm and ESLint runs with @ngbastion/eslint-plugin.
---

`@ngbastion/eslint-plugin` runs the NgBastion rules inside ESLint. Findings appear in any editor that supports ESLint, next to your other lint messages. It uses the same engine as the CLI and follows data across files.

## Setup

You need ESLint 9 or 10 with a flat config, typescript-eslint 8 and TypeScript 5.8 to 6.0.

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
  ngbastion.configs.recommended,
];
```

The rules need type information, so `projectService: true` (or `project`) is required. If your config already has it, add only the import and the last entry. In a CommonJS config, use `const ngbastion = require('@ngbastion/eslint-plugin')`.

| Config | Rules | Confidence shown |
|---|---|---|
| `configs.recommended` | Levels of the `recommended` preset: errors, with context-dependent rules as warnings | medium and high |
| `configs.strict` | Every rule is an error | all |

Both configs are built from the [NgBastion presets](/docs/configuration/), so new rules arrive with an update of the package.

## Rules and settings

Each NgBastion rule is an ESLint rule named `@ngbastion/ngb001`, `@ngbastion/ngb002` and so on. ESLint controls whether it is off, a warning or an error:

```js
export default [
  // ...
  ngbastion.configs.recommended,
  {
    files: ['**/*.ts'],
    settings: { ngbastion: { minConfidence: 'high' } },
    rules: { '@ngbastion/ngb016': 'off' },
  },
];
```

Every message ends with the NgBastion severity and confidence. The rules share one analysis, so its options are in `settings.ngbastion`. It accepts the [NgBastion configuration](/docs/configuration/) object, including `minConfidence`, `exclude`, `limits`, `trustedSanitizers`, `exceptions` and rule `options`. To share the settings of your CLI configuration, import the JSON file:

```js
import config from './ngbastion.config.json' with { type: 'json' };
// ...
{ settings: { ngbastion: config } }
```

`ngbastion.config.*` is not loaded automatically. `extends` accepts only the built-in presets, and `plugins` is ignored: custom rules run in the CLI only. A rule set to `off` in `settings.ngbastion.rules` stays off.

## Suppressing a finding

[Inline NgBastion comments](/docs/configuration/#inline-suppressions) work as in the CLI and need a justification. Prefer them to `eslint-disable`, which the CLI does not read.

```ts
// ngbastion-ignore-next-line NGB003 -- renders a constant template from the CMS build step
el.innerHTML = trustedFragment;
```

## VS Code

Install the [ESLint extension](https://marketplace.visualstudio.com/items?itemName=dbaeumer.vscode-eslint). Findings appear in the editor and in the Problems view. If the Angular workspace is in a subfolder, let the extension find it:

```json
{ "eslint.workingDirectories": [{ "mode": "auto" }] }
```

In a large project, `"eslint.run": "onSave"` lints when you save instead of while you type.

## WebStorm

Open **Settings | Languages & Frameworks | JavaScript | Code Quality Tools | ESLint** and select **Automatic ESLint configuration**. The default **Run for files** pattern includes TypeScript files.

## What ESLint cannot show

:::caution[Keep the CLI in CI]
The plugin gives early feedback. `npx ngbastion scan` remains the complete check, with gates, baselines and reports.
:::

- **Other file types.** ESLint reports on the TypeScript file it is linting. Findings in `angular.json`, `package.json`, `index.html`, hosting configuration, service worker configuration and CI workflows appear only in the CLI.
- **External templates.** A finding in a `templateUrl` file is reported at the component class, and the message names the template position. After editing only the HTML file, the finding can stay outdated until you edit a TypeScript file.
- **Other open files.** Editors lint the file you edit. If your change creates a flow that ends in another file, that file shows it when it is linted again.
- **Files outside the tsconfig.** Only files in the TypeScript program are analyzed.
- **Analysis limits.** The CLI prints a warning when a trace stops at a limit. ESLint has no place for such a message, so the plugin does not show it.

## Performance

One lint run analyzes each TypeScript program once, however many rules and files there are. ESLint with `--concurrency` repeats this in every worker.

An editor creates a new program after every edit. The first lint of a project analyzes everything. After an edit, NgBastion looks for sinks only in the open file and still traces their data through the whole program. The type checker starts cold each time, so the cost grows with the project.

Time added to linting, measured on a laptop:

| Project | TypeScript files | Complete lint run | Each edit |
|---|---|---|---|
| Vulnerable showcase | 35 | about 0.2 s | about 0.05 s |
| ngbastion.web.app | 62 | about 0.4 s | about 0.1 s |
| Synthetic: showcase × 10 | 350 | not measured | about 0.2 s |
| Synthetic: showcase × 40 | 1,400 | not measured | about 0.6 s |

If editing feels slow, lint on save.

## TypeScript versions

The plugin uses the `typescript` package of your project, the same one that typescript-eslint uses. If two releases are installed and the parser uses the other one, the plugin stops with an error instead of giving wrong results. Run `npm ls typescript` and keep one version.
