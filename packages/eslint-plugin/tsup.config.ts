import { defineConfig } from 'tsup';

export default defineConfig({
  entry: ['src/index.ts'],
  format: ['esm'],
  dts: true,
  clean: true,
  sourcemap: true,
  target: 'node22',
  // The engine is bundled so that its `typescript` import resolves to the user's peer dependency, the
  // same instance the parser builds programs with. As a regular dependency, @ngbastion/core would bring
  // its own TypeScript, whose SyntaxKind numbers differ from those of an Angular 20/21 project.
  noExternal: [/^@ngbastion\//],
});
