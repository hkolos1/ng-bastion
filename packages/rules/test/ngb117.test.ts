import { describe, expect, it } from 'vitest';
import { findings, one } from './helpers.js';

const NGRX = `import { isDevMode } from '@angular/core';\nimport { provideStoreDevtools, StoreDevtoolsModule } from '@ngrx/store-devtools';\n`;
const NGXS = `import { withNgxsReduxDevtoolsPlugin, NgxsReduxDevtoolsPluginModule } from '@ngxs/devtools-plugin';\n`;

describe('NGB117 state devtools in production', () => {
  it('reports ungated NgRx devtools', async () => {
    const res = await one('NGB117', `${NGRX}export const p = [provideStoreDevtools(), provideStoreDevtools({ maxAge: 25 }), StoreDevtoolsModule.instrument({ logOnly: false })];`);
    expect(res).toHaveLength(3);
    expect(res[0]).toMatchObject({ severity: 'low', confidence: 'medium' });
  });

  it('reports ungated NGXS devtools and a production-only condition', async () => {
    const res = await one('NGB117', `${NGXS}import { environment } from './env';
export const p = [withNgxsReduxDevtoolsPlugin(), NgxsReduxDevtoolsPluginModule.forRoot({ disabled: false })];
export const q = environment.production ? withNgxsReduxDevtoolsPlugin() : [];`);
    expect(res).toHaveLength(3);
  });

  it('safe: documented gates', async () => {
    expect(await one('NGB117', `${NGRX}${NGXS}import { environment } from './env';
export const p = [
  provideStoreDevtools({ maxAge: 25, logOnly: !isDevMode() }),
  StoreDevtoolsModule.instrument({ logOnly: environment.production }),
  isDevMode() ? provideStoreDevtools() : [],
  environment.production ? [] : provideStoreDevtools(),
  !environment.production && StoreDevtoolsModule.instrument(),
  withNgxsReduxDevtoolsPlugin({ disabled: environment.production }),
];`)).toEqual([]);
  });

  it('safe: development environment file (NgRx "exclude" recipe)', async () => {
    const env = (production: boolean) => ({ 'src/environments/environment.ts': `${NGRX}export const environment = { production: ${production}, providers: [provideStoreDevtools({ maxAge: 25 })] };` });
    expect(await findings('NGB117', env(false))).toEqual([]);
    expect(await findings('NGB117', env(true))).toHaveLength(1);
  });

  it('safe: file replaced by the production fileReplacements in angular.json', async () => {
    const files = (configuration: string) => ({
      'angular.json': JSON.stringify({ version: 1, projects: { app: { root: '', sourceRoot: 'src', architect: { build: { options: { tsConfig: 'tsconfig.json' }, configurations: { [configuration]: { fileReplacements: [{ replace: 'src/tooling.ts', with: 'src/tooling.x.ts' }] } } } } } } }),
      'tsconfig.json': JSON.stringify({ include: ['src/**/*.ts'] }),
      'src/tooling.ts': `${NGRX}export const tooling = [provideStoreDevtools()];`,
    });
    expect(await findings('NGB117', files('production'))).toEqual([]);
    expect(await findings('NGB117', files('development'))).toHaveLength(1);
  });

  it('false-positive regression: look-alike function and options that are not visible', async () => {
    expect(await one('NGB117', `${NGRX}declare const options: { logOnly: boolean };
export const a = provideStoreDevtools(options);
const StoreDevtools = { instrument: () => 1 };
StoreDevtools.instrument();`)).toEqual([]);
    expect(await one('NGB117', `const provideStoreDevtools = () => 1;\nprovideStoreDevtools();`)).toEqual([]);
  });
});
