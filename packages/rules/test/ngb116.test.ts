import { describe, expect, it } from 'vitest';
import { findings, one } from './helpers.js';

const NGRX = `import { localStorageSync } from 'ngrx-store-localstorage';\n`;
const NGXS = `import { NgxsStoragePluginModule, SESSION_STORAGE_ENGINE, StorageOption, withNgxsStoragePlugin, withStorageFeature } from '@ngxs/storage-plugin';
import { State } from '@ngxs/store';\n`;

describe('NGB116 sensitive persisted state', () => {
  it('reports nested credential keys of localStorageSync', async () => {
    const res = await one('NGB116', `${NGRX}export const r = (reducer: any) => localStorageSync({ keys: [{ auth: ['accessToken', 'displayName'] }, { checkout: { filter: ['cardNumber'] } }, 'settings'], rehydrate: true })(reducer);`);
    expect(res).toHaveLength(2);
    expect(res.every((f) => f.severity === 'high' && f.confidence === 'high')).toBe(true);
  });

  it('inspects the slice type across files; sessionStorage is medium', async () => {
    const res = await findings('NGB116', {
      'src/auth.state.ts': `export interface AuthState { user: string; refreshToken: string }`,
      'src/reducers.ts': `${NGRX}const keys = ['auth'];\nexport const r = localStorageSync({ keys, storage: sessionStorage });`,
    });
    expect(res).toHaveLength(1);
    expect(res[0]).toMatchObject({ severity: 'medium', confidence: 'medium' });
  });

  it('reports an auth slice of unknown shape with low confidence', async () => {
    const res = await one('NGB116', `${NGRX}export const r = localStorageSync({ keys: ['auth', 'cart'] });`);
    expect(res).toHaveLength(1);
    expect(res[0]!.confidence).toBe('low');
  });

  it('reports NGXS keys: dotted path, state class, engine entry and *', async () => {
    const res = await one('NGB116', `${NGXS}interface AuthModel { accessToken: string }
@State<AuthModel>({ name: 'auth' }) export class AuthState {}
export const a = withNgxsStoragePlugin({ keys: ['auth.accessToken'] });
export const b = NgxsStoragePluginModule.forRoot({ keys: [{ key: AuthState, engine: SESSION_STORAGE_ENGINE }] });
export const c = withNgxsStoragePlugin({ keys: '*' });
export const d = withStorageFeature([AuthState]);
export const e = withNgxsStoragePlugin({ keys: ['auth'], storage: StorageOption.SessionStorage });`);
    expect(res.map((f) => `${f.severity}/${f.confidence}`).sort()).toEqual(['high/high', 'high/medium', 'high/medium', 'medium/medium', 'medium/medium']);
  });

  it('lowers the confidence for encrypted slices', async () => {
    const res = await one('NGB116', `${NGRX}export const r = localStorageSync({ keys: [{ auth: { filter: ['accessToken'], encrypt: (s: string) => s, decrypt: (s: string) => s } }] });`);
    expect(res[0]!.confidence).toBe('medium');
  });

  it('safe: non-sensitive keys, and auth slices whose type holds no credential', async () => {
    expect(await one('NGB116', `${NGRX}${NGXS}interface AuthState { displayName: string; tokenExpiry: number }
@State<{ theme: string }>({ name: 'ui' }) export class UiState {}
export const r = localStorageSync({ keys: ['auth', 'cart', { auth: ['displayName', 'tokenExpiry'] }] });
export const s = withNgxsStoragePlugin({ keys: '*' });`)).toEqual([]);
  });

  it('false-positive regression: custom serializer and look-alike function', async () => {
    expect(await one('NGB116', `${NGRX}export const r = localStorageSync({ keys: [{ auth: { serialize: (s: any) => s.name } }] });
const other = { localStorageSync: (o: unknown) => o };
other.localStorageSync({ keys: [{ auth: ['accessToken'] }] });`)).toEqual([]);
  });
});
