import { describe, expect, it } from 'vitest';
import { findings, one } from './helpers.js';

describe('NGB139 credentials in unencrypted mobile storage', () => {
  it('reports Capacitor Preferences', async () => {
    const res = await one('NGB139', `import { Preferences } from '@capacitor/preferences';
const KEY = 'refresh_token';
export async function save(session: { refreshToken: string }) { await Preferences.set({ key: KEY, value: session.refreshToken }); }`);
    expect(res).toHaveLength(1);
    expect(res[0]).toMatchObject({ severity: 'medium', confidence: 'high', evidenceKind: 'pattern' });
    expect(res[0]!.message).toMatch(/Capacitor Preferences under 'refresh_token'/);
  });

  it('reports Ionic Storage and Cordova NativeStorage', async () => {
    const res = await one('NGB139', `import { Storage } from '@ionic/storage-angular';
import { NativeStorage as Native } from '@awesome-cordova-plugins/native-storage/ngx';
declare const NativeStorage: any;
export class A {
  private _storage: Storage | null = null;
  constructor(private storage: Storage, private native: Native) {}
  save(password: string, r: { token: string }) {
    this._storage?.set('jwt', r.token);
    this.storage.set('password', password);
    this.native.setItem('session', { accessToken: r.token });
    NativeStorage.setItem('access_token', r.token, () => {}, () => {});
  }
}`);
    expect(res.map((f) => f.location.line)).toEqual([8, 9, 10, 11]);
    expect(res.map((f) => f.confidence)).toEqual(['high', 'high', 'high', 'high']);
  });

  it('resolves shorthand properties', async () => {
    const res = await one('NGB139', `import { Preferences } from '@capacitor/preferences';
export async function save(s: { refreshToken: string }) { const key = 'refresh_token'; const value = s.refreshToken; await Preferences.set({ key, value }); }`);
    expect(res.map((f) => [f.confidence, f.evidenceKind])).toEqual([['high', 'pattern']]);
  });

  it('a generic name alone gives medium heuristic evidence', async () => {
    const res = await one('NGB139', `import { Preferences } from '@capacitor/preferences';
export const save = (v: string) => Preferences.set({ key: 'token', value: v });`);
    expect(res.map((f) => [f.confidence, f.evidenceKind])).toEqual([['medium', 'heuristic']]);
  });

  it('cross-file: value from another service', async () => {
    const res = await findings('NGB139', {
      'src/auth.ts': `export class Auth { accessToken = ''; }`,
      'src/store.ts': `import { Preferences } from '@capacitor/preferences';\nimport { Auth } from './auth';
export class Store { constructor(private auth: Auth) {} persist() { return Preferences.set({ key: 'a', value: this.auth.accessToken }); } }`,
    });
    expect(res.map((f) => f.confidence)).toEqual(['high']);
  });

  it('safe: settings, push tokens, encrypted Ionic Storage, secure storage plugins', async () => {
    expect(await one('NGB139', `import { Preferences } from '@capacitor/preferences';
import { SecureStorage } from 'some-secure-storage-plugin';
export const a = (theme: string, pushToken: string, accessToken: string) => {
  Preferences.set({ key: 'theme', value: theme });
  Preferences.set({ key: 'push_token', value: pushToken });
  SecureStorage.set('access_token', accessToken);
};`)).toEqual([]);
    expect(await one('NGB139', `import { Storage } from '@ionic/storage';
export async function init(storage: Storage, key: string, accessToken: string) { storage.setEncryptionKey(key); await storage.set('access_token', accessToken); }`)).toEqual([]);
  });

  it('false-positive regression: same names from the project; Web Storage stays with NGB014', async () => {
    expect(await one('NGB139', `class Preferences { static set(_o: { key: string; value: string }) {} }
class Mem { setItem(_k: string, _v: string) {} }
const NativeStorage = new Mem();
export const a = (accessToken: string) => { Preferences.set({ key: 'access_token', value: accessToken }); NativeStorage.setItem('access_token', accessToken); localStorage.setItem('access_token', accessToken); new Map<string, string>().set('access_token', accessToken); };`)).toEqual([]);
  });
});
