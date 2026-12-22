import { describe, expect, it } from 'vitest';
import { findings, one } from './helpers.js';

const R = `import { inject, Injectable } from '@angular/core';
import { CanActivate, CanActivateFn, CanMatchFn, Router, Routes } from '@angular/router';
import { of } from 'rxjs';
`;

describe('NGB111 route guard that always allows', () => {
  it('reports a stubbed functional guard named after access control', async () => {
    const res = await one('NGB111', `${R}export const adminGuard: CanActivateFn = () => {
  // return inject(AuthService).isAdmin();
  return true;
};`);
    expect(res).toHaveLength(1);
    expect(res[0]).toMatchObject({ severity: 'medium', confidence: 'high' });
  });

  it('reports class guards, of(true), Promise.resolve(true) and || true', async () => {
    const res = await one('NGB111', `${R}
@Injectable() export class AuthGuard implements CanActivate { canActivate() { return of(true); } }
export const roleGuard: CanMatchFn = async () => Promise.resolve(true);
export const loginGuard: CanActivateFn = () => inject(Session).isLoggedIn() || true;`);
    expect(res).toHaveLength(3);
    expect(res.filter((f) => f.message.includes('has no effect'))).toHaveLength(1);
  });

  it('reports a check whose result is ignored', async () => {
    const res = await one('NGB111', `${R}export const authGuard: CanActivateFn = () => {
  if (!inject(Session).isLoggedIn()) { console.warn('not logged in'); }
  return true;
};`);
    expect(res).toHaveLength(1);
    expect(res[0]!.message).toContain('has no effect');
  });

  it('reports inline guards, imported guards and guard factories used in routes (cross-file)', async () => {
    const res = await findings('NGB111', {
      'src/app/guards.ts': `export function permissionGuard(p: string) { return () => true; }\nexport const featureCheck = () => true;`,
      'src/app/routes.ts': `${R}import { featureCheck, permissionGuard } from './guards';
export const routes: Routes = [
  { path: 'a', canActivate: [() => true], children: [] },
  { path: 'b', canActivate: [permissionGuard('x')], children: [] },
  { path: 'c', canMatch: [featureCheck], children: [] },
];`,
    });
    expect(res.map((f) => `${f.severity}/${f.confidence}`).sort()).toEqual(['low/medium', 'medium/high', 'medium/medium']);
  });

  it('safe: guards that decide', async () => {
    expect(await one('NGB111', `${R}export const authGuard: CanActivateFn = () => inject(Session).isLoggedIn() || inject(Router).createUrlTree(['/login']);
export const adminGuard: CanActivateFn = () => { if (inject(Session).isAdmin()) return true; return false; };`)).toEqual([]);
  });

  it('false-positive regression: preloading guards, throwing guards, test doubles and look-alikes', async () => {
    expect(await one('NGB111', `${R}
export const loadUserGuard: CanActivateFn = () => { inject(Store).dispatch(loadUser()); return true; };
export const authGuard: CanActivateFn = () => { if (!inject(Session).ok()) throw new Error('no'); return true; };
export const mockAuthGuard: CanActivateFn = () => true;
export const menu = { canActivate: [() => true], label: 'x' };
interface CanLeave { canActivate(): boolean }
export class Toggle implements CanLeave { canActivate() { return true; } }`)).toEqual([]);
  });

  it('false-positive regression: a local CanActivateFn type is not the router type', async () => {
    expect(await one('NGB111', `type CanActivateFn = () => boolean;\nexport const authGuard: CanActivateFn = () => true;`)).toEqual([]);
  });
});
