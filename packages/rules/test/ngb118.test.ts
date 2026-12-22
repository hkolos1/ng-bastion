import { describe, expect, it } from 'vitest';
import { one } from './helpers.js';

const IMP = `import { inject, isDevMode } from '@angular/core';
import { AuthConfig, OAuthService } from 'angular-oauth2-oidc';
import { LogLevel, provideAuth } from 'angular-auth-oidc-client';
import { PublicClientApplication } from '@azure/msal-browser';
`;

describe('NGB118 auth library debug logging', () => {
  it('reports the debug switches of the three libraries', async () => {
    const res = await one('NGB118', `${IMP}export const c: AuthConfig = { issuer: 'i', showDebugInformation: true };
export const a = provideAuth({ config: { authority: 'x', logLevel: LogLevel.Debug } });
export const m = new PublicClientApplication({ auth: { clientId: 'x' }, system: { loggerOptions: { piiLoggingEnabled: true } } });
export class Auth { oauth = inject(OAuthService); init() { this.oauth.showDebugInformation = true; } }`);
    expect(res).toHaveLength(4);
    expect(res.every((f) => f.severity === 'medium' && f.confidence === 'high')).toBe(true);
  });

  it('safe: build-dependent values and development-only branches', async () => {
    expect(await one('NGB118', `${IMP}import { environment } from './env';
export const c: AuthConfig = { showDebugInformation: !environment.production };
export const a = provideAuth({ config: { logLevel: isDevMode() ? LogLevel.Debug : LogLevel.None } });
export const b = provideAuth({ config: { logLevel: LogLevel.Warn } });
export const m = new PublicClientApplication({ auth: { clientId: 'x' }, system: { loggerOptions: { piiLoggingEnabled: false } } });
export class Auth { oauth = inject(OAuthService); init() { if (isDevMode()) { this.oauth.showDebugInformation = true; } } }`)).toEqual([]);
  });

  it('false-positive regression: same names elsewhere', async () => {
    expect(await one('NGB118', `enum LogLevel { Debug = 1 }
interface AuthConfig { showDebugInformation: boolean }
export const c: AuthConfig = { showDebugInformation: true };
export const logger = { logLevel: LogLevel.Debug, piiLoggingEnabled: true };
export const panel = { showDebugInformation: false };
panel.showDebugInformation = true;`)).toEqual([]);
  });
});
