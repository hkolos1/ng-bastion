import { EnvironmentProviders, Provider, inject } from '@angular/core';
import { CanActivateFn, Routes } from '@angular/router';
import { provideAuth0 } from '@auth0/auth0-angular';
import { LogLevel, provideAuth } from 'angular-auth-oidc-client';
import { provideOAuthClient } from 'angular-oauth2-oidc';
import { AuthenticationState } from './password-login.service';

// NGB111: the real check was commented out during development and never restored.
export const billingAdminGuard: CanActivateFn = () => {
  // return inject(AuthenticationState).isAdmin();
  return true;
};

/** Safe counterpart: the guard decides. */
export const accountGuard: CanActivateFn = () => inject(AuthenticationState).isSignedIn();

export const identityRoutes: Routes = [
  { path: 'billing', canActivate: [billingAdminGuard], children: [] },
  { path: 'account', canActivate: [accountGuard], children: [] },
];

export const identityProviders: (Provider | EnvironmentProviders)[] = [
  // NGB112: access and refresh tokens stay in localStorage after the tab is closed.
  provideAuth0({ domain: 'login.example.com', clientId: 'showcase-spa', cacheLocation: 'localstorage', useRefreshTokens: true }),
  // NGB113: every HttpClient request, including third-party calls, carries the access token.
  provideOAuthClient({ resourceServer: { sendAccessToken: true } }),
  // NGB118: access tokens are printed to the console in production.
  provideAuth({ config: { authority: 'https://login.example.com', clientId: 'showcase-spa', logLevel: LogLevel.Debug } }),
];
