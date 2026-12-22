import { provideStoreDevtools } from '@ngrx/store-devtools';
import * as Sentry from '@sentry/angular';
import { localStorageSync } from 'ngrx-store-localstorage';

export interface AuthState {
  displayName: string;
  accessToken: string;
}

// NGB116: the token copy in localStorage is written by the meta-reducer on every action.
export const persistState = localStorageSync({ keys: [{ auth: ['displayName', 'accessToken'] }, 'settings'], rehydrate: true });

// NGB117: the store can be inspected and modified through the devtools extension in production.
export const storeTooling = [provideStoreDevtools({ maxAge: 50 })];

export function startMonitoring(): void {
  Sentry.init({
    dsn: 'https://public@errors.example.com/1',
    // NGB120: text and form input are recorded unmasked.
    integrations: [Sentry.replayIntegration({ maskAllText: false, maskAllInputs: false })],
  });
}
