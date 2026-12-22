import type { SecurityRule } from '@ngbastion/plugin-api';
import { ngb111 } from './ngb111-always-allow-route-guard.js';
import { ngb112 } from './ngb112-auth-library-persistent-tokens.js';
import { ngb113 } from './ngb113-auth-library-token-to-any-origin.js';
import { ngb114 } from './ngb114-password-grant.js';
import { ngb115 } from './ngb115-client-secret-in-browser.js';
import { ngb116 } from './ngb116-sensitive-persisted-state.js';
import { ngb117 } from './ngb117-state-devtools-in-production.js';
import { ngb118 } from './ngb118-auth-library-debug-logging.js';
import { ngb119 } from './ngb119-weak-webauthn-ceremony.js';
import { ngb120 } from './ngb120-session-replay-without-masking.js';

/** Milestone batch G rules (NGB111–NGB120), in ID order. */
export const rules: SecurityRule[] = [ngb111, ngb112, ngb113, ngb114, ngb115, ngb116, ngb117, ngb118, ngb119, ngb120];
