import type { SecurityRule } from '@ngbastion/plugin-api';
import { ngb131 } from './ngb131-electron-renderer-node-access.js';
import { ngb132 } from './ngb132-electron-web-security-disabled.js';
import { ngb133 } from './ngb133-electron-open-external.js';
import { ngb134 } from './ngb134-electron-raw-ipc-exposed.js';
import { ngb135 } from './ngb135-electron-permissions-granted.js';
import { ngb136 } from './ngb136-electron-certificate-bypass.js';
import { ngb137 } from './ngb137-mobile-cleartext-traffic.js';
import { ngb138 } from './ngb138-mobile-wildcard-navigation.js';
import { ngb139 } from './ngb139-mobile-credential-storage.js';
import { ngb140 } from './ngb140-webview-debugging-enabled.js';

/** Milestone batch I rules (NGB131–NGB140), in ID order. */
export const rules: SecurityRule[] = [ngb131, ngb132, ngb133, ngb134, ngb135, ngb136, ngb137, ngb138, ngb139, ngb140];
