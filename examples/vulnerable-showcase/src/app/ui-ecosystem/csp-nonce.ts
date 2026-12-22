import { CSP_NONCE } from '@angular/core';

/** NGB110: a nonce that never changes can be copied into any injected script. */
export const nonceProvider = { provide: CSP_NONCE, useValue: 'c2hvd2Nhc2U=' };
