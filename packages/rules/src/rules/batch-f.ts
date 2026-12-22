import type { SecurityRule } from '@ngbastion/plugin-api';
import { ngb101 } from './ngb101-reusable-trust-bypass.js';
import { ngb102 } from './ngb102-weakened-dompurify.js';
import { ngb103 } from './ngb103-markdown-raw-html.js';
import { ngb104 } from './ngb104-rich-text-sanitization-disabled.js';
import { ngb105 } from './ngb105-untrusted-html-in-ui-components.js';
import { ngb106 } from './ngb106-jquery-d3-html-sinks.js';
import { ngb107 } from './ngb107-untrusted-html-in-map-popups.js';
import { ngb108 } from './ngb108-grid-renderer-html.js';
import { ngb109 } from './ngb109-untrusted-blob-document.js';
import { ngb110 } from './ngb110-static-csp-nonce.js';

/** Milestone batch F rules (NGB101–NGB110), in ID order. */
export const rules: SecurityRule[] = [ngb101, ngb102, ngb103, ngb104, ngb105, ngb106, ngb107, ngb108, ngb109, ngb110];
