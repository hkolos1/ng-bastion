import type { SecurityRule } from '@ngbastion/plugin-api';
import { ngb121 } from './ngb121-permissive-firebase-rules.js';
import { ngb122 } from './ngb122-admin-credentials-in-browser.js';
import { ngb123 } from './ngb123-ai-provider-key-in-browser.js';
import { ngb124 } from './ngb124-graphql-injection.js';
import { ngb125 } from './ngb125-catastrophic-regex.js';
import { ngb126 } from './ngb126-ssr-host-allowlist-disabled.js';
import { ngb127 } from './ngb127-committed-registry-token.js';
import { ngb128 } from './ngb128-secrets-in-docker-build.js';
import { ngb129 } from './ngb129-nginx-alias-traversal.js';
import { ngb130 } from './ngb130-missing-clickjacking-protection.js';

/** Milestone batch H rules (NGB121–NGB130), in ID order. */
export const rules: SecurityRule[] = [ngb121, ngb122, ngb123, ngb124, ngb125, ngb126, ngb127, ngb128, ngb129, ngb130];
