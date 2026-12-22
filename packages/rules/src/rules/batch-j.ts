import type { SecurityRule } from '@ngbastion/plugin-api';
import { ngb141 } from './ngb141-xml-external-entities.js';
import { ngb142 } from './ngb142-unsafe-deserialization.js';
import { ngb143 } from './ngb143-archive-path-traversal.js';
import { ngb144 } from './ngb144-unsafe-file-upload.js';
import { ngb145 } from './ngb145-jwt-lifetime-not-enforced.js';
import { ngb146 } from './ngb146-mass-assignment.js';
import { ngb147 } from './ngb147-static-files-expose-project.js';
import { ngb148 } from './ngb148-security-headers-disabled.js';
import { ngb149 } from './ngb149-graphql-development-features.js';
import { ngb150 } from './ngb150-untrusted-proxy-target.js';

/** Milestone batch J rules (NGB141–NGB150), in ID order. */
export const rules: SecurityRule[] = [ngb141, ngb142, ngb143, ngb144, ngb145, ngb146, ngb147, ngb148, ngb149, ngb150];
