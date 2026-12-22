import type * as ts from 'typescript';
import { defineRule, lowerConfidence, type AnalysisContext, type RuleFinding } from '@ngbastion/plugin-api';
import { codeFiles } from '../shared/common.js';
import { browserCode, importOf, runtimeImports } from '../shared/browser-code.js';

/** SDKs that only work with privileged server credentials. */
const ADMIN_SDKS = ['firebase-admin'];
const SUPABASE = ['@supabase/supabase-js', '@supabase/ssr'];
const CLIENT_FACTORIES = ['createClient', 'createBrowserClient'];
const ADMIN_NAME = /service_?-?role|supabase_?(secret|admin)_?key/i;
const SECRET_KEY = /^sb_secret_\w{8,}/;

/** `role` claim of a JWT-shaped key. Legacy Supabase keys are JWTs; the public `anon` key looks the same. */
function jwtRole(value: string): string | undefined {
  const payload = /^eyJ[\w-]*\.([\w-]+)\.[\w-]*$/.exec(value.trim())?.[1];
  if (!payload) return undefined;
  try {
    const role = (JSON.parse(atob(payload.replace(/-/g, '+').replace(/_/g, '/'))) as { role?: unknown }).role;
    return typeof role === 'string' ? role : undefined;
  } catch {
    return undefined;
  }
}

function adminKey(ctx: AnalysisContext, key: ts.Expression): { why: string; certain: boolean; value?: string } | undefined {
  const r = ctx.taint.trace(key, { context: 'generic' });
  for (const value of [ctx.symbols.constantString(key), ...r.constants]) {
    if (value === undefined) continue;
    if (SECRET_KEY.test(value)) return { why: 'the key has the `sb_secret_` format', certain: true, value };
    const role = jwtRole(value);
    if (role === 'service_role') return { why: 'the key is a JWT with the role `service_role`', certain: true, value };
    // A decoded public key wins over a misleading variable name.
    if (role || value.startsWith('sb_publishable_')) return undefined;
  }
  const name = [key.getText(), ...r.names].find((n) => ADMIN_NAME.test(n));
  return name ? { why: `the key is named \`${name.slice(0, 80)}\``, certain: false } : undefined;
}

export const ngb122 = defineRule({
  meta: {
    id: 'NGB122',
    name: 'Admin credentials in browser code',
    category: 'sensitive-data',
    defaultSeverity: 'critical',
    cwe: ['CWE-522', 'CWE-269'],
    docs: {
      description:
        'Reports backend administration access in code that is bundled for the browser: runtime imports of the Firebase Admin SDK (`firebase-admin`), and Supabase clients created with a secret key (`sb_secret_…`), a legacy `service_role` JWT, or a key whose name says it is one.',
      rationale:
        'Admin SDKs and service-role keys bypass every security rule and row-level security policy. They need a credential that must then be shipped with the bundle, so any visitor can extract it and read, change or delete all data. The public counterparts (`firebase` web SDK, `anon` / publishable key) exist for the browser and are restricted by rules.',
      patterns: [
        "`import … from 'firebase-admin'` and its sub-paths, `export … from`, and `import('firebase-admin')` in browser code; type-only imports are ignored",
        '`createClient(url, key)` from `@supabase/supabase-js` and `createBrowserClient(url, key)` from `@supabase/ssr` where the key is an `sb_secret_…` literal or a JWT whose payload has the role `service_role` (decoded locally; high confidence)',
        'The same calls with a key named like `serviceRoleKey` / `SUPABASE_SECRET_KEY` (heuristic, medium confidence)',
        'Any other `sb_secret_…` string literal in browser code',
        'Browser code: files reachable from the module that calls `bootstrapApplication()` / `bootstrapModule()` (high confidence), or not linked to any entry point (one step lower). Server files, `*.server.ts`, Cloud Functions, scripts, and files imported only by server code are excluded',
      ],
      limitations: [
        'Service-account JSON files copied into `assets` or `public` are covered by NGB018 only through their private key.',
        'Admin SDKs of other providers and re-exports from a workspace library outside the scanned project are not recognized.',
      ],
      falsePositives: [
        'A server-only service that no server entry point in the scanned project imports yet is reported with medium confidence.',
      ],
      remediation:
        'Move the privileged call to a backend, Cloud Function or SSR server route and expose only the operation the user may perform. Use the public client in the browser together with security rules or row-level security. If the key was ever built into a bundle or committed, revoke it.',
      example: {
        unsafe: `const supabase = createClient(environment.supabaseUrl, environment.supabaseServiceRoleKey);`,
        safe: `const supabase = createClient(environment.supabaseUrl, environment.supabasePublishableKey); // row-level security applies`,
      },
      references: [
        { title: 'Supabase — API keys', url: 'https://supabase.com/docs/guides/api/api-keys' },
        { title: 'Firebase — Add the Admin SDK to your server', url: 'https://firebase.google.com/docs/admin/setup' },
      ],
    },
  },
  wholeProgram: true,
  analyze(ctx) {
    const t = ctx.ts;
    const findings: RuleFinding[] = [];
    for (const sf of codeFiles(ctx)) {
      if (!sf.text.includes('firebase-admin')) continue;
      const confidence = browserCode(ctx, sf);
      const [first] = runtimeImports(ctx, sf, ADMIN_SDKS);
      if (!confidence || !first) continue;
      findings.push({
        node: first.node,
        message: `\`${first.module}\` is imported in browser code. The Admin SDK bypasses all security rules and needs a service-account credential that must never reach a client.`,
        confidence,
        evidenceKind: 'pattern',
        evidence: [`runtime import of ${first.module}`, confidence === 'high' ? 'reachable from the application bootstrap' : 'not linked to a known entry point'],
      });
    }
    const reported = new Set<string>();
    for (const call of ctx.index.calls) {
      const key = call.arguments[1];
      const origin = importOf(ctx, call.expression);
      if (!key || !origin || !SUPABASE.includes(origin.module) || !CLIENT_FACTORIES.includes(origin.name)) continue;
      const confidence = browserCode(ctx, call.getSourceFile());
      const admin = confidence && adminKey(ctx, key);
      if (!confidence || !admin) continue;
      if (admin.value) reported.add(admin.value);
      findings.push({
        node: call,
        message: `Supabase client in browser code is created with an admin key (${admin.why}); it bypasses row-level security for every visitor who extracts it.`,
        confidence: admin.certain ? confidence : lowerConfidence('high'),
        evidenceKind: admin.certain ? 'pattern' : 'heuristic',
        evidence: [admin.why, 'value redacted in this report'],
        redactSnippet: true,
      });
    }
    for (const lit of ctx.index.stringLiterals) {
      if (!SECRET_KEY.test(lit.text) || reported.has(lit.text) || t.isLiteralTypeNode(lit.parent)) continue;
      const confidence = browserCode(ctx, lit.getSourceFile());
      if (!confidence) continue;
      findings.push({ node: lit, message: 'Supabase secret key in browser code; it bypasses row-level security for every visitor who extracts it.', confidence, evidenceKind: 'pattern', evidence: ['matched: `sb_secret_` key format', 'value redacted in this report'], redactSnippet: true });
    }
    return findings;
  },
});
