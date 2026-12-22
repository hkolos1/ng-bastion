import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type Confidence, type EvidenceKind, type RuleFinding, type Severity } from '@ngbastion/plugin-api';
import { relative } from '../shared/common.js';
import { textLocation } from '../shared/files.js';
import { jsonGet, jsonLocation, jsonProps, parseJsonFile } from '../shared/json-ast.js';
import { configFiles } from '../shared/workflows.js';

/** Collections whose names say that they hold per-user or confidential records. */
const PRIVATE_NAME = /^(users?|profiles?|accounts?|customers?|patients?|employees?|orders?|payments?|invoices?|transactions?|messages?|chats?|conversations?|notifications?|sessions?|tokens?|secrets?|addresses|documents|kyc|admins?)$/i;

type Access = 'everyone' | 'test-mode' | 'signed-in';
interface Grant { access: Access; read: boolean; modify: boolean; createOnly: boolean; path: string; root: boolean }
interface Verdict { severity: Severity; confidence: Confidence; kind: EvidenceKind; what: string }

/** Decides whether a grant is worth reporting; public reads of a named, non-personal path are legitimate. */
function judge(g: Grant): Verdict | undefined {
  const ops = g.read && g.modify ? 'read and change' : g.modify ? 'change' : 'read';
  const scope = g.root ? 'every document' : g.path;
  const segments = g.path.split('/').filter((s) => s && !/[{$]/.test(s));
  const personal = segments.some((s) => PRIVATE_NAME.test(s));
  if (g.access === 'signed-in') {
    return g.root && g.modify ? { severity: 'medium', confidence: 'medium', kind: 'pattern', what: `any signed-in user can ${ops} ${scope}` } : undefined;
  }
  const until = g.access === 'test-mode' ? ' until the test-mode date' : '';
  const what = `anyone on the internet can ${ops} ${scope}${until}`;
  if (g.root) return { severity: g.modify ? 'critical' : 'high', confidence: 'high', kind: 'pattern', what };
  if (g.modify) return g.createOnly
    ? { severity: 'medium', confidence: 'medium', kind: 'pattern', what: `anyone on the internet can create entries in ${scope}${until}` }
    : { severity: 'high', confidence: 'high', kind: 'pattern', what };
  return personal ? { severity: 'high', confidence: 'medium', kind: 'heuristic', what } : undefined;
}

/** Blanks comments and string contents (same length), so braces and keywords inside them are not parsed. */
function blank(text: string): string {
  return text.replace(/\/\/[^\n]*|\/\*[\s\S]*?\*\/|'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"/g, (m) => m.replace(/[^\n]/g, ' '));
}

/** Access given by a condition, or undefined when it is a real check (or can never be true). */
function conditionAccess(cond: string | undefined, functions: Map<string, string>, now: number, depth = 0): Access | undefined {
  let c = (cond ?? 'true').replace(/\s+/g, '');
  while (/^\([^()]*\)$/.test(c)) c = c.slice(1, -1);
  if (c === 'true') return 'everyone';
  if (/^(request\.auth(\.uid)?!=null|null!=request\.auth(\.uid)?)$/.test(c)) return 'signed-in';
  const date = /^request\.time<timestamp\.date\((\d+),(\d+),(\d+)\)$/.exec(c);
  // After the date the rule denies everything, so only a date in the future is an exposure.
  if (date) return Date.UTC(Number(date[1]), Number(date[2]) - 1, Number(date[3])) > now ? 'test-mode' : undefined;
  const call = /^(\w+)\(\)$/.exec(c);
  return call && depth < 5 && functions.has(call[1]!) ? conditionAccess(functions.get(call[1]!), functions, now, depth + 1) : undefined;
}

interface Located { grant: Grant; index: number; length: number }

/** `allow` statements of Cloud Firestore / Cloud Storage rules with the full path of the enclosing `match` blocks. */
function rulesGrants(text: string, now: number): Located[] {
  const src = blank(text);
  const functions = new Map([...src.matchAll(/\bfunction\s+(\w+)\s*\(\s*\)\s*\{\s*return\s+([^;{}]+);?\s*\}/g)].map((m) => [m[1]!, m[2]!]));
  const out: Located[] = [];
  const stack: string[] = [];
  for (const m of src.matchAll(/\bmatch\s+(\/\S*?)\s*\{(?=\s)|\ballow\s+([\w,\s]+?)\s*(?::\s*if\s+([^;}]+?))?\s*(?:;|(?=\}|\ballow\b))|[{}]/g)) {
    if (m[1]) stack.push(m[1]);
    else if (m[0] === '{') stack.push('');
    else if (m[0] === '}') stack.pop();
    else if (m[2]) {
      const access = conditionAccess(m[3], functions, now);
      if (!access) continue;
      const ops = m[2].split(',').map((o) => o.trim());
      const path = stack.join('').replace(/^\/databases\/\{?[\w()]+\}?\/documents|^\/b\/\{?[\w.-]+\}?\/o/, '') || '/';
      const modify = ops.filter((o) => ['write', 'create', 'update', 'delete'].includes(o));
      out.push({
        grant: { access, read: ops.some((o) => ['read', 'get', 'list'].includes(o)), modify: modify.length > 0, createOnly: modify.length > 0 && modify.every((o) => o === 'create'), path, root: /^\/\{\w+=\*\*\}$/.test(path) },
        index: m.index,
        length: m[0].trimEnd().length,
      });
    }
  }
  return out;
}

/** Access given by a Realtime Database `.read` / `.write` expression. */
function databaseAccess(ctx: AnalysisContext, v: ts.Expression, now: number): Access | undefined {
  const t = ctx.ts;
  if (v.kind === t.SyntaxKind.TrueKeyword) return 'everyone';
  if (!t.isStringLiteral(v)) return undefined;
  const c = v.text.replace(/\s+/g, '');
  if (c === 'true') return 'everyone';
  if (/^auth(\.uid)?!==?null$/.test(c)) return 'signed-in';
  const until = /^now<(\d+)$/.exec(c);
  return until && Number(until[1]) > now ? 'test-mode' : undefined;
}

/** Database rules files: the conventional name, `*.rules.json`, and files named in `firebase.json`. */
function databaseRuleFiles(ctx: AnalysisContext): string[] {
  const files = new Set(configFiles(ctx, '**/{database.rules,*.rules}.json'));
  for (const file of configFiles(ctx, '**/firebase.json')) {
    const db = jsonGet(ctx, parseJsonFile(ctx, file)?.root, 'database');
    const entries = db && ctx.ts.isArrayLiteralExpression(db) ? [...db.elements] : [db];
    for (const e of entries) {
      const r = jsonGet(ctx, e, 'rules');
      if (r && ctx.ts.isStringLiteral(r)) files.add(file.replace(/[^/\\]+$/, '') + r.text.replace(/^\.\//, ''));
    }
  }
  return [...files];
}

export const ngb121 = defineRule({
  meta: {
    id: 'NGB121',
    name: 'Permissive Firebase security rules',
    category: 'security-config',
    defaultSeverity: 'critical',
    cwe: ['CWE-862', 'CWE-732'],
    docs: {
      description:
        'Reads the Cloud Firestore, Cloud Storage and Realtime Database security rules in the repository and reports rules that let anyone on the internet read or change data: unconditional `allow` statements, `if true`, `".read"` / `".write": true`, and "test mode" rules that are open until a date in the future. Comments are ignored and expired test-mode rules (which deny everything) are not reported.',
      rationale:
        'An Angular app that uses Firebase talks to the database directly, and the project ID and API key are public in its bundle. The security rules are therefore the only access control: with open rules anyone can download, overwrite or delete the data with a few lines of script, without opening the app. Test-mode rules created in the console are regularly deployed and extended.',
      patterns: [
        '`allow read, write;`, `allow write: if true;`, `allow read: if (true);`, or a condition calling a `function f() { return true; }` in `*.rules` files with a `cloud.firestore` / `firebase.storage` service',
        '`".read": true` / `".write": "true"` in `database.rules.json`, `*.rules.json` or the file named by `database.rules` in `firebase.json`',
        'Test mode: `if request.time < timestamp.date(…)` and `"now < 1893456000000"` with a date in the future',
        'All documents (`match /{document=**}`, the root of the Realtime Database): writes critical, reads high. Other paths: writes high, create-only access medium',
        'Public reads of one path are reported only when its name indicates personal records (`users`, `orders`, `payments`, `messages`, …; heuristic). Other public reads are treated as intended',
        'All documents writable by any signed-in user (`if request.auth != null` on the root wildcard, `auth != null` at the database root): medium',
      ],
      limitations: [
        'Rules managed only in the Firebase console are not visible.',
        'Conditions that are always true in a less obvious way (`request.auth != null || true`, checks on client-supplied fields) are not evaluated, and overlapping `match` blocks are judged one by one.',
        'Realtime Database rules inside `$variable` paths are reported at the path that declares them; inherited access of children is not repeated.',
      ],
      falsePositives: [
        'Rules files used only with the Firebase emulator. Keep them under an excluded test folder or document an exception.',
        'Collections named like personal data that are public on purpose, such as public author profiles.',
      ],
      remediation:
        'Deny by default and grant access per collection: check ownership (`request.auth.uid == userId`) or a role from a custom claim, and validate written fields with `request.resource.data`. Test the rules with the emulator and deploy them from the repository.',
      example: {
        unsafe: `match /{document=**} {
  allow read, write: if true;
}`,
        safe: `match /orders/{orderId} {
  allow read: if request.auth != null && resource.data.ownerId == request.auth.uid;
  allow write: if false; // only the backend changes orders
}`,
      },
      references: [
        { title: 'Firebase — Avoid insecure rules', url: 'https://firebase.google.com/docs/rules/insecure-rules' },
        { title: 'Firebase — Realtime Database security rules', url: 'https://firebase.google.com/docs/database/security' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    const now = Date.now();
    const report = (location: RuleFinding['location'], file: string, g: Grant) => {
      const v = judge(g);
      if (!v) return;
      findings.push({
        location: location!,
        message: `${relative(ctx, file)}: ${v.what}.`,
        confidence: v.confidence,
        severity: v.severity,
        evidenceKind: v.kind,
        evidence: [`path: ${g.path}`, `access: ${g.access}`],
      });
    };
    for (const file of configFiles(ctx, '**/*.rules')) {
      const text = ctx.readFile(file);
      if (!text || !/\bservice\s+(cloud\.firestore|firebase\.storage)\b/.test(text)) continue;
      for (const g of rulesGrants(text, now)) report(textLocation(file, text, g.index, g.length), file, g.grant);
    }
    for (const file of databaseRuleFiles(ctx)) {
      const json = parseJsonFile(ctx, file);
      if (!json) continue;
      const walk = (e: ts.Expression | undefined, path: string): void => {
        for (const p of jsonProps(ctx, e)) {
          if (p.key === '.read' || p.key === '.write') {
            const access = databaseAccess(ctx, p.value, now);
            if (access) report(jsonLocation(json, p.node), file, { access, read: p.key === '.read', modify: p.key === '.write', createOnly: false, path: path || '/', root: path === '' });
          } else if (!p.key.startsWith('.')) walk(p.value, `${path}/${p.key}`);
        }
      };
      walk(jsonGet(ctx, json.root, 'rules'), '');
    }
    return findings;
  },
});
