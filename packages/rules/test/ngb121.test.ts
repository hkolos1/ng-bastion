import { describe, expect, it } from 'vitest';
import { findings } from './helpers.js';

const MAIN = { 'src/main.ts': 'export {};' };
const firestore = (body: string) => ({ ...MAIN, 'firestore.rules': `rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n${body}\n  }\n}\n` });
const brief = (r: Awaited<ReturnType<typeof findings>>) => r.map((f) => [f.location.line, f.severity, f.confidence]).sort((a, b) => Number(a[0]) - Number(b[0]));

describe('NGB121 permissive Firebase security rules', () => {
  it('reports open access to every document (Firestore and Storage) as critical', async () => {
    const res = await findings('NGB121', {
      ...firestore('    match /{document=**} {\n      allow read, write: if true;\n    }'),
      'storage.rules': 'service firebase.storage {\n  match /b/{bucket}/o {\n    match /{allPaths=**} {\n      allow read, write;\n    }\n  }\n}',
    });
    expect(res.map((f) => f.location.file)).toEqual(['firestore.rules', 'storage.rules']);
    expect(brief(res)).toEqual([[4, 'critical', 'high'], [5, 'critical', 'high']]);
    expect(res[0]!.message).toMatch(/anyone on the internet can read and change every document/);
  });

  it('reports test-mode rules until their date, not after it', async () => {
    const rule = (y: number) => firestore(`    match /{document=**} { allow read, write: if request.time < timestamp.date(${y}, 1, 1); }`);
    const open = await findings('NGB121', rule(2999));
    expect(brief(open)).toEqual([[4, 'critical', 'high']]);
    expect(open[0]!.message).toMatch(/test-mode/);
    expect(await findings('NGB121', rule(2020))).toEqual([]);
  });

  it('grades single paths: writes high, create-only medium, personal data reads heuristic', async () => {
    const res = await findings('NGB121', firestore(`    function open() { return true; }
    match /comments/{id} { allow write: if (true); }
    match /contact/{id} { allow create: if open(); }
    match /users/{uid} { allow get: if true; }`));
    expect(brief(res)).toEqual([[5, 'high', 'high'], [6, 'medium', 'medium'], [7, 'high', 'medium']]);
    expect(res.find((f) => f.location.line === 7)!.evidenceKind).toBe('heuristic');
  });

  it('reports any signed-in user writing every document (medium)', async () => {
    expect(brief(await findings('NGB121', firestore('    match /{d=**} { allow read, write: if request.auth != null; }')))).toEqual([[4, 'medium', 'medium']]);
  });

  it('reports Realtime Database rules, also from the file named in firebase.json', async () => {
    const res = await findings('NGB121', {
      ...MAIN,
      'firebase.json': '{ "database": { "rules": "config/db.json" } }',
      'config/db.json': '{\n  // open\n  "rules": {\n    ".read": true,\n    ".write": "now < 99999999999999",\n    "posts": { "$id": { ".write": "true" } }\n  }\n}',
    });
    expect(brief(res)).toEqual([[4, 'high', 'high'], [5, 'critical', 'high'], [6, 'high', 'high']]);
    expect(res.every((f) => f.location.line === 6 || f.location.column === 5)).toBe(true);
  });

  it('safe: ownership checks, deny rules and public reads of public content', async () => {
    expect(await findings('NGB121', {
      ...firestore(`    match /articles/{id} { allow read: if true; allow write: if false; }
    match /users/{uid} { allow read, write: if request.auth != null && request.auth.uid == uid; }
    match /{document=**} { allow read, write: if false; }`),
      'database.rules.json': '{ "rules": { "posts": { ".read": true }, "users": { "$uid": { ".write": "auth.uid === $uid" } } } }',
    })).toEqual([]);
  });

  it('false-positive regression: comments, strings, other .rules formats and nested documents of a public path', async () => {
    expect(await findings('NGB121', {
      ...firestore(`    // match /{document=**} { allow read, write: if true; }
    /* allow write: if true; */
    match /public/{doc=**} { allow read: if true; }
    match /x/{id} { allow write: if request.resource.data.url != 'https://a/{ allow write;'; }`),
      'udev/99.rules': 'allow read, write: if true;',
      'other.rules.json': '{ ".write": true }',
    })).toEqual([]);
  });
});
