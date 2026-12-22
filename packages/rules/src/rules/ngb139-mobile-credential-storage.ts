import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type RuleFinding } from '@ngbastion/plugin-api';
import { is, memberName, receiverOf, strip } from '../shared/common.js';
import { effectiveProp } from '../shared/desktop-mobile.js';
import { objectLiteral } from '../shared/http.js';
import { assessWrite, type StorageWrite } from '../shared/storage.js';

const PREFERENCES = ['@capacitor/preferences', '@capacitor/storage'];
const IONIC_STORAGE = ['@ionic/storage', '@ionic/storage-angular'];
const NATIVE_STORAGE = ['@awesome-cordova-plugins/native-storage', '@ionic-native/native-storage'].flatMap((m) => [m, `${m}/ngx`]);

/** The global `NativeStorage` of cordova-plugin-nativestorage (undeclared, ambient or read from `window`). */
function globalNativeStorage(ctx: AnalysisContext, recv: ts.Expression): boolean {
  const t = ctx.ts;
  const e = strip(ctx, recv);
  if (memberName(ctx, e) === 'NativeStorage') return /^(window|globalThis|self)$/.test(strip(ctx, receiverOf(ctx, e)!).getText());
  if (!t.isIdentifier(e) || e.text !== 'NativeStorage') return false;
  const d = ctx.checker.getSymbolAtLocation(e)?.declarations?.[0];
  if (!d) return true;
  return t.isVariableDeclaration(d) && !d.initializer && (d.getSourceFile().isDeclarationFile || !!(t.getCombinedModifierFlags(d) & t.ModifierFlags.Ambient));
}

function mobileWrites(ctx: AnalysisContext): StorageWrite[] {
  const out: StorageWrite[] = [];
  const receiver = (call: ts.CallExpression) => {
    const r = receiverOf(ctx, call.expression);
    return r && ctx.symbols.typeOrigin(r);
  };
  // Ionic Storage with the Secure Storage driver encrypts once a key is set.
  const encrypted = ctx.index.calls.some((c) => memberName(ctx, c.expression) === 'setEncryptionKey' && is(receiver(c), IONIC_STORAGE));
  for (const call of ctx.index.calls) {
    const method = memberName(ctx, call.expression);
    const recv = receiverOf(ctx, call.expression);
    if (!recv || (method !== 'set' && method !== 'setItem')) continue;
    const origin = ctx.symbols.typeOrigin(recv);
    const add = (store: string, key: ts.Expression | undefined, value: ts.Expression | undefined) => {
      const k = key && ctx.symbols.constantString(key);
      if (value) out.push({ node: call, store, persistent: true, ...(k !== undefined ? { key: k } : {}), value });
    };
    if (method === 'set' && is(origin, PREFERENCES)) {
      const options = objectLiteral(ctx, call.arguments[0]);
      if (options) add('Capacitor Preferences', effectiveProp(ctx, options, 'key'), effectiveProp(ctx, options, 'value'));
    } else if (method === 'set' && !encrypted && is(origin, IONIC_STORAGE)) add('Ionic Storage', call.arguments[0], call.arguments[1]);
    else if (method === 'setItem' && (is(origin, NATIVE_STORAGE) || globalNativeStorage(ctx, recv))) add('Cordova NativeStorage', call.arguments[0], call.arguments[1]);
  }
  return out;
}

export const ngb139 = defineRule({
  meta: {
    id: 'NGB139',
    name: 'Credentials in unencrypted mobile storage',
    category: 'sensitive-data',
    defaultSeverity: 'medium',
    cwe: ['CWE-312', 'CWE-922'],
    docs: {
      description:
        'Reports tokens, passwords, API keys and other credentials written to the plain key-value stores of hybrid apps: Capacitor Preferences (formerly Storage), Ionic Storage and Cordova NativeStorage. Evidence comes from the storage key and the name, type and data flow of the value, as in NGB014, which covers Web Storage and IndexedDB.',
      rationale:
        'These plugins write to `SharedPreferences` on Android, `UserDefaults` on iOS, or IndexedDB / localStorage in the web view, without encryption. The values can be read from device backups, on rooted or jailbroken devices and by forensic tools, and any script injected into the page can fetch them through the plugin. The platforms offer the Keychain and Keystore for this purpose.',
      patterns: [
        '`Preferences.set({ key, value })` from `@capacitor/preferences`, `Storage.set({ key, value })` from `@capacitor/storage`',
        '`storage.set(key, value)` on `Storage` from `@ionic/storage-angular` or `@ionic/storage`, unless the project calls `setEncryptionKey()` on it',
        '`nativeStorage.setItem(key, value)` from `@awesome-cordova-plugins/native-storage` or `@ionic-native/native-storage`, and the global `NativeStorage`',
        'high confidence when key and value agree or one is unambiguous (`refresh_token`, `password`); lower for generic names',
      ],
      limitations: [
        'Credentials under neutral names with untyped values are not detected.',
        'Project wrappers are reported where they call the plugin, and only when a sensitive name is visible there.',
        'SQLite plugins, the file system plugin and lazily imported plugins without installed types are not modeled.',
      ],
      falsePositives: [
        'Values encrypted by the app under a name that does not say so.',
        'Short-lived tokens may be an accepted trade-off; document it with an exception.',
      ],
      remediation:
        'Store credentials with a plugin backed by the iOS Keychain and Android Keystore, or keep access tokens in memory only. Keep preferences for settings.',
      example: {
        unsafe: `await Preferences.set({ key: 'refresh_token', value: session.refreshToken });`,
        safe: `await Preferences.set({ key: 'theme', value: 'dark' });
await secureStorage.set('refresh_token', session.refreshToken); // Keychain / Keystore plugin`,
      },
      references: [
        { title: 'Capacitor — Security: storing data on the device', url: 'https://capacitorjs.com/docs/guides/security' },
        { title: 'Capacitor — Preferences plugin', url: 'https://capacitorjs.com/docs/apis/preferences' },
        { title: 'OWASP MASVS — Storage', url: 'https://mas.owasp.org/MASVS/05-MASVS-STORAGE/' },
      ],
    },
  },
  wholeProgram: true,
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    for (const w of mobileWrites(ctx)) {
      const a = assessWrite(ctx, w, 'credential');
      if (!a) continue;
      findings.push({
        node: w.node,
        message: `Credential-like data is stored unencrypted in ${w.store}${w.key ? ` under '${w.key}'` : ''}; it can be read from backups, on rooted devices and by injected scripts.`,
        confidence: a.confidence,
        evidenceKind: a.keyEvidence && a.valueEvidence ? 'pattern' : 'heuristic',
        evidence: a.evidence,
      });
    }
    return findings;
  },
});
