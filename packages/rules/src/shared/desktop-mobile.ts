import type * as ts from 'typescript';
import type { AnalysisContext } from '@ngbastion/plugin-api';
import { memberName, receiverOf, relative, strip } from './common.js';
import { returns } from './functions.js';
import { objectLiteral } from './http.js';

/**
 * Helpers for Angular apps packaged with Electron, Capacitor or Cordova.
 *
 * Electron main / preload scripts normally live outside the Angular tsconfig. Such files are read,
 * parsed and *bound* in a small side program (no lib, no module resolution). Binding attaches scope
 * information to the nodes, so `ctx.symbols`, `ctx.flow` and `ctx.taint` resolve local variables and
 * import specifiers in them; imports between those files are not followed.
 */
export interface DesktopFile {
  sf: ts.SourceFile;
  /** False when the file is outside the Angular program (single-file analysis). */
  inProgram: boolean;
  calls: ts.CallExpression[];
  news: ts.NewExpression[];
  assignments: ts.BinaryExpression[];
}

/** Generated or native-platform output: copies of the web bundle and of the config files. */
const GENERATED = /(^|[/\\])(www|platforms|plugins|android|ios|release|build|out|app-builds|public|assets)[/\\]/;
const MAX_SIZE = 500_000;

/** Project and workspace files matching `glob`; folders are judged relative to the workspace (which may itself be below `/tmp`). */
function listed(ctx: AnalysisContext, glob: string): string[] {
  return [...new Set([...ctx.findFiles(glob), ...ctx.findWorkspaceFiles(glob)])]
    .filter((f) => !/(^|[/\\])(node_modules|dist|\.angular|coverage|tmp|out-tsc)[/\\]/.test(relative(ctx, f)))
    .sort();
}

const cache = new WeakMap<ts.Program, DesktopFile[]>();

function declaresElectron(ctx: AnalysisContext): boolean {
  return listed(ctx, '**/package.json').some((f) => /"electron"\s*:/.test(ctx.readFile(f) ?? ''));
}

/** Sources outside the program that mention Electron, parsed and bound. */
function outsideFiles(ctx: AnalysisContext): ts.SourceFile[] {
  const t = ctx.ts;
  const candidates = listed(ctx, '**/*.{ts,mts,cts,js,mjs,cjs}').filter((f) =>
    !ctx.program.getSourceFile(f) && !/\.d\.[mc]?ts$|\.min\.js$|\.(spec|test)\.\w+$/.test(f) && !GENERATED.test(relative(ctx, f)));
  // Without an `electron` dependency only files that are named after Electron are opened.
  const all = declaresElectron(ctx);
  const texts = new Map<string, string>();
  for (const f of candidates) {
    if (!all && !/electron/i.test(relative(ctx, f))) continue;
    // Compiled output next to its TypeScript source.
    if (/\.[mc]?js$/.test(f) && (candidates.includes(f.replace(/js$/, 'ts')) || ctx.program.getSourceFile(f.replace(/js$/, 'ts')))) continue;
    const text = ctx.readFile(f);
    if (text && text.length < MAX_SIZE && /electron/.test(text)) texts.set(f, text);
  }
  if (!texts.size) return [];
  const program = t.createProgram({
    rootNames: [...texts.keys()],
    options: { allowJs: true, noLib: true, noResolve: true, noEmit: true, types: [], target: t.ScriptTarget.ESNext, module: t.ModuleKind.ESNext, moduleDetection: t.ModuleDetectionKind.Force },
    host: {
      getSourceFile: (name, target) => (texts.has(name) ? t.createSourceFile(name, texts.get(name)!, target, true) : undefined),
      getDefaultLibFileName: () => 'lib.d.ts',
      writeFile: () => undefined,
      getCurrentDirectory: () => ctx.project.workspaceRoot,
      getCanonicalFileName: (f) => f,
      useCaseSensitiveFileNames: () => true,
      getNewLine: () => '\n',
      fileExists: (f) => texts.has(f),
      readFile: (f) => texts.get(f),
    },
  });
  program.getTypeChecker(); // binds the files
  return program.getSourceFiles().filter((sf) => texts.has(sf.fileName));
}

/** Files that mention Electron, inside and outside the Angular program. */
export function electronFiles(ctx: AnalysisContext): DesktopFile[] {
  const hit = cache.get(ctx.program);
  if (hit) return hit;
  const t = ctx.ts;
  const collect = (sf: ts.SourceFile, inProgram: boolean): DesktopFile => {
    const out: DesktopFile = { sf, inProgram, calls: [], news: [], assignments: [] };
    const visit = (n: ts.Node): void => {
      if (t.isCallExpression(n)) out.calls.push(n);
      else if (t.isNewExpression(n)) out.news.push(n);
      else if (t.isBinaryExpression(n) && n.operatorToken.kind === t.SyntaxKind.EqualsToken) out.assignments.push(n);
      t.forEachChild(n, visit);
    };
    visit(sf);
    return out;
  };
  const files = [
    ...ctx.sourceFiles.filter((sf) => !sf.fileName.endsWith('.json') && /electron/i.test(sf.text)).map((sf) => collect(sf, true)),
    ...outsideFiles(ctx).map((sf) => collect(sf, false)),
  ];
  cache.set(ctx.program, files);
  return files;
}

const ELECTRON_MODULES = ['electron', 'electron/main', 'electron/renderer', 'electron/common', '@electron/remote'];

/** The (unaliased) declaration of an identifier: the import specifier itself for imported names. */
export function localDeclaration(ctx: AnalysisContext, id: ts.Identifier): ts.Declaration | undefined {
  try {
    // `{ shell }`: the variable, not the property the shorthand declares.
    const symbol = ctx.ts.isShorthandPropertyAssignment(id.parent) ? ctx.checker.getShorthandAssignmentValueSymbol(id.parent) : ctx.checker.getSymbolAtLocation(id);
    return symbol?.declarations?.[0];
  } catch {
    return undefined;
  }
}

/** Last `left = value` in the same file. ponytail: matched by text, not by scope; use symbols if it ever misfires. */
function assignedValue(ctx: AnalysisContext, e: ts.Expression): ts.Expression | undefined {
  const text = e.getText();
  const file = electronFiles(ctx).find((f) => f.sf === e.getSourceFile());
  return file?.assignments.filter((a) => a.left !== e && a.left.getText() === text).at(-1)?.right;
}

/** Expression that evaluates to the `electron` module object. */
function isElectronModule(ctx: AnalysisContext, expr: ts.Expression, depth = 0): boolean {
  const t = ctx.ts;
  const e = strip(ctx, expr);
  if (depth > 5) return false;
  if (t.isCallExpression(e)) {
    // require('electron'), window.require('electron')
    const c = strip(ctx, e.expression);
    const name = t.isIdentifier(c) ? c.text : memberName(ctx, c);
    return name === 'require' && !!e.arguments[0] && t.isStringLiteralLike(e.arguments[0]) && ELECTRON_MODULES.includes(e.arguments[0].text);
  }
  if (memberName(ctx, e) === 'remote') return isElectronModule(ctx, receiverOf(ctx, e)!, depth + 1);
  if (!t.isIdentifier(e)) return false;
  const d = localDeclaration(ctx, e);
  if (!d) return false;
  if (t.isNamespaceImport(d) || t.isImportClause(d)) {
    const spec = (t.isNamespaceImport(d) ? d.parent.parent : d.parent).moduleSpecifier;
    return t.isStringLiteral(spec) && ELECTRON_MODULES.includes(spec.text);
  }
  if (t.isImportEqualsDeclaration(d)) return t.isExternalModuleReference(d.moduleReference) && t.isStringLiteral(d.moduleReference.expression) && ELECTRON_MODULES.includes(d.moduleReference.expression.text);
  return t.isVariableDeclaration(d) && !!d.initializer && isElectronModule(ctx, d.initializer, depth + 1);
}

/** Name of the Electron export an expression refers to: `shell`, `electron.shell`, `require('electron').shell`, `this.shell`. */
export function electronExport(ctx: AnalysisContext, expr: ts.Expression, depth = 0): string | undefined {
  const t = ctx.ts;
  const e = strip(ctx, expr);
  if (depth > 5) return undefined;
  const recv = receiverOf(ctx, e);
  if (recv) {
    const name = memberName(ctx, e);
    if (name && isElectronModule(ctx, recv)) return name;
    // `readonly shell: typeof shell` / `this.ipc = window.require('electron').ipcRenderer`
    const d = ctx.symbols.declarationOf(e);
    if (d && t.isPropertyDeclaration(d)) {
      if (d.type && t.isTypeQueryNode(d.type) && t.isIdentifier(d.type.exprName)) return electronExport(ctx, d.type.exprName, depth + 1);
      if (d.initializer) return electronExport(ctx, d.initializer, depth + 1);
    }
    const v = strip(ctx, recv).kind === t.SyntaxKind.ThisKeyword ? assignedValue(ctx, e) : undefined;
    return v && electronExport(ctx, v, depth + 1);
  }
  if (!t.isIdentifier(e)) return undefined;
  const d = localDeclaration(ctx, e);
  if (!d) return undefined;
  if (t.isImportSpecifier(d)) {
    const spec = d.parent.parent.parent.moduleSpecifier;
    return t.isStringLiteral(spec) && ELECTRON_MODULES.includes(spec.text) ? (d.propertyName ?? d.name).text : undefined;
  }
  if (t.isBindingElement(d) && t.isVariableDeclaration(d.parent.parent) && d.parent.parent.initializer) {
    const key = d.propertyName ?? d.name;
    return isElectronModule(ctx, d.parent.parent.initializer) && t.isIdentifier(key) ? key.text : undefined;
  }
  return t.isVariableDeclaration(d) && d.initializer ? electronExport(ctx, d.initializer, depth + 1) : undefined;
}

/**
 * Whether an expression is an Electron object or derived from one: `win.webContents.session`,
 * `session.defaultSession`, `new BrowserWindow()`, parameters of Electron event callbacks.
 */
export function fromElectron(ctx: AnalysisContext, expr: ts.Expression, depth = 0): boolean {
  const t = ctx.ts;
  const e = strip(ctx, expr);
  if (depth > 8) return false;
  if (electronExport(ctx, e)) return true;
  const origin = ctx.symbols.typeOrigin(e);
  if (origin && ELECTRON_MODULES.includes(origin.module)) return true;
  if (t.isCallExpression(e)) {
    // `const win = createWindow()`
    const fn = ctx.flow.resolveFunction(e.expression);
    if (fn) return returns(ctx, fn).some((r) => fromElectron(ctx, r, depth + 1));
  }
  if (t.isAwaitExpression(e) || t.isCallExpression(e) || t.isNewExpression(e)) return fromElectron(ctx, e.expression, depth + 1);
  if (t.isPropertyAccessExpression(e) || t.isElementAccessExpression(e)) {
    if (strip(ctx, e.expression).kind !== t.SyntaxKind.ThisKeyword) return fromElectron(ctx, e.expression, depth + 1);
  } else if (t.isIdentifier(e)) {
    const d = localDeclaration(ctx, e);
    if (d && t.isVariableDeclaration(d) && d.initializer && fromElectron(ctx, d.initializer, depth + 1)) return true;
    // const { webContents } = win
    if (d && t.isBindingElement(d) && t.isVariableDeclaration(d.parent.parent) && d.parent.parent.initializer) return fromElectron(ctx, d.parent.parent.initializer, depth + 1);
    if (d && t.isParameter(d)) {
      // app.on('web-contents-created', (event, contents) => contents.…)
      const call = d.parent.parent;
      return t.isCallExpression(call) && call.arguments.some((a) => a === d.parent) && fromElectron(ctx, call.expression, depth + 1);
    }
  } else return false;
  const v = assignedValue(ctx, e);
  return !!v && fromElectron(ctx, v, depth + 1);
}

/** Calls of `method` on an Electron object. */
export function electronCalls(ctx: AnalysisContext, methods: readonly string[]): { call: ts.CallExpression; method: string; file: DesktopFile }[] {
  return electronFiles(ctx).flatMap((file) => file.calls.flatMap((call) => {
    const method = memberName(ctx, call.expression);
    const recv = receiverOf(ctx, call.expression);
    return method && recv && methods.includes(method) && fromElectron(ctx, recv) ? [{ call, method, file }] : [];
  }));
}

/** `app.commandLine.appendSwitch(name[, value])` for one of `names`. */
export function commandLineSwitches(ctx: AnalysisContext, names: readonly string[]): { call: ts.CallExpression; name: string }[] {
  return electronCalls(ctx, ['appendSwitch']).flatMap(({ call }) => {
    const name = call.arguments[0] && ctx.symbols.constantString(call.arguments[0])?.replace(/^--/, '');
    return name && names.includes(name) && !devOnly(ctx, call) ? [{ call, name }] : [];
  });
}

/** Constant boolean behind an expression (literal or `const`). */
export function constantBool(ctx: AnalysisContext, expr: ts.Expression | undefined, depth = 0): boolean | undefined {
  const t = ctx.ts;
  if (!expr || depth > 3) return undefined;
  const e = strip(ctx, expr);
  if (e.kind === t.SyntaxKind.TrueKeyword) return true;
  if (e.kind === t.SyntaxKind.FalseKeyword) return false;
  if (!t.isIdentifier(e)) return undefined;
  const d = ctx.symbols.declarationOf(e);
  return d && t.isVariableDeclaration(d) && t.isVariableDeclarationList(d.parent) && d.parent.flags & t.NodeFlags.Const ? constantBool(ctx, d.initializer, depth + 1) : undefined;
}

/** Value of `key: value` or `{ key }`; a shorthand for a `const` yields the initializer. */
export function propertyValue(ctx: AnalysisContext, p: ts.ObjectLiteralElementLike): ts.Expression | undefined {
  const t = ctx.ts;
  if (t.isPropertyAssignment(p)) return p.initializer;
  if (!t.isShorthandPropertyAssignment(p)) return undefined;
  const d = localDeclaration(ctx, p.name);
  return d && t.isVariableDeclaration(d) && d.initializer && t.getCombinedNodeFlags(d) & t.NodeFlags.Const ? d.initializer : p.name;
}

/** Effective property of an object literal: later properties win, resolvable spreads are followed. */
export function effectiveProp(ctx: AnalysisContext, obj: ts.ObjectLiteralExpression, name: string, depth = 0): ts.Expression | undefined {
  const t = ctx.ts;
  for (const p of [...obj.properties].reverse()) {
    if (t.isSpreadAssignment(p)) {
      const o = depth < 4 ? objectLiteral(ctx, p.expression) : undefined;
      const v = o && effectiveProp(ctx, o, name, depth + 1);
      if (v) return v;
    } else if (p.name && (t.isIdentifier(p.name) || t.isStringLiteralLike(p.name)) && p.name.text === name) {
      return propertyValue(ctx, p);
    }
  }
  return undefined;
}

/** `webPreferences` object literals of windows and views, including `overrideBrowserWindowOptions`. */
export function webPreferences(ctx: AnalysisContext): { owner: string; prefs: ts.ObjectLiteralExpression }[] {
  const t = ctx.ts;
  const out: { owner: string; prefs: ts.ObjectLiteralExpression }[] = [];
  const add = (owner: string, options: ts.Expression | undefined) => {
    const o = objectLiteral(ctx, options);
    const prefs = o && objectLiteral(ctx, effectiveProp(ctx, o, 'webPreferences'));
    if (prefs && !devOnly(ctx, prefs)) out.push({ owner, prefs });
  };
  for (const file of electronFiles(ctx)) {
    for (const n of file.news) {
      const cls = electronExport(ctx, n.expression);
      if (cls && ['BrowserWindow', 'BrowserView', 'WebContentsView'].includes(cls) && !devOnly(ctx, n)) add(cls, n.arguments?.[0]);
    }
  }
  for (const { call } of electronCalls(ctx, ['setWindowOpenHandler'])) {
    const visit = (n: ts.Node): void => {
      if (t.isPropertyAssignment(n) && t.isIdentifier(n.name) && n.name.text === 'overrideBrowserWindowOptions') add('setWindowOpenHandler()', n.initializer);
      t.forEachChild(n, visit);
    };
    visit(call);
  }
  return out;
}

/** The node only runs in development: `if (isDev)`, `if (!app.isPackaged)`, `NODE_ENV !== 'production'`. */
export function devOnly(ctx: AnalysisContext, node: ts.Node): boolean {
  return ctx.flow.guards(node).some((g) => {
    const text = strip(ctx, g.condition).getText();
    let holds = g.whenTrue;
    if (/^!(?!=)/.test(text)) holds = !holds;
    if (/!==?/.test(text)) holds = !holds;
    if (/packaged|prod/i.test(text)) return !holds;
    return /dev(?!ice)|debug|\bserve\b/i.test(text) && holds;
  });
}

/** `<webview>` elements in Angular templates with the boolean preferences they enable or disable. */
export function webviewTags(ctx: AnalysisContext): { attr: (name: string) => boolean | undefined; location: ReturnType<AnalysisContext['location']> }[] {
  return ctx.templates.flatMap((tpl) => tpl.elements.filter((el) => el.name === 'webview').map((el) => {
    const plain = el.attributes.filter((a) => !a.bound);
    const prefs = new Map((plain.find((a) => a.name.toLowerCase() === 'webpreferences')?.value ?? '').split(',').map((p) => {
      const [k, v] = p.split('=').map((s) => s.trim().toLowerCase());
      return [k!, v === undefined || !['no', '0', 'false'].includes(v)] as const;
    }));
    return { attr: (name: string) => (plain.some((a) => a.name.toLowerCase() === name) ? true : prefs.get(name)), location: el.location };
  }));
}

// ---- Capacitor / Cordova configuration files

export interface ConfigValue {
  /** Dotted path, e.g. `server.cleartext`. */
  path: string;
  node: ts.Expression;
  file: string;
}

/**
 * Unconditional settings of `capacitor.config.{ts,js,json}`. Values inside a condition
 * (`...(process.env.LIVE && { server })`, `switch` / `if` reassignments) are left out: they are the
 * documented way to keep live-reload settings away from release builds.
 */
export function capacitorConfig(ctx: AnalysisContext): ConfigValue[] {
  const t = ctx.ts;
  const out: ConfigValue[] = [];
  for (const file of listed(ctx, '**/capacitor.config.{ts,js,json}')) {
    if (GENERATED.test(relative(ctx, file))) continue;
    const text = ctx.readFile(file);
    if (!text) continue;
    const sf = t.createSourceFile(file, text, t.ScriptTarget.Latest, true);
    const consts = new Map<string, ts.Expression>();
    const roots: { path: string[]; value: ts.Expression }[] = [];
    for (const s of sf.statements) {
      if (t.isVariableStatement(s)) for (const d of s.declarationList.declarations) if (t.isIdentifier(d.name) && d.initializer) consts.set(d.name.text, d.initializer);
      if (t.isExportAssignment(s)) roots.push({ path: [], value: s.expression });
      if (!t.isExpressionStatement(s)) continue;
      if (file.endsWith('.json')) roots.push({ path: [], value: s.expression });
      else if (t.isBinaryExpression(s.expression) && s.expression.operatorToken.kind === t.SyntaxKind.EqualsToken) {
        const left = s.expression.left.getText().replace(/[?!\s]/g, '');
        // `module.exports = config`, `config.server = {…}`
        if (/^(module\.)?exports(\.default)?$/.test(left)) roots.push({ path: [], value: s.expression.right });
        else if (/^\w+(\.\w+)+$/.test(left)) roots.push({ path: left.split('.').slice(1), value: s.expression.right });
      }
    }
    const walk = (value: ts.Expression, path: string[], depth = 0): void => {
      const e = strip(ctx, value);
      if (depth > 12) return;
      if (t.isIdentifier(e) && consts.has(e.text)) walk(consts.get(e.text)!, path, depth + 1);
      else if (t.isObjectLiteralExpression(e)) {
        for (const p of e.properties) {
          if (t.isSpreadAssignment(p)) walk(p.expression, path, depth + 1);
          else if (t.isPropertyAssignment(p) && (t.isIdentifier(p.name) || t.isStringLiteralLike(p.name))) walk(p.initializer, [...path, p.name.text], depth + 1);
          else if (t.isShorthandPropertyAssignment(p)) walk(p.name, [...path, p.name.text], depth + 1);
        }
      } else out.push({ path: path.join('.'), node: e, file });
    };
    for (const r of roots) walk(r.value, r.path);
  }
  return out;
}

/** Cordova `config.xml` files of the project (generated platform copies are skipped). */
export function cordovaConfigs(ctx: AnalysisContext): { file: string; text: string }[] {
  return listed(ctx, '**/config.xml')
    .filter((f) => !GENERATED.test(relative(ctx, f)))
    .map((file) => ({ file, text: ctx.readFile(file) ?? '' }))
    .filter((c) => /<widget\b/.test(c.text));
}

/** Release `AndroidManifest.xml` files (`src/main`) of committed native projects. */
export function androidManifests(ctx: AnalysisContext): { file: string; text: string }[] {
  return listed(ctx, '**/src/main/AndroidManifest.xml')
    .filter((f) => !/capacitor-cordova-android-plugins/.test(f))
    .map((file) => ({ file, text: ctx.readFile(file) ?? '' }));
}
