import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type Confidence, type RuleFinding, type Severity } from '@ngbastion/plugin-api';
import { importedFrom, memberName, receiverOf, strip } from '../shared/common.js';
import { objectProp } from '../shared/http.js';
import { configBool, configEntry, configObject, fromLibrary, typedConfigs, valueDeclaration, type FoundConfig, type Library } from '../shared/ui-libs.js';

const DOMPURIFY: Library = { modules: ['dompurify', 'isomorphic-dompurify'], globals: ['DOMPurify'] };
const NG_DOMPURIFY = ['@taiga-ui/dompurify', '@tinkoff/ng-dompurify'];

interface Issue {
  node: ts.Node;
  option: string;
  problem: string;
  severity: Severity;
}

const TAGS: Record<string, { why: string; severity: Severity }> = {
  script: { why: 'scripts in the input run', severity: 'high' },
  iframe: { why: 'the input can embed any site in a frame', severity: 'medium' },
  frame: { why: 'the input can embed any site in a frame', severity: 'medium' },
  object: { why: 'the input can embed external documents', severity: 'medium' },
  embed: { why: 'the input can embed external documents', severity: 'medium' },
  base: { why: 'the input can redirect every relative URL of the page', severity: 'medium' },
  link: { why: 'the input can load external style sheets', severity: 'medium' },
  meta: { why: 'the input can redirect the page (http-equiv="refresh")', severity: 'medium' },
};
const URL_ATTRIBUTES = /^(href|src|xlink:href|action|formaction|data)$/i;

/** Constant strings of an array option, spreads included; `'all'` for a function that allows everything. */
function listed(ctx: AnalysisContext, value: ts.Expression | undefined, depth = 0): { node: ts.Node; text: string }[] | 'all' {
  const t = ctx.ts;
  if (!value || depth > 3) return [];
  const v = strip(ctx, value);
  if (t.isIdentifier(v)) {
    const d = valueDeclaration(ctx, v);
    return d && t.isVariableDeclaration(d) ? listed(ctx, d.initializer, depth + 1) : [];
  }
  if (t.isArrowFunction(v) && v.body.kind === t.SyntaxKind.TrueKeyword) return 'all';
  if (!t.isArrayLiteralExpression(v)) return [];
  return v.elements.flatMap((e) => {
    if (t.isSpreadElement(e)) {
      const inner = listed(ctx, e.expression, depth + 1);
      return inner === 'all' ? [] : inner;
    }
    const text = ctx.symbols.constantString(e);
    return text === undefined ? [] : [{ node: e, text }];
  });
}

/** The regular expression accepts `javascript:` (DOMPurify tests the attribute value against it). */
function allowsJavascript(ctx: AnalysisContext, value: ts.Expression | undefined): boolean {
  const t = ctx.ts;
  let v = value && strip(ctx, value);
  if (v && t.isIdentifier(v)) {
    const d = valueDeclaration(ctx, v);
    v = d && t.isVariableDeclaration(d) && d.initializer ? strip(ctx, d.initializer) : undefined;
  }
  if (!v || !t.isRegularExpressionLiteral(v)) return false;
  const end = v.text.lastIndexOf('/');
  try {
    return new RegExp(v.text.slice(1, end), v.text.slice(end + 1).replace(/[gy]/g, '')).test('javascript:x');
  } catch {
    return false;
  }
}

function issues(ctx: AnalysisContext, cfg: ts.ObjectLiteralExpression): Issue[] {
  const out: Issue[] = [];
  const add = (node: ts.Node, option: string, problem: string, severity: Severity) => out.push({ node, option, problem, severity });

  for (const option of ['ADD_TAGS', 'ALLOWED_TAGS']) {
    const entry = configEntry(ctx, cfg, option);
    const tags = listed(ctx, entry?.value);
    if (tags === 'all') add(entry!.node, option, 'every element, including <script>, is allowed', 'high');
    else for (const { node, text } of tags) {
      const tag = Object.hasOwn(TAGS, text.toLowerCase()) ? TAGS[text.toLowerCase()] : undefined;
      if (tag) add(node, option, `<${text.toLowerCase()}> is allowed: ${tag.why}`, tag.severity);
    }
  }
  for (const option of ['ADD_ATTR', 'ALLOWED_ATTR']) {
    const entry = configEntry(ctx, cfg, option);
    const attrs = listed(ctx, entry?.value);
    if (attrs === 'all') add(entry!.node, option, 'every attribute, including event handlers, is allowed', 'high');
    else for (const { node, text } of attrs) {
      if (/^on[a-z]+$/i.test(text)) add(node, option, `event handler attribute '${text}' is allowed: the input can run script`, 'high');
      else if (/^srcdoc$/i.test(text)) add(node, option, "'srcdoc' is allowed: its nested document is not sanitized", 'high');
    }
  }
  const uriSafe = configEntry(ctx, cfg, 'ADD_URI_SAFE_ATTR');
  const safeAttrs = listed(ctx, uriSafe?.value);
  if (safeAttrs !== 'all') for (const { node, text } of safeAttrs) {
    if (URL_ATTRIBUTES.test(text)) add(node, 'ADD_URI_SAFE_ATTR', `'${text}' is exempt from the URL check: javascript: URLs are kept`, 'high');
  }
  const uri = configEntry(ctx, cfg, 'ALLOWED_URI_REGEXP');
  if (allowsJavascript(ctx, uri?.value)) add(uri!.node, 'ALLOWED_URI_REGEXP', 'the pattern accepts javascript: URLs', 'high');

  const flag = (option: string, bad: boolean, problem: string, severity: Severity) => {
    const entry = configEntry(ctx, cfg, option);
    if (configBool(ctx, entry) === bad) add(entry!.node, option, problem, severity);
  };
  flag('SAFE_FOR_XML', false, 'protection against markup hidden in comments and attribute values is off (mutation XSS)', 'medium');
  flag('ALLOW_UNKNOWN_PROTOCOLS', true, 'links may use any URL scheme except script and data schemes, including handlers of installed applications', 'low');
  flag('SANITIZE_DOM', false, 'DOM clobbering protection is off', 'low');
  return out;
}

/** Configuration objects that reach DOMPurify. */
function configs(ctx: AnalysisContext): (FoundConfig & { certain: boolean; via: string })[] {
  const t = ctx.ts;
  const out: (FoundConfig & { certain: boolean; via: string })[] = [];
  for (const call of ctx.index.calls) {
    const name = memberName(ctx, call.expression);
    if (name !== 'sanitize' && name !== 'setConfig') continue;
    const object = configObject(ctx, call.arguments[name === 'sanitize' ? 1 : 0]);
    const lib = object && fromLibrary(ctx, receiverOf(ctx, call.expression)!, DOMPURIFY);
    if (object && lib) out.push({ object, certain: lib.certain, via: `DOMPurify.${name}()` });
  }
  // { provide: DOMPURIFY_CONFIG, useValue: { … } }
  const visit = (n: ts.Node): void => {
    if (t.isObjectLiteralExpression(n)) {
      const token = objectProp(ctx, n, 'provide');
      if (token && importedFrom(ctx, strip(ctx, token), NG_DOMPURIFY, 'DOMPURIFY_CONFIG')) {
        const object = configObject(ctx, objectProp(ctx, n, 'useValue'));
        if (object) out.push({ object, certain: true, via: 'DOMPURIFY_CONFIG provider' });
      }
    }
    t.forEachChild(n, visit);
  };
  for (const sf of ctx.sourceFiles) if (sf.text.includes('DOMPURIFY_CONFIG')) visit(sf);
  for (const c of typedConfigs(ctx, DOMPURIFY)) out.push({ ...c, certain: true, via: 'DOMPurify Config object' });
  return out;
}

export const ngb102 = defineRule({
  meta: {
    id: 'NGB102',
    name: 'Weakened DOMPurify configuration',
    category: 'angular-xss',
    defaultSeverity: 'high',
    cwe: ['CWE-79', 'CWE-183'],
    docs: {
      description:
        'Reports DOMPurify options that re-allow what the sanitizer exists to remove: script or embedding elements in `ADD_TAGS` / `ALLOWED_TAGS`, `on*` and `srcdoc` attributes in `ADD_ATTR` / `ALLOWED_ATTR`, an `ALLOWED_URI_REGEXP` that accepts `javascript:`, URL attributes in `ADD_URI_SAFE_ATTR`, `SAFE_FOR_XML: false`, `ALLOW_UNKNOWN_PROTOCOLS: true` and `SANITIZE_DOM: false`.',
      rationale:
        'Code review and scanners treat `DOMPurify.sanitize()` as proof that HTML is safe, and Angular applications usually hand the result to `bypassSecurityTrustHtml()`. One option copied from an answer about embedding a video can make that proof wrong: the DOMPurify documentation marks these options as XSS risks.',
      patterns: [
        '`DOMPurify.sanitize(html, { … })`, `DOMPurify.setConfig({ … })` and instances from `createDOMPurify(window)`, imported from `dompurify` / `isomorphic-dompurify`; the options may be a shared `const`, a class property, or use spreads',
        'Objects annotated with the `Config` type of `dompurify`, and `{ provide: DOMPURIFY_CONFIG, useValue }` of `@taiga-ui/dompurify` / `@tinkoff/ng-dompurify`',
        'High: `script` element, `on*` / `srcdoc` attribute, allow-everything callbacks, `javascript:` accepted by `ALLOWED_URI_REGEXP` (the pattern is evaluated) or through `ADD_URI_SAFE_ATTR`',
        'Medium: `iframe`, `object`, `embed`, `base`, `link`, `meta` elements; `SAFE_FOR_XML: false`. Low: `ALLOW_UNKNOWN_PROTOCOLS: true`, `SANITIZE_DOM: false`',
      ],
      limitations: [
        'Restrictions added in hooks (`addHook("uponSanitizeElement", …)`, for example an iframe host allowlist) are not evaluated.',
        'Callback forms of `ADD_TAGS` / `ADD_ATTR` are reported only when they always return `true`; `CUSTOM_ELEMENT_HANDLING` is not evaluated.',
        'Options built at runtime are not evaluated.',
      ],
      falsePositives: [
        'An allowed `iframe` whose `src` is restricted to trusted hosts by a hook is reported (medium); document an exception that names the hook.',
      ],
      remediation:
        'Use the defaults, or narrow them (`ALLOWED_TAGS: ["b", "i", "a"]`, `USE_PROFILES: { html: true }`). For embeds, allow `iframe` only together with an `uponSanitizeElement` hook that checks the host, or render a component from a validated video ID instead of HTML. Never allow `script` or event handler attributes.',
      example: {
        unsafe: `DOMPurify.sanitize(html, { ADD_TAGS: ['script', 'iframe'], ADD_ATTR: ['onclick'] });`,
        safe: `DOMPurify.sanitize(html, { USE_PROFILES: { html: true }, ADD_ATTR: ['target'] });`,
      },
      references: [
        { title: 'DOMPurify — Can I configure DOMPurify?', url: 'https://github.com/cure53/DOMPurify#can-i-configure-dompurify' },
        { title: 'DOMPurify — Security goals & threat model', url: 'https://github.com/cure53/DOMPurify/wiki/Security-Goals-&-Threat-Model' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    const seen = new Set<ts.Node>();
    for (const c of configs(ctx)) {
      for (const i of issues(ctx, c.object)) {
        if (seen.has(i.node)) continue;
        seen.add(i.node);
        const confidence: Confidence = c.certain ? 'high' : 'medium';
        findings.push({
          node: i.node,
          message: `DOMPurify ${i.option} weakens sanitization: ${i.problem}.`,
          confidence,
          severity: i.severity,
          evidenceKind: 'pattern',
          evidence: [`option ${i.option}`, `used by ${c.via}`, ...(c.certain ? [] : ['DOMPurify identified by its global name only'])],
        });
      }
    }
    return findings;
  },
});
