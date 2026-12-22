import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type RuleFinding } from '@ngbastion/plugin-api';
import { memberName, receiverOf, strip } from '../shared/common.js';
import { configBool, configEntry, configObject, fromLibrary, importsLibrary, untrustedHtml, type Library } from '../shared/ui-libs.js';

const SWEETALERT: Library = { modules: ['sweetalert2'], globals: ['Swal', 'Sweetalert2'] };
const BOOTSTRAP: Library = { modules: ['bootstrap'], globals: ['bootstrap'] };
const JQUERY: Library = { modules: ['jquery'], globals: ['$', 'jQuery'] };
const TIPPY: Library = { modules: ['tippy.js'], globals: ['tippy'] };
const TOASTIFY: Library = { modules: ['toastify-js'], globals: ['Toastify'] };
const HIGHCHARTS: Library = { modules: ['highcharts', 'highcharts-angular'], globals: ['Highcharts'] };
const PRIMENG: Library = { modules: ['primeng'] };

/** SweetAlert2 parameters that are written with innerHTML (`text` / `titleText` are not). */
const SWAL_HTML = ['html', 'title', 'footer', 'iconHtml', 'loaderHtml', 'closeButtonHtml', 'confirmButtonText', 'denyButtonText', 'cancelButtonText'];

function sweetAlert(ctx: AnalysisContext, call: ts.CallExpression): RuleFinding[] {
  const method = memberName(ctx, call.expression);
  if (method !== 'fire' && method !== 'update') return [];
  const lib = fromLibrary(ctx, receiverOf(ctx, call.expression)!, SWEETALERT);
  if (!lib) return [];
  const [a0, a1] = call.arguments;
  const options = configObject(ctx, a0);
  if (!options) return [...untrustedHtml(ctx, call, a0, 'SweetAlert2 title', lib), ...untrustedHtml(ctx, call, a1, 'SweetAlert2 html', lib)].slice(0, 1);
  return SWAL_HTML.flatMap((key) => {
    const entry = configEntry(ctx, options, key);
    return entry ? untrustedHtml(ctx, entry.node, entry.value, `SweetAlert2 '${key}'`, lib) : [];
  });
}

/** `new Tooltip(el, { html: true, sanitize: false, title })`, `$(el).popover({ … })`. */
function bootstrapOverlay(ctx: AnalysisContext, node: ts.CallExpression | ts.NewExpression): RuleFinding[] {
  const t = ctx.ts;
  const callee = strip(ctx, node.expression);
  const name = t.isIdentifier(callee) ? ctx.symbols.typeOrigin(callee)?.name ?? callee.text : memberName(ctx, callee);
  let lib: { certain: boolean } | undefined;
  let options: ts.ObjectLiteralExpression | undefined;
  if (t.isNewExpression(node)) {
    if (!/^(Tooltip|Popover)$/.test(memberName(ctx, callee) ?? name ?? '')) return [];
    lib = fromLibrary(ctx, callee, BOOTSTRAP);
    options = configObject(ctx, node.arguments?.[1]);
  } else if (name === 'getOrCreateInstance') {
    lib = fromLibrary(ctx, receiverOf(ctx, callee)!, BOOTSTRAP);
    options = configObject(ctx, node.arguments[1]);
  } else if (name === 'tooltip' || name === 'popover') {
    const recv = receiverOf(ctx, callee);
    lib = recv && fromLibrary(ctx, recv, JQUERY);
    options = configObject(ctx, node.arguments[0]);
  }
  if (!lib || !options || configBool(ctx, configEntry(ctx, options, 'html')) !== true) return [];
  const sanitize = configEntry(ctx, options, 'sanitize');
  if (configBool(ctx, sanitize) !== false) return [];
  const evidence = ['html: true', 'sanitize: false disables the built-in Bootstrap sanitizer'];
  const traced = ['title', 'content'].flatMap((key) => untrustedHtml(ctx, configEntry(ctx, options, key)?.node ?? node, configEntry(ctx, options, key)?.value, `Bootstrap '${key}'`, { ...lib, evidence }));
  if (traced.length) return traced;
  const values = ['title', 'content'].map((key) => configEntry(ctx, options, key)).filter((e) => !!e);
  if (values.length && values.every((e) => e.value && ctx.taint.trace(e.value).constant)) return [];
  return [{
    node: sanitize!.node,
    message: 'Bootstrap tooltip / popover renders HTML with sanitize: false; markup in the title, content or data-bs-* attributes runs as is.',
    confidence: lib.certain ? 'medium' : 'low',
    severity: 'medium',
    evidenceKind: 'pattern',
    evidence,
  }];
}

function otherCalls(ctx: AnalysisContext, call: ts.CallExpression): RuleFinding[] {
  const callee = strip(ctx, call.expression);
  if (!ctx.ts.isIdentifier(callee)) return [];
  const check = (lib: Library, options: ts.ObjectLiteralExpression | undefined, flag: string, on: boolean, key: string, label: string): RuleFinding[] => {
    if (!options || configBool(ctx, configEntry(ctx, options, flag)) !== on) return [];
    const from = fromLibrary(ctx, callee, lib);
    const entry = configEntry(ctx, options, key);
    return from && entry ? untrustedHtml(ctx, entry.node, entry.value, label, { ...from, evidence: [`${flag}: ${on}`] }) : [];
  };
  return [
    ...check(TIPPY, configObject(ctx, call.arguments[1]), 'allowHTML', true, 'content', "Tippy.js 'content'"),
    ...check(TOASTIFY, configObject(ctx, call.arguments[0]), 'escapeMarkup', false, 'text', "Toastify 'text'"),
  ];
}

/** `{ label: value, escape: false }` menu items and `<… [pTooltip]="value" [escape]="false">`. */
function primeNg(ctx: AnalysisContext): RuleFinding[] {
  const t = ctx.ts;
  const out: RuleFinding[] = [];
  if (!importsLibrary(ctx, PRIMENG)) return out;
  for (const sf of ctx.sourceFiles) {
    if (!importsLibrary(ctx, PRIMENG, sf) || !sf.text.includes('escape')) continue;
    const visit = (n: ts.Node): void => {
      if (t.isObjectLiteralExpression(n) && configBool(ctx, configEntry(ctx, n, 'escape')) === false) {
        const label = configEntry(ctx, n, 'label');
        if (label) out.push(...untrustedHtml(ctx, label.node, label.value, "PrimeNG menu item 'label'", { evidence: ['escape: false'] }));
      }
      t.forEachChild(n, visit);
    };
    visit(sf);
  }
  for (const tpl of ctx.templates) {
    for (const el of tpl.elements) {
      const text = el.attributes.find((a) => a.bound && a.name === 'pTooltip' && !/^\s*(['"`])[^'"`$]*\1\s*$/.test(a.value));
      const escape = el.attributes.find((a) => a.bound && a.name === 'escape' && a.value.trim() === 'false');
      if (!text || !escape) continue;
      out.push({
        location: escape.location,
        message: `PrimeNG tooltip on <${el.name}> renders '${text.value.trim().slice(0, 60)}' as HTML ([escape]="false" writes it to innerHTML).`,
        confidence: 'medium',
        severity: 'medium',
        evidenceKind: 'pattern',
        evidence: [`template of ${tpl.component}`, '[escape]="false" disables escaping; Angular does not sanitize directive inputs'],
      });
    }
  }
  return out;
}

export const ngb105 = defineRule({
  meta: {
    id: 'NGB105',
    name: 'Untrusted HTML in UI components',
    category: 'angular-xss',
    defaultSeverity: 'high',
    cwe: ['CWE-79'],
    docs: {
      description:
        'Traces untrusted data into dialog, tooltip and toast options that third-party components write to `innerHTML`: SweetAlert2 `html` / `title` / `footer`, Bootstrap tooltips and popovers with `html: true` and `sanitize: false`, Tippy.js with `allowHTML: true`, Toastify with `escapeMarkup: false` and PrimeNG menu items with `escape: false`. Settings that turn a built-in filter off (Bootstrap `sanitize: false`, PrimeNG `[escape]="false"`, `Highcharts.AST.bypassHTMLFiltering = true`) are reported as patterns with medium severity.',
      rationale:
        'Angular only sanitizes its own template bindings. Libraries that build their own DOM receive the raw string, and an option called `html` or `title` hides that it is an HTML sink. SweetAlert2 documents that it does not sanitize; its `title` accepts HTML as well, so `Swal.fire(`Welcome ${name}`)` is enough for XSS.',
      patterns: [
        '`Swal.fire({ html | title | footer | iconHtml | …ButtonText: v })`, `Swal.fire(title, html)`, `Swal.update(…)`, and instances from `Swal.mixin()`',
        '`new bootstrap.Tooltip | Popover(el, { html: true, sanitize: false, title, content })`, `getOrCreateInstance()` and the jQuery plugins `$(el).tooltip()` / `.popover()`; without a traced source: medium severity unless the content is constant',
        '`tippy(target, { allowHTML: true, content: v })`, `Toastify({ escapeMarkup: false, text: v })`, PrimeNG `{ label: v, escape: false }`',
        'PrimeNG `[pTooltip]="v" [escape]="false"` and `Highcharts.AST.bypassHTMLFiltering = true`',
        'Not reported: values passed through an `escape…` / `sanitize…` function or DOMPurify, `text` / `titleText` options, and ngx-toastr `enableHtml` (ngx-toastr sanitizes the message with Angular\'s DomSanitizer)',
      ],
      limitations: [
        'Wrapper components (`<swal [html]>`), data attributes (`data-bs-title`) and defaults set globally are not analyzed.',
        'Highcharts `useHTML` content is filtered by Highcharts 9+ and is not reported; older versions are not distinguished.',
      ],
      falsePositives: [
        'HTTP responses from your own backend that never contain user-entered text are reported with medium confidence.',
      ],
      remediation:
        'Use the text options (`text`, `titleText`), keep `sanitize` / `escape` / `escapeMarkup` at their defaults, and sanitize with DOMPurify when formatted content is needed. For Highcharts, extend `AST.allowedTags` / `AST.allowedAttributes` instead of bypassing the filter.',
      example: {
        unsafe: `Swal.fire({ title: 'Search', html: \`No results for <b>\${this.route.snapshot.queryParams['q']}</b>\` });`,
        safe: `Swal.fire({ title: 'Search', text: \`No results for \${this.route.snapshot.queryParams['q']}\` });`,
      },
      references: [
        { title: 'SweetAlert2 — html parameter is not sanitized', url: 'https://sweetalert2.github.io/' },
        { title: 'Bootstrap — Sanitizer', url: 'https://getbootstrap.com/docs/5.3/getting-started/javascript/#sanitizer' },
        { title: 'Highcharts — AST.bypassHTMLFiltering', url: 'https://api.highcharts.com/class-reference/Highcharts.AST' },
        { title: 'Tippy.js — allowHTML', url: 'https://atomiks.github.io/tippyjs/v6/all-props/#allowhtml' },
        { title: 'Toastify — escapeMarkup', url: 'https://github.com/apvarun/toastify-js' },
        { title: 'PrimeNG — Tooltip', url: 'https://primeng.org/tooltip' },
      ],
    },
  },
  wholeProgram: true,
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    for (const call of ctx.index.calls) findings.push(...sweetAlert(ctx, call), ...bootstrapOverlay(ctx, call), ...otherCalls(ctx, call));
    for (const n of ctx.index.newExpressions) findings.push(...bootstrapOverlay(ctx, n));
    for (const a of ctx.index.assignments) {
      if (memberName(ctx, a.left) !== 'bypassHTMLFiltering' || strip(ctx, a.right).kind !== ctx.ts.SyntaxKind.TrueKeyword) continue;
      const lib = fromLibrary(ctx, receiverOf(ctx, a.left)!, HIGHCHARTS);
      if (!lib) continue;
      findings.push({
        node: a,
        message: 'Highcharts.AST.bypassHTMLFiltering = true turns off the HTML filter for every chart: markup in series names, labels and tooltips runs as is.',
        confidence: lib.certain ? 'high' : 'medium',
        severity: 'medium',
        evidenceKind: 'pattern',
        evidence: ['bypassHTMLFiltering disables the Highcharts element and attribute allowlist'],
      });
    }
    findings.push(...primeNg(ctx));
    return findings;
  },
});
