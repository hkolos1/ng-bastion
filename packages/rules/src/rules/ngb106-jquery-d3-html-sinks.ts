import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type RuleFinding } from '@ngbastion/plugin-api';
import { constantPrefix, memberName, receiverOf, strip } from '../shared/common.js';
import { fromLibrary, untrustedHtml, type Library } from '../shared/ui-libs.js';

const JQUERY: Library = { modules: ['jquery'], globals: ['$', 'jQuery'] };
const D3: Library = { modules: ['d3', 'd3-selection', 'd3-transition'], globals: ['d3'] };
/** jQuery methods that parse string arguments as HTML. */
const JQUERY_METHODS = new Set(['html', 'append', 'prepend', 'after', 'before', 'replaceWith', 'wrap', 'wrapAll', 'wrapInner']);
/** `.append()` accepts several arguments; `.html()` and the others use the first. */
const VARIADIC = new Set(['append', 'prepend', 'after', 'before']);

/** `$(value)` parses HTML only when the string starts with `<` (jQuery 1.9+). */
function canStartWithTag(ctx: AnalysisContext, value: ts.Expression): boolean {
  const prefix = constantPrefix(ctx, value)?.trimStart();
  return !prefix || prefix.startsWith('<');
}

export const ngb106 = defineRule({
  meta: {
    id: 'NGB106',
    name: 'Untrusted HTML in jQuery or D3',
    category: 'angular-xss',
    defaultSeverity: 'high',
    cwe: ['CWE-79'],
    docs: {
      description:
        'Traces untrusted data (URL parameters, postMessage data, HTTP responses, storage, user input) into jQuery and D3 methods that parse strings as HTML: `$(html)`, `.html()`, `.append()`, `.prepend()`, `.after()`, `.before()`, `.replaceWith()`, `.wrap*()`, `$.parseHTML()` and D3 `selection.html()`.',
      rationale:
        'jQuery plugins and D3 charts in Angular applications work on elements outside the template, so Angular sanitization never sees the values. jQuery is more dangerous than `innerHTML`: it also executes `<script>` elements contained in the string. D3 `html()` sets `innerHTML`, which runs `<img onerror>` payloads in tooltips and labels.',
      patterns: [
        '`$(sel).html(v)`, `.append(v, …)`, `.prepend`, `.after`, `.before`, `.replaceWith`, `.wrap`, `.wrapAll`, `.wrapInner` on jQuery objects, including chains and variables',
        '`$(v)` / `jQuery(v)` when the string can start with a tag, `$.parseHTML(v)`',
        '`d3.select(el).html(v)` and `.html((d) => …)` callbacks, also on `d3-selection` selections',
        'jQuery and D3 are identified by import or type; an ambient `declare const $: any` lowers confidence by one level',
        'Not reported: `.text(v)`, jQuery objects and DOM nodes as arguments, values passed through an `escape…` / `sanitize…` function or DOMPurify, and `$` from other libraries (cheerio)',
      ],
      limitations: [
        'Data bound with D3 `.data(rows)` and read in the callback parameter is not traced.',
        '`.attr("onclick", …)`, `.attr("href", …)` and `.load(url)` are not covered.',
        'jQuery objects held in untyped fields that are assigned later are not recognized.',
      ],
      falsePositives: [
        'Validation in a project function whose name does not contain `escape` / `sanitize` is not recognized; list it in `trustedSanitizers`.',
      ],
      remediation:
        'Set text with `.text(v)` and build elements separately (`$("<b>").text(name)`), or sanitize with DOMPurify first. Prefer Angular templates over manual DOM construction.',
      example: {
        unsafe: `$('#greeting').html('Hello ' + this.route.snapshot.queryParams['name']);`,
        safe: `$('#greeting').text('Hello ' + this.route.snapshot.queryParams['name']);`,
      },
      references: [
        { title: 'jQuery API — .html()', url: 'https://api.jquery.com/html/' },
        { title: 'jQuery API — jQuery( html )', url: 'https://api.jquery.com/jQuery/' },
        { title: 'D3 — selection.html', url: 'https://d3js.org/d3-selection/modifying#selection_html' },
        { title: 'OWASP DOM XSS prevention', url: 'https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html' },
      ],
    },
  },
  analyze(ctx) {
    const t = ctx.ts;
    const findings: RuleFinding[] = [];
    for (const call of ctx.index.calls) {
      const arg = call.arguments[0];
      if (!arg) continue;
      const callee = strip(ctx, call.expression);
      const name = memberName(ctx, callee);
      const recv = receiverOf(ctx, callee);

      // $(html)
      if (t.isIdentifier(callee) || (name && /^(\$|jQuery)$/.test(name))) {
        if (!canStartWithTag(ctx, arg)) continue;
        const lib = fromLibrary(ctx, callee, JQUERY);
        if (!lib || (t.isIdentifier(callee) && fromLibrary(ctx, arg, JQUERY))) continue;
        findings.push(...untrustedHtml(ctx, call, arg, 'jQuery $()', {
          ...lib,
          // $(location.hash) starts with '#': a selector, never HTML.
          skip: (f) => f.source.description === 'location.hash' && !f.steps.some((s) => /\.(slice|substring|substr|replace|split)\(\)|decode/.test(s.description)),
        }));
        continue;
      }
      if (!name || !recv) continue;
      if (name === 'parseHTML') {
        const lib = fromLibrary(ctx, recv, JQUERY);
        if (lib) findings.push(...untrustedHtml(ctx, call, arg, '$.parseHTML()', lib));
        continue;
      }
      if (!JQUERY_METHODS.has(name)) continue;
      const jq = fromLibrary(ctx, recv, JQUERY);
      const lib = jq ?? (name === 'html' ? fromLibrary(ctx, recv, D3) : undefined);
      if (!lib) continue;
      for (const a of VARIADIC.has(name) ? call.arguments : [arg]) {
        if (jq && fromLibrary(ctx, a, JQUERY)) continue; // $('<b>').text(v): already a jQuery object
        const found = untrustedHtml(ctx, call, a, `${jq ? 'jQuery' : 'D3'} .${name}()`, lib);
        findings.push(...found);
        if (found.length) break;
      }
    }
    return findings;
  },
});
