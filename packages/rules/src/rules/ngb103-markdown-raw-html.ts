import type * as ts from 'typescript';
import { confidenceRank, defineRule, type AnalysisContext, type RuleFinding } from '@ngbastion/plugin-api';
import { memberName, receiverOf, strip } from '../shared/common.js';
import { configBool, configEntry, configObject, fromLibrary, rawHtmlSinks, textLeaves, type Library } from '../shared/ui-libs.js';

const MARKED: Library = { modules: ['marked'], globals: ['marked'] };
const SHOWDOWN: Library = { modules: ['showdown'], globals: ['showdown'] };
const MARKDOWN_IT: Library = { modules: ['markdown-it'], globals: ['markdownit'] };
const REMARKABLE: Library = { modules: ['remarkable'] };
const COMMONMARK: Library = { modules: ['commonmark'], globals: ['commonmark'] };
const MICROMARK: Library = { modules: ['micromark'] };
const NGX_MARKDOWN: Library = { modules: ['ngx-markdown'] };

interface RawRender {
  certain: boolean;
  why: string;
  markdown: ts.Expression;
}

/** `new X(…)` / `x(…)` that created the renderer, plus later `.set(…)` option objects. */
function rendererOptions(ctx: AnalysisContext, recv: ts.Expression): { args: readonly ts.Expression[]; objects: ts.ObjectLiteralExpression[] } | undefined {
  const t = ctx.ts;
  const objects: ts.ObjectLiteralExpression[] = [];
  const collect = (e: ts.Expression | undefined) => {
    const o = configObject(ctx, e);
    if (o) objects.push(o);
  };
  const decl = ctx.symbols.declarationOf(recv);
  const start = strip(ctx, recv);
  const candidates: ts.Expression[] = [start];
  if (decl && (t.isVariableDeclaration(decl) || t.isPropertyDeclaration(decl))) {
    if (decl.initializer) candidates.push(decl.initializer);
    for (const a of ctx.index.assignments) if (ctx.symbols.declarationOf(a.left) === decl) candidates.push(a.right);
    for (const c of ctx.index.calls) {
      if (memberName(ctx, c.expression) === 'set' && ctx.symbols.declarationOf(receiverOf(ctx, c.expression)!) === decl) collect(c.arguments[0]);
    }
  }
  for (const c of candidates) {
    let e = strip(ctx, c);
    // new MarkdownIt(…).use(plugin).set({ html: true })
    while (t.isCallExpression(e) && ['use', 'set', 'enable', 'disable', 'configure'].includes(memberName(ctx, e.expression) ?? '')) {
      if (memberName(ctx, e.expression) === 'set') collect(e.arguments[0]);
      e = strip(ctx, receiverOf(ctx, e.expression)!);
    }
    if (t.isNewExpression(e) || t.isCallExpression(e)) {
      const args = e.arguments ?? [];
      args.forEach(collect);
      return { args, objects };
    }
  }
  return objects.length ? { args: [], objects } : undefined;
}

/** The call renders markdown and lets raw HTML through. */
function rawRender(ctx: AnalysisContext, e: ts.Expression): RawRender | undefined {
  const t = ctx.ts;
  if (!t.isCallExpression(e) || !e.arguments[0]) return undefined;
  const callee = strip(ctx, e.expression);
  const method = memberName(ctx, callee);
  const recv = receiverOf(ctx, callee);
  const markdown = e.arguments[0];
  const isTrue = (o: ts.ObjectLiteralExpression, key: string) => configBool(ctx, configEntry(ctx, o, key)) === true;

  if (!recv || method === 'parse' || method === 'parseInline') {
    const lib = fromLibrary(ctx, recv ?? callee, MARKED);
    if (lib) return { certain: lib.certain, why: 'marked does not sanitize its output', markdown };
  }
  if (!recv) {
    const lib = fromLibrary(ctx, callee, MICROMARK);
    const raw = lib && e.arguments.slice(1).map((a) => configObject(ctx, a)).some((o) => o && isTrue(o, 'allowDangerousHtml'));
    return lib && raw ? { certain: true, why: 'micromark runs with allowDangerousHtml: true', markdown } : undefined;
  }
  if (method === 'makeHtml') {
    const lib = fromLibrary(ctx, recv, SHOWDOWN);
    return lib && { certain: lib.certain, why: 'showdown does not sanitize its output', markdown };
  }
  if (method === 'render' || method === 'renderInline') {
    for (const [lib, name] of [[MARKDOWN_IT, 'markdown-it'], [REMARKABLE, 'remarkable']] as const) {
      const from = fromLibrary(ctx, recv, lib);
      const opts = from && rendererOptions(ctx, recv);
      if (!opts) continue;
      if (opts.objects.some((o) => isTrue(o, 'html'))) return { certain: from.certain, why: `${name} is configured with html: true`, markdown };
      const preset = opts.args[0] && ctx.symbols.constantString(opts.args[0]);
      if (name === 'markdown-it' && preset === 'commonmark' && !opts.objects.some((o) => configBool(ctx, configEntry(ctx, o, 'html')) === false)) {
        return { certain: from.certain, why: "the markdown-it 'commonmark' preset enables html: true", markdown };
      }
    }
    const cm = fromLibrary(ctx, recv, COMMONMARK);
    if (cm && !rendererOptions(ctx, recv)?.objects.some((o) => isTrue(o, 'safe'))) return { certain: cm.certain, why: 'the commonmark HtmlRenderer runs without safe: true', markdown };
  }
  if (method === 'parse') {
    const o = fromLibrary(ctx, recv, NGX_MARKDOWN) && configObject(ctx, e.arguments[1]);
    if (o && isTrue(o, 'disableSanitizer')) return { certain: true, why: 'MarkdownService.parse() is called with disableSanitizer: true', markdown };
  }
  return undefined;
}

export const ngb103 = defineRule({
  meta: {
    id: 'NGB103',
    name: 'Markdown rendered as trusted raw HTML',
    category: 'angular-xss',
    defaultSeverity: 'high',
    cwe: ['CWE-79'],
    docs: {
      description:
        'Reports markdown renderers that let raw HTML through when their output goes to `bypassSecurityTrustHtml()` or a raw DOM sink (`innerHTML`, `insertAdjacentHTML()`, …) without sanitization: `marked` and `showdown` (never sanitize), `markdown-it` / `remarkable` with `html: true`, the markdown-it `commonmark` preset, `commonmark` without `safe: true`, `micromark` with `allowDangerousHtml: true` and ngx-markdown `parse(…, { disableSanitizer: true })`.',
      rationale:
        'Markdown is a superset of HTML: `<img src=x onerror=…>` in a comment or README is valid markdown and is copied to the output unless the renderer escapes it. The step looks like formatting rather than HTML injection, so the trust bypass that follows is easily approved. The marked documentation warns that its output is not sanitized; showdown states the same.',
      patterns: [
        '`bypassSecurityTrustHtml(marked.parse(md))`, `el.innerHTML = converter.makeHtml(md)`, `insertAdjacentHTML`, `setHTMLUnsafe`, `Renderer2.setProperty(el, "innerHTML", …)`',
        'The rendered value is followed through variables, class properties, string concatenation and project functions or services that return it',
        'Renderer options are read from the constructor, factory, `.set({ … })` and shared constants',
        'Not reported: output bound to `[innerHTML]` (Angular sanitizes it), sanitized output (`DOMPurify.sanitize(marked.parse(md))`), constant markdown, and markdown-it with its default `html: false`',
      ],
      limitations: [
        'Rendered HTML passed through RxJS operators, callbacks or trust-bypass pipes is not followed; NGB101 reports such pipes.',
        'unified / remark / rehype pipelines are not modeled. ngx-markdown global settings and `[disableSanitizer]` are reported by NGB051.',
      ],
      falsePositives: [
        'Markdown that only your team writes (bundled documentation, release notes served from your repository) is not attacker-controlled; document an exception.',
        'Renderers hardened by a custom plugin or extension that escapes HTML are still reported.',
      ],
      remediation:
        'Bind the rendered HTML with `[innerHTML]` and let Angular sanitize it, or sanitize the output (not the markdown) with DOMPurify before trusting it. Keep markdown-it at `html: false`.',
      example: {
        unsafe: `this.html = this.sanitizer.bypassSecurityTrustHtml(marked.parse(comment.body) as string);`,
        safe: `this.html = marked.parse(comment.body) as string; // <div [innerHTML]="html"> is sanitized by Angular`,
      },
      references: [
        { title: 'Marked — output is not sanitized', url: 'https://marked.js.org/' },
        { title: "Showdown — Markdown's XSS vulnerability", url: "https://github.com/showdownjs/showdown/wiki/Markdown's-XSS-Vulnerability-(and-how-to-mitigate-it)" },
        { title: 'markdown-it — options and presets', url: 'https://github.com/markdown-it/markdown-it' },
        { title: 'micromark — Security', url: 'https://github.com/micromark/micromark#security' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    for (const sink of rawHtmlSinks(ctx)) {
      const render = textLeaves(ctx, sink.value, { calls: true }).map((e) => ({ e, r: rawRender(ctx, e) })).find((x) => x.r);
      if (!render?.r) continue;
      if (ctx.taint.trace(render.r.markdown).constant) continue;
      // NGB001 / NGB003 already report the same sink with a usable source trace.
      if (ctx.taint.trace(sink.value, { context: 'html' }).flows.some((f) => confidenceRank(f.confidence) >= confidenceRank('medium'))) continue;
      findings.push({
        node: sink.node,
        message: `Rendered markdown reaches ${sink.what} without sanitization, and ${render.r.why}: HTML in the markdown runs in the application.`,
        confidence: render.r.certain ? 'medium' : 'low',
        evidenceKind: 'pattern',
        evidence: [`rendered at line ${ctx.location(render.e).line}: ${render.e.getText().replace(/\s+/g, ' ').slice(0, 80)}`, render.r.why],
      });
    }
    return findings;
  },
});
