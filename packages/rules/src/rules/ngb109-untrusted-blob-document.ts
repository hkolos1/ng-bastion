import type * as ts from 'typescript';
import { defineRule, lowerConfidence, type AnalysisContext, type RuleFinding } from '@ngbastion/plugin-api';
import { memberName, receiverOf, strip } from '../shared/common.js';
import { configEntry, configObject, untrustedHtml } from '../shared/ui-libs.js';

/** MIME types that browsers open as a document which can run script. */
const ACTIVE = /^\s*(text\/html|application\/xhtml\+xml|image\/svg\+xml|text\/xml|application\/xml)\b/i;

/** `URL.createObjectURL(…)` calls that receive this blob (directly or through a variable). */
function objectUrls(ctx: AnalysisContext, blob: ts.NewExpression): ts.CallExpression[] {
  const t = ctx.ts;
  let holder: ts.Node = blob.parent;
  while (t.isParenthesizedExpression(holder) || t.isAsExpression(holder)) holder = holder.parent;
  const decl = t.isVariableDeclaration(holder) || t.isPropertyDeclaration(holder) ? holder
    : t.isBinaryExpression(holder) && holder.right.pos <= blob.pos ? ctx.symbols.declarationOf(holder.left) : undefined;
  return ctx.index.calls.filter((c) => {
    const arg = c.arguments[0] && strip(ctx, c.arguments[0]);
    if (!arg || memberName(ctx, c.expression) !== 'createObjectURL' || memberName(ctx, receiverOf(ctx, c.expression)!) === 'prototype') return false;
    return arg === blob || (!!decl && ctx.symbols.declarationOf(arg) === decl);
  });
}

type Use = 'document' | 'passive' | 'unknown';

/** How the object URL is used in the function that creates it. */
function useOf(ctx: AnalysisContext, url: ts.CallExpression): Use {
  const t = ctx.ts;
  const scope = ctx.flow.enclosingFunction(url) ?? url.getSourceFile();
  let holder: ts.Node = url.parent;
  while (t.isParenthesizedExpression(holder) || t.isAsExpression(holder)) holder = holder.parent;
  const decl = t.isVariableDeclaration(holder) ? holder : t.isBinaryExpression(holder) ? ctx.symbols.declarationOf(holder.left) : undefined;
  const isUrl = (e: ts.Expression | undefined) => {
    const x = e && strip(ctx, e);
    return !!x && (x === url || (!!decl && ctx.symbols.declarationOf(x) === decl));
  };
  let use: Use = 'unknown';
  let download = false;
  let sandbox: string | undefined;
  const visit = (n: ts.Node): void => {
    if (t.isBinaryExpression(n) && n.operatorToken.kind === t.SyntaxKind.EqualsToken) {
      const prop = memberName(ctx, n.left);
      if (prop === 'download') download = true;
      if ((prop === 'src' || prop === 'data' || prop === 'href') && isUrl(n.right)) {
        const target = ctx.symbols.typeOrigin(receiverOf(ctx, n.left)!)?.name ?? '';
        use = /^HTML(Image|Video|Audio|Media|Source|Link)Element$/.test(target) ? 'passive' : 'document';
      }
      if (prop === 'location' && isUrl(n.right)) use = 'document';
    }
    if (t.isCallExpression(n)) {
      const name = memberName(ctx, n.expression) ?? n.expression.getText();
      const key = n.arguments[0] && ctx.symbols.constantString(n.arguments[0]);
      if (name === 'setAttribute' && key === 'download') download = true;
      if (name === 'setAttribute' && key === 'sandbox') sandbox = (n.arguments[1] && ctx.symbols.constantString(n.arguments[1])) ?? 'allow-same-origin';
      if (name === 'add' && memberName(ctx, receiverOf(ctx, n.expression)!) === 'sandbox') sandbox = n.arguments.map((a) => ctx.symbols.constantString(a) ?? 'allow-same-origin').join(' ');
      if (/^(open|assign|replace|bypassSecurityTrustResourceUrl)$/.test(name) && isUrl(n.arguments[0])) use = 'document';
    }
    t.forEachChild(n, visit);
  };
  visit(scope);
  return download || (sandbox !== undefined && !/allow-same-origin/.test(sandbox)) ? 'passive' : use;
}

export const ngb109 = defineRule({
  meta: {
    id: 'NGB109',
    name: 'Untrusted document in a same-origin Blob URL',
    category: 'angular-xss',
    defaultSeverity: 'high',
    cwe: ['CWE-79'],
    docs: {
      description:
        'Traces untrusted data into `new Blob([…], { type })` objects with an active document type (`text/html`, `application/xhtml+xml`, `image/svg+xml`, XML) that are turned into a URL with `URL.createObjectURL()`, the usual way to build print previews, report windows and email previews.',
      rationale:
        'A blob URL has the origin of the page that created it. HTML or SVG opened from it in a window, tab or iframe therefore runs its scripts with full access to the application: storage, cookies, `window.opener` and authenticated requests. The document is built outside Angular, so nothing is sanitized, and unlike a `data:` URL it is not isolated.',
      patterns: [
        '`new Blob([v], { type: "text/html" | "application/xhtml+xml" | "image/svg+xml" | "text/xml" | "application/xml" })` with traced data in the parts, passed to `URL.createObjectURL()` directly or through a variable',
        'Full confidence of the traced flow when the URL is opened in the same function: `window.open(url)`, `iframe.src`, `location.href`, `object.data`, `bypassSecurityTrustResourceUrl(url)`; one level lower when the use is not visible',
        'Not reported: downloads (`a.download = …`), images and media (`img.src = url`: scripts in SVG images do not run), iframes sandboxed without `allow-same-origin`, inactive types (`text/plain`, `application/pdf`, …), values escaped or sanitized first',
      ],
      limitations: [
        'Blobs received as such (`responseType: "blob"`) carry a server-defined type that is not visible in code.',
        'An object URL that is returned or stored and used elsewhere is reported with lower confidence.',
      ],
      falsePositives: [
        'HTML reports rendered completely by your own server from escaped data are reported with medium confidence.',
      ],
      remediation:
        'Sanitize the markup with DOMPurify before building the Blob, or escape every value. Show previews in `<iframe sandbox>` without `allow-same-origin`, or offer the file as a download. For printing, use a print style sheet or an Angular route instead of a generated document.',
      example: {
        unsafe: `const blob = new Blob([\`<h1>\${invoice.customerName}</h1>\`], { type: 'text/html' });
window.open(URL.createObjectURL(blob));`,
        safe: `const html = DOMPurify.sanitize(\`<h1>\${invoice.customerName}</h1>\`);
window.open(URL.createObjectURL(new Blob([html], { type: 'text/html' })));`,
      },
      references: [
        { title: 'W3C File API — Origin of blob URLs', url: 'https://www.w3.org/TR/FileAPI/#originOfBlobURL' },
        { title: 'MDN — blob: URLs', url: 'https://developer.mozilla.org/en-US/docs/Web/URI/Reference/Schemes/blob' },
      ],
    },
  },
  wholeProgram: true,
  analyze(ctx) {
    const t = ctx.ts;
    const findings: RuleFinding[] = [];
    for (const n of ctx.index.newExpressions) {
      const parts = n.arguments?.[0];
      const callee = strip(ctx, n.expression);
      if (!parts || !t.isIdentifier(callee) || callee.text !== 'Blob') continue;
      const decl = ctx.symbols.declarationOf(callee);
      if (decl && !decl.getSourceFile().isDeclarationFile) continue; // project class named Blob
      const type = configEntry(ctx, configObject(ctx, n.arguments[1]), 'type')?.value;
      const mime = type && ctx.symbols.constantString(type);
      if (!mime || !ACTIVE.test(mime)) continue;
      const uses = objectUrls(ctx, n).map((u) => useOf(ctx, u)).filter((u) => u !== 'passive');
      if (!uses.length) continue;
      const list = strip(ctx, parts);
      for (const part of t.isArrayLiteralExpression(list) ? list.elements : [parts]) {
        const [finding] = untrustedHtml(ctx, n, part, `a same-origin ${mime.trim()} Blob document`);
        if (!finding) continue;
        const opened = uses.includes('document');
        if (!opened) finding.confidence = lowerConfidence(finding.confidence);
        finding.evidence = [...(finding.evidence ?? []), opened ? 'the object URL is opened as a document' : 'object URL created; its use is not visible in this function'];
        findings.push(finding);
        break;
      }
    }
    return findings;
  },
});
