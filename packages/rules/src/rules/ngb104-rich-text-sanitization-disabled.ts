import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type Confidence, type RuleFinding, type Severity } from '@ngbastion/plugin-api';
import { memberName, receiverOf } from '../shared/common.js';
import { isParam, returns } from '../shared/functions.js';
import { configBool, configEntry, configObject, fromLibrary, importsLibrary, templateConfigs, typedConfigs, valueDeclaration, type FoundConfig, type Library } from '../shared/ui-libs.js';

const QUILL: Library = { modules: ['ngx-quill'] };
const TINYMCE: Library = { modules: ['tinymce', '@tinymce/tinymce-angular'], globals: ['tinymce', 'tinyMCE'] };
const CKEDITOR: Library = { modules: ['ckeditor5', 'ckeditor5-premium-features', '@ckeditor/ckeditor5-angular', '@ckeditor/ckeditor5-core', '@ckeditor/ckeditor5-build-classic', '@ckeditor/ckeditor5-build-inline', '@ckeditor/ckeditor5-build-balloon', '@ckeditor/ckeditor5-build-decoupled-document', '@ckeditor/ckeditor5-editor-classic', '@ckeditor/ckeditor5-editor-inline'], globals: ['ClassicEditor', 'CKEDITOR'] };
const KOLKOV: Library = { modules: ['@kolkov/angular-editor'] };

type Report = (config: FoundConfig, node: ts.Node, message: string, severity: Severity, confidence?: Confidence) => void;

function checkTinyMce(ctx: AnalysisContext, c: FoundConfig, report: Report): void {
  const xss = configEntry(ctx, c.object, 'xss_sanitization');
  if (configBool(ctx, xss) === false) report(c, xss!.node, 'TinyMCE runs with xss_sanitization: false: DOMPurify is off and scripts in the content run.', 'high');
  const urls = configEntry(ctx, c.object, 'allow_script_urls');
  if (configBool(ctx, urls) === true) report(c, urls!.node, 'TinyMCE runs with allow_script_urls: true: javascript: links in the content are kept.', 'high');
  for (const key of ['valid_elements', 'extended_valid_elements']) {
    const entry = configEntry(ctx, c.object, key);
    const rules = entry?.value && ctx.symbols.constantString(entry.value);
    if (!rules) continue;
    if (/(^|,)\s*[+#-]?script\b/i.test(rules)) report(c, entry.node, `TinyMCE ${key} allows <script> elements in the content.`, 'high');
    else if (/(^|,)\s*\*\[\*\]/.test(rules)) report(c, entry.node, `TinyMCE ${key} '*[*]' allows every element and attribute in the content.`, 'medium');
    else if (/[[|]\s*!?on[a-z]+/i.test(rules)) report(c, entry.node, `TinyMCE ${key} allows event handler attributes in the content.`, 'medium');
  }
}

/** A `{ name, attributes }` matcher of General HTML Support that admits every element and attribute. */
function allowsEverything(ctx: AnalysisContext, rule: ts.Expression): boolean {
  const t = ctx.ts;
  const o = configObject(ctx, rule);
  const name = configEntry(ctx, o, 'name')?.value;
  const regex = name && t.isRegularExpressionLiteral(name) ? /^\/(.*)\/[a-z]*$/s.exec(name.text)?.[1] : undefined;
  return !!regex && /^\^?(\.\*|\.\+|\[\\s\\S\][*+])\$?$/.test(regex) && configBool(ctx, configEntry(ctx, o, 'attributes')) === true;
}

function checkCkEditor(ctx: AnalysisContext, c: FoundConfig, report: Report): void {
  const t = ctx.ts;
  const embed = configObject(ctx, configEntry(ctx, c.object, 'htmlEmbed')?.value);
  const previews = configEntry(ctx, embed, 'showPreviews');
  if (configBool(ctx, previews) === true) {
    const sanitize = configEntry(ctx, embed, 'sanitizeHtml');
    if (!sanitize) report(c, previews!.node, 'CKEditor htmlEmbed.showPreviews renders embedded HTML without a sanitizeHtml callback; the default returns the input unchanged.', 'medium');
    else {
      const fn = t.isMethodDeclaration(sanitize.node) ? sanitize.node : sanitize.value && ctx.flow.resolveFunction(sanitize.value);
      const input = fn?.parameters[0];
      const html = (e: ts.Expression) => configEntry(ctx, configObject(ctx, e), 'html')?.value ?? e;
      const rets = fn ? returns(ctx, fn) : [];
      if (input && rets.length && rets.every((r) => isParam(ctx, html(r), input) || valueDeclaration(ctx, html(r)) === input)) report(c, sanitize.node, 'CKEditor htmlEmbed.sanitizeHtml returns its input unchanged; embedded HTML is previewed without sanitization.', 'medium');
    }
  }
  const support = configObject(ctx, configEntry(ctx, c.object, 'htmlSupport')?.value);
  const allow = configEntry(ctx, support, 'allow');
  const list = allow?.value;
  if (list && t.isArrayLiteralExpression(list) && list.elements.some((e) => allowsEverything(ctx, e))) {
    const disallow = configEntry(ctx, support, 'disallow');
    if (!disallow) report(c, allow.node, 'CKEditor htmlSupport.allow accepts every element and attribute, including event handlers, and nothing is disallowed.', 'medium');
  }
}

function checkQuill(ctx: AnalysisContext): RuleFinding[] {
  if (!importsLibrary(ctx, QUILL)) return [];
  // Application-wide default: provideQuillConfig({ sanitize: true }) / QuillModule.forRoot({ sanitize: true })
  const safeDefault = ctx.index.calls.some((call) => {
    const info = ctx.symbols.callee(call);
    if (!info || !['provideQuillConfig', 'forRoot'].includes(info.name)) return false;
    const lib = fromLibrary(ctx, receiverOf(ctx, call.expression) ?? call.expression, QUILL);
    return !!lib && configBool(ctx, configEntry(ctx, configObject(ctx, call.arguments[0]), 'sanitize')) === true;
  });
  const out: RuleFinding[] = [];
  for (const tpl of ctx.templates) {
    for (const el of tpl.elements) {
      if (el.name !== 'quill-view-html' || !el.attributes.some((a) => a.bound && a.name === 'content')) continue;
      const attr = el.attributes.find((a) => a.name === 'sanitize');
      const off = attr ? attr.bound && attr.value.trim() === 'false' : !safeDefault;
      if (!off) continue;
      out.push({
        location: (attr ?? el).location,
        message: `<quill-view-html> ${attr ? 'sets [sanitize]="false"' : 'does not set [sanitize]="true"'}: ngx-quill passes the stored HTML to bypassSecurityTrustHtml().`,
        confidence: 'high',
        severity: 'high',
        evidenceKind: 'pattern',
        evidence: [`template of ${tpl.component}`, attr ? 'sanitization explicitly disabled' : 'ngx-quill default is sanitize: false'],
      });
    }
  }
  return out;
}

export const ngb104 = defineRule({
  meta: {
    id: 'NGB104',
    name: 'Rich-text editor sanitization disabled',
    category: 'angular-xss',
    defaultSeverity: 'high',
    cwe: ['CWE-79'],
    docs: {
      description:
        'Reports rich-text components configured to render or accept unsanitized HTML: ngx-quill `<quill-view-html>` without `[sanitize]="true"`, TinyMCE `xss_sanitization: false`, `allow_script_urls: true` and `valid_elements` that admit scripts or everything, CKEditor 5 `htmlEmbed.showPreviews` without a working `sanitizeHtml` and unrestricted `htmlSupport`, and `sanitize: false` of `@kolkov/angular-editor`.',
      rationale:
        'Rich-text content is stored and shown to other users, so an editor or viewer that keeps `<img onerror>` or `javascript:` links gives every author stored XSS. The editor UI does not protect against this: attackers send the HTML directly to the API. ngx-quill is unsafe by default here: `<quill-view-html>` calls `bypassSecurityTrustHtml()` unless `sanitize` is true.',
      patterns: [
        'Templates: `<quill-view-html [content]="html">` without `[sanitize]="true"` and without a global `sanitize: true` (`provideQuillConfig()` / `QuillModule.forRoot()`), or with `[sanitize]="false"`',
        'TinyMCE options in `tinymce.init({ … })`, `<editor [init]="…">` (inline or class property) and typed option objects',
        'CKEditor 5 options in `ClassicEditor.create(el, { … })`, `<ckeditor [config]="…">` and typed `EditorConfig` objects: `showPreviews: true` without `sanitizeHtml` or with one that returns its input; `htmlSupport.allow` with `name: /.*/, attributes: true` and no `disallow`',
        '`AngularEditorConfig` / `<angular-editor [config]="…">` with `sanitize: false`',
      ],
      limitations: [
        'Options assigned after creation or loaded from JSON are not seen.',
        'A CKEditor `disallow` list is accepted without checking that it covers scripts and event handlers.',
        'HTML that is sanitized on the server before it is stored is not visible.',
      ],
      falsePositives: [
        'Content that the backend sanitizes on write is safe at rest; keep client-side sanitization anyway or document an exception.',
      ],
      remediation:
        'Keep the sanitizers of the editor enabled, set `[sanitize]="true"` on ngx-quill views (or `sanitize: true` globally), and allow individual elements instead of wildcards. Give CKEditor a `sanitizeHtml` that uses DOMPurify. Always sanitize rich text on the server as well.',
      example: {
        unsafe: `<quill-view-html [content]="post.body"></quill-view-html>`,
        safe: `<quill-view-html [content]="post.body" [sanitize]="true"></quill-view-html>`,
      },
      references: [
        { title: 'ngx-quill — sanitize', url: 'https://github.com/KillerCodeMonkey/ngx-quill#security-hint' },
        { title: 'TinyMCE — Security guide (xss_sanitization)', url: 'https://www.tiny.cloud/docs/tinymce/latest/security/' },
        { title: 'TinyMCE — allow_script_urls', url: 'https://www.tiny.cloud/docs/tinymce/latest/url-handling/' },
        { title: 'CKEditor 5 — HTML embed security', url: 'https://ckeditor.com/docs/ckeditor5/latest/features/html/html-embed.html' },
        { title: 'CKEditor 5 — General HTML Support security', url: 'https://ckeditor.com/docs/ckeditor5/latest/features/html/general-html-support.html' },
        { title: 'Angular Editor — sanitization', url: 'https://github.com/kolkov/angular-editor' },
      ],
    },
  },
  wholeProgram: true,
  analyze(ctx) {
    const findings = checkQuill(ctx);
    const seen = new Set<ts.Node>();
    const report: Report = (c, node, message, severity, confidence = 'high') => {
      if (seen.has(node)) return;
      seen.add(node);
      findings.push({ ...(c.location ? { location: c.location } : { node }), message, severity, confidence, evidenceKind: 'pattern', evidence: [`option: ${node.getText().replace(/\s+/g, ' ').slice(0, 80)}`] });
    };
    /** Options passed to `lib.method(…, { … })`. */
    const passed = (lib: Library, method: string): FoundConfig[] => ctx.index.calls.flatMap((call) => {
      if (memberName(ctx, call.expression) !== method || !fromLibrary(ctx, receiverOf(ctx, call.expression)!, lib)) return [];
      return call.arguments.map((a) => configObject(ctx, a)).filter((o) => !!o).map((object) => ({ object }));
    });

    const fromTemplates = (lib: Library, tag: string, input: string) => (importsLibrary(ctx, lib) ? templateConfigs(ctx, tag, input) : []);
    for (const c of [...passed(TINYMCE, 'init'), ...fromTemplates(TINYMCE, 'editor', 'init'), ...typedConfigs(ctx, TINYMCE)]) checkTinyMce(ctx, c, report);
    for (const c of [...passed(CKEDITOR, 'create'), ...fromTemplates(CKEDITOR, 'ckeditor', 'config'), ...typedConfigs(ctx, CKEDITOR)]) checkCkEditor(ctx, c, report);
    for (const c of [...fromTemplates(KOLKOV, 'angular-editor', 'config'), ...typedConfigs(ctx, KOLKOV)]) {
      const entry = configEntry(ctx, c.object, 'sanitize');
      if (configBool(ctx, entry) === false) report(c, entry!.node, 'Angular Editor runs with sanitize: false: HTML from the model is written to innerHTML unsanitized.', 'high');
    }
    return findings;
  },
});
