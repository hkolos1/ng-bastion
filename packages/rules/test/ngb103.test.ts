import { describe, expect, it } from 'vitest';
import { NG, findings, one } from './helpers.js';

const cls = (imports: string, body: string) => `${NG}${imports}
@Component({ selector: 'app-x', template: '<div [innerHTML]="html"></div>' })
export class X {
  private sanitizer = inject(DomSanitizer);
  html: unknown = '';
${body}
}`;

describe('NGB103 markdown rendered as trusted raw HTML', () => {
  it.each([
    ['marked', `import { marked } from 'marked';`, `marked.parse(md) as string`],
    ['marked named parse', `import { parse } from 'marked';`, `parse(md) as string`],
    ['Marked instance', `import { Marked } from 'marked';\nconst m = new Marked();`, `m.parse(md) as string`],
    ['showdown', `import * as showdown from 'showdown';\nconst c = new showdown.Converter();`, `c.makeHtml(md)`],
    ['markdown-it html: true', `import MarkdownIt from 'markdown-it';\nconst m = new MarkdownIt({ html: true, linkify: true });`, `m.render(md)`],
    ['markdown-it commonmark preset', `import MarkdownIt from 'markdown-it';\nconst m = new MarkdownIt('commonmark');`, `m.render(md)`],
    ['markdown-it set()', `import MarkdownIt from 'markdown-it';\nconst m = new MarkdownIt();\nm.set({ html: true });`, `m.renderInline(md)`],
    ['micromark', `import { micromark } from 'micromark';`, `micromark(md, { allowDangerousHtml: true })`],
    ['commonmark', `import { HtmlRenderer, Parser } from 'commonmark';\nconst w = new HtmlRenderer();\nconst p = new Parser();`, `w.render(p.parse(md))`],
    ['ngx-markdown', `import { MarkdownService } from 'ngx-markdown';\ndeclare const svc: MarkdownService;`, `svc.parse(md, { disableSanitizer: true }) as string`],
  ])('reports %s', async (_name, imports, render) => {
    const res = await one('NGB103', cls(imports, `  show(md: string) { this.html = this.sanitizer.bypassSecurityTrustHtml(${render}); }`));
    expect(res.map((f) => [f.severity, f.confidence, f.evidenceKind])).toEqual([['high', 'medium', 'pattern']]);
  });

  it('follows a service that returns the rendered HTML (cross-file) into raw DOM sinks', async () => {
    const res = await findings('NGB103', {
      'src/app/md.service.ts': `import MarkdownIt from 'markdown-it';
export class MdService {
  private readonly md = new MarkdownIt({ html: true });
  toHtml(text: string): string { const out = this.md.render(text); return \`<article>\${out}</article>\`; }
}`,
      'src/app/x.ts': `import { MdService } from './md.service';
export function show(el: HTMLElement, svc: MdService, text: string) { el.innerHTML = svc.toHtml(text); }`,
    });
    expect(res.map((f) => f.location.file)).toEqual(['src/app/x.ts']);
  });

  it('leaves sinks with a usable source trace to NGB001', async () => {
    const code = cls(`import { marked } from 'marked';`, `  show() { this.html = this.sanitizer.bypassSecurityTrustHtml(marked.parse(location.hash) as string); }`);
    expect(await one('NGB103', code)).toEqual([]);
    expect(await one('NGB001', code)).toHaveLength(1);
  });

  it('safe: [innerHTML] binding, sanitized output, html: false, constant markdown', async () => {
    expect(await one('NGB103', cls(`import { marked } from 'marked';
import MarkdownIt from 'markdown-it';
import DOMPurify from 'dompurify';
import { micromark } from 'micromark';
const m = new MarkdownIt();
const strict = new MarkdownIt('commonmark', { html: false });`, `  a(md: string) { this.html = marked.parse(md); }
  b(md: string) { this.html = this.sanitizer.bypassSecurityTrustHtml(DOMPurify.sanitize(marked.parse(md) as string)); }
  c(md: string) { this.html = this.sanitizer.bypassSecurityTrustHtml(m.render(md)); }
  d(md: string) { this.html = this.sanitizer.bypassSecurityTrustHtml(strict.render(md)); }
  e() { this.html = this.sanitizer.bypassSecurityTrustHtml(marked.parse('# Hello') as string); }
  f(md: string) { this.html = this.sanitizer.bypassSecurityTrustHtml(micromark(md)); }`))).toEqual([]);
  });

  it('false-positive regression: parse() / render() of other libraries and local classes', async () => {
    expect(await one('NGB103', cls(`import { parse } from 'my-escaping-markdown';
class Marked { parse(v: string) { return v.length + ''; } }
const marked = new Marked();`, `  a(md: string) { this.html = this.sanitizer.bypassSecurityTrustHtml(parse(md)); }
  b(md: string) { this.html = this.sanitizer.bypassSecurityTrustHtml(marked.parse(md)); }`))).toEqual([]);
  });
});
