import { describe, expect, it } from 'vitest';
import { NG, findings, one } from './helpers.js';

const PIPE = `${NG}import { Pipe, Injectable } from '@angular/core';
`;
const pipe = (body: string, name = 'safeHtml') => `${PIPE}@Pipe({ name: '${name}' })
export class SafePipe {
  private sanitizer = inject(DomSanitizer);
${body}
}`;

describe('NGB101 reusable trust-bypass pipe or helper', () => {
  it('reports the SafeHtmlPipe and lists the templates that use it (cross-file)', async () => {
    const res = await findings('NGB101', {
      'src/app/safe.pipe.ts': pipe('  transform(value: string) { return this.sanitizer.bypassSecurityTrustHtml(value); }'),
      'src/app/post.ts': `import { Component } from '@angular/core';
@Component({ selector: 'app-post', template: '<div [innerHTML]="post.body | safeHtml"></div>' })
export class Post { post = { body: '' }; }`,
    });
    expect(res).toHaveLength(1);
    expect(res[0]).toMatchObject({ severity: 'medium', confidence: 'high', evidenceKind: 'pattern' });
    expect(res[0]!.evidence!.join()).toContain('used in <div [innerHTML]> at src/app/post.ts:2');
  });

  it('reports values wrapped in string operations and local variables', async () => {
    expect(await one('NGB101', pipe(`  transform(value: string | null, q: string) {
    const text = (value ?? '').trim();
    const marked = text.replace(new RegExp(q, 'gi'), '<mark>$&</mark>');
    return this.sanitizer.bypassSecurityTrustHtml(\`<p>\${marked}</p>\`);
  }`))).toHaveLength(1);
  });

  it('reports a multi-purpose pipe once, for its most dangerous bypass', async () => {
    const res = await one('NGB101', pipe(`  transform(value: string, type: string) {
    switch (type) {
      case 'style': return this.sanitizer.bypassSecurityTrustStyle(value);
      case 'url': return this.sanitizer.bypassSecurityTrustUrl(value);
      case 'script': return this.sanitizer.bypassSecurityTrustScript(value);
      default: return this.sanitizer.bypassSecurityTrustHtml(value);
    }
  }`));
    expect(res).toHaveLength(1);
    expect(res[0]!.message).toContain('bypassSecurityTrustScript');
    expect(res[0]!.evidence!.join()).toContain('also bypasses: Html, Url, Style');
  });

  it('URL-only pipes are low severity', async () => {
    const res = await one('NGB101', pipe('  transform(v: string) { return this.sanitizer.bypassSecurityTrustUrl(v); }'));
    expect(res.map((f) => f.severity)).toEqual(['low']);
  });

  it('reports exported helpers and service methods with medium confidence', async () => {
    const res = await one('NGB101', `${PIPE}export function trust(s: DomSanitizer, html: string) { return s.bypassSecurityTrustHtml(html); }
@Injectable()
export class Trust {
  constructor(private readonly s: DomSanitizer) {}
  html(v: string) { return this.s.bypassSecurityTrustHtml(v); }
  private hidden(v: string) { return this.s.bypassSecurityTrustHtml(v); }
}`);
    expect(res.map((f) => [f.severity, f.confidence])).toEqual([['medium', 'medium'], ['medium', 'medium']]);
  });

  it('leaves helpers with a traced untrusted caller to NGB001', async () => {
    const code = `${PIPE}export function trust(s: DomSanitizer, html: string) { return s.bypassSecurityTrustHtml(html); }
export function f(s: DomSanitizer) { return trust(s, location.hash); }`;
    expect(await one('NGB101', code)).toEqual([]);
    expect(await one('NGB001', code)).toHaveLength(1);
  });

  it('safe: sanitized, escaped, validated and constant values', async () => {
    expect(await findings('NGB101', {
      'src/app/a.ts': `import DOMPurify from 'dompurify';\n${pipe('  transform(v: string) { return this.sanitizer.bypassSecurityTrustHtml(DOMPurify.sanitize(v)); }')}`,
      'src/app/b.ts': pipe(`  transform(v: string) { return this.sanitizer.bypassSecurityTrustHtml(v.replace(/</g, '&lt;').replace(/\\n/g, '<br>')); }`),
      'src/app/c.ts': pipe(`  transform(url: string) {
    if (!ALLOWED.includes(new URL(url).origin)) throw new Error('blocked');
    return this.sanitizer.bypassSecurityTrustResourceUrl(url);
  }`) + `\nconst ALLOWED = ['https://player.vimeo.com'];`,
      'src/app/d.ts': pipe('  transform(id: string) { return this.sanitizer.bypassSecurityTrustResourceUrl(`https://www.youtube-nocookie.com/embed/${id}`); }'),
      'src/app/e.ts': pipe(`  transform(name: string) { return this.sanitizer.bypassSecurityTrustHtml(ICONS[name] ?? ''); }`) + `\nconst ICONS: Record<string, string> = { ok: '<svg></svg>' };`,
    })).toEqual([]);
  });

  it('false-positive regression: other classes with the same method, components, other decorators', async () => {
    expect(await one('NGB101', `import { Component, inject } from '@angular/core';
import { DomSanitizer } from '@angular/platform-browser';
import { Pipe } from './my-framework';
class Fake { bypassSecurityTrustHtml(v: string) { return v; } }
export function f(s: Fake, v: string) { return s.bypassSecurityTrustHtml(v); }
@Component({ selector: 'app-x', template: '' })
export class X { s = inject(DomSanitizer); safe(v: string) { return this.s.bypassSecurityTrustHtml(v); } }`)).toEqual([]);
  });
});
