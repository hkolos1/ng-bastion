import { describe, expect, it } from 'vitest';
import { findings, one } from './helpers.js';

const view = (attrs: string, imports = `import { QuillViewHTMLComponent } from 'ngx-quill';`) => `import { Component } from '@angular/core';
${imports}
@Component({ selector: 'app-post', imports: [], template: '<quill-view-html [content]="body" ${attrs}></quill-view-html>' })
export class Post { body = ''; }`;

describe('NGB104 rich-text editor sanitization disabled', () => {
  it('reports quill-view-html without sanitize and with sanitize=false', async () => {
    for (const attrs of ['', '[sanitize]="false"']) {
      const res = await one('NGB104', view(attrs));
      expect(res.map((f) => [f.severity, f.confidence])).toEqual([['high', 'high']]);
    }
  });

  it('safe: quill-view-html sanitized locally or globally (cross-file)', async () => {
    expect(await one('NGB104', view('[sanitize]="true"'))).toEqual([]);
    expect(await findings('NGB104', {
      'src/app/post.ts': view(''),
      'src/app/app.config.ts': `import { provideQuillConfig } from 'ngx-quill';
export const appConfig = { providers: [provideQuillConfig({ sanitize: true })] };`,
    })).toEqual([]);
  });

  it('reports TinyMCE options from init(), the template and class properties', async () => {
    const res = await findings('NGB104', {
      'src/app/a.ts': `import tinymce from 'tinymce';
tinymce.init({ selector: '#a', xss_sanitization: false, extended_valid_elements: 'script[src|async]' });`,
      'src/app/b.ts': `import { Component } from '@angular/core';
import { EditorComponent } from '@tinymce/tinymce-angular';
@Component({ selector: 'app-b', imports: [EditorComponent], template: '<editor [init]="init"></editor><editor [init]="{ valid_elements: \\'*[*]\\' }"></editor>' })
export class B { init = { allow_script_urls: true }; }`,
    });
    expect(res.map((f) => [f.location.file, f.severity]).sort()).toEqual([
      ['src/app/a.ts', 'high'], ['src/app/a.ts', 'high'], ['src/app/b.ts', 'high'], ['src/app/b.ts', 'medium'],
    ]);
  });

  it('reports CKEditor previews without a working sanitizer and unrestricted htmlSupport', async () => {
    const res = await one('NGB104', `import { ClassicEditor, type EditorConfig } from 'ckeditor5';
ClassicEditor.create(document.body, { htmlEmbed: { showPreviews: true } });
export const cfg: EditorConfig = {
  htmlEmbed: { showPreviews: true, sanitizeHtml: (html: string) => ({ html, hasChanged: false }) },
  htmlSupport: { allow: [{ name: /.*/, attributes: true, classes: true, styles: true }] },
};`);
    expect(res).toHaveLength(3);
    expect(res.every((f) => f.severity === 'medium' && f.confidence === 'high')).toBe(true);
  });

  it('reports @kolkov/angular-editor with sanitize: false', async () => {
    expect(await one('NGB104', `import { AngularEditorConfig } from '@kolkov/angular-editor';
export const cfg: AngularEditorConfig = { editable: true, sanitize: false };`)).toHaveLength(1);
  });

  it('safe: default options, restricted rules and sanitizing callbacks', async () => {
    expect(await one('NGB104', `import tinymce from 'tinymce';
import DOMPurify from 'dompurify';
import { ClassicEditor } from 'ckeditor5';
import { AngularEditorConfig } from '@kolkov/angular-editor';
tinymce.init({ xss_sanitization: true, valid_elements: 'p,strong,a[href|title]', extended_valid_elements: 'my-description[icon]' });
ClassicEditor.create(document.body, {
  htmlEmbed: { showPreviews: true, sanitizeHtml(input: string) { const html = DOMPurify.sanitize(input); return { html, hasChanged: html !== input }; } },
  htmlSupport: { allow: [{ name: 'div', attributes: true }], disallow: [] },
});
export const cfg: AngularEditorConfig = { sanitize: true };`)).toEqual([]);
  });

  it('false-positive regression: same names without the library', async () => {
    expect(await findings('NGB104', {
      'src/app/a.ts': view('', ''),
      'src/app/b.ts': `const tinymce = { init(o: object) { return o; } };
tinymce.init({ xss_sanitization: false });
export const cfg = { sanitize: false, htmlEmbed: { showPreviews: true } };`,
    })).toEqual([]);
  });
});
