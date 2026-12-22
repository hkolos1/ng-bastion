import { Component, inject } from '@angular/core';
import { DomSanitizer, type SafeHtml } from '@angular/platform-browser';
import DOMPurify from 'dompurify';
import { marked } from 'marked';
import { QuillViewHTMLComponent } from 'ngx-quill';
import { SafeHtmlPipe } from './safe-html.pipe';

@Component({
  selector: 'app-article-view',
  imports: [QuillViewHTMLComponent, SafeHtmlPipe],
  // NGB104: ngx-quill trusts the stored HTML unless [sanitize]="true" is set.
  template: `
    <quill-view-html [content]="body"></quill-view-html>
    <section [innerHTML]="comment | safeHtml"></section>
    <section [innerHTML]="readme"></section>
  `,
})
export class ArticleViewComponent {
  private readonly sanitizer = inject(DomSanitizer);
  body = '';
  comment = '';
  readme: SafeHtml = '';

  /** NGB102: re-allowing scripts and event handlers defeats the sanitizer. */
  clean(html: string): string {
    return DOMPurify.sanitize(html, { ADD_TAGS: ['script', 'iframe'], ADD_ATTR: ['onclick'] });
  }

  /** NGB103: marked keeps raw HTML, and the result is marked as trusted. */
  showReadme(markdown: string): void {
    this.readme = this.sanitizer.bypassSecurityTrustHtml(marked.parse(markdown) as string);
  }
}
