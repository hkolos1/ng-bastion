import { describe, expect, it } from 'vitest';
import { NG, findings, one } from './helpers.js';

const cls = (body: string) => `${NG}export class Print {
  private route = inject(ActivatedRoute);
  private http = inject(HttpClient);
  private sanitizer = inject(DomSanitizer);
  title() { return this.route.snapshot.queryParams['title'] as string; }
${body}
}`;

describe('NGB109 untrusted document in a same-origin Blob URL', () => {
  it('reports HTML blobs opened in a window or iframe', async () => {
    const res = await one('NGB109', cls(`  a() {
    const blob = new Blob(['<h1>', this.title(), '</h1>'], { type: 'text/html' });
    window.open(URL.createObjectURL(blob), '_blank');
  }
  b(frame: HTMLIFrameElement) {
    const url = URL.createObjectURL(new Blob([\`<svg>\${this.title()}</svg>\`], { type: 'image/svg+xml;charset=utf-8' }));
    frame.src = url;
  }
  c() { return this.sanitizer.bypassSecurityTrustResourceUrl(URL.createObjectURL(new Blob([this.title()], { type: 'text/html' }))); }`));
    expect(res.map((f) => [f.severity, f.confidence, f.evidenceKind])).toEqual(Array(3).fill(['high', 'high', 'dataflow']));
  });

  it('lowers confidence when the use of the URL is not visible; follows cross-file sources', async () => {
    const res = await findings('NGB109', {
      'src/app/q.ts': `export const title = () => new URLSearchParams(location.search).get('t') ?? '';`,
      'src/app/a.ts': `import { title } from './q';
export const url = () => URL.createObjectURL(new Blob([title()], { type: 'text/html' }));`,
    });
    expect(res.map((f) => f.confidence)).toEqual(['medium']);
  });

  it('safe: downloads, images, sandboxed frames, inactive types, sanitized and constant content', async () => {
    expect(await one('NGB109', `import DOMPurify from 'dompurify';\n${cls(`  a(link: HTMLAnchorElement) { link.href = URL.createObjectURL(new Blob([this.title()], { type: 'text/html' })); link.download = 'r.html'; link.click(); }
  b(img: HTMLImageElement) { img.src = URL.createObjectURL(new Blob([this.title()], { type: 'image/svg+xml' })); }
  c(frame: HTMLIFrameElement) { frame.setAttribute('sandbox', 'allow-popups'); frame.src = URL.createObjectURL(new Blob([this.title()], { type: 'text/html' })); }
  d() { window.open(URL.createObjectURL(new Blob([this.title()], { type: 'text/plain' }))); }
  e() { window.open(URL.createObjectURL(new Blob([DOMPurify.sanitize(this.title())], { type: 'text/html' }))); }
  f() { window.open(URL.createObjectURL(new Blob(['<h1>Report</h1>'], { type: 'text/html' }))); }
  g() { return this.http.post('/upload', new Blob([this.title()], { type: 'text/html' })); }`)}`)).toEqual([]);
  });

  it('a sandbox that keeps the origin does not help', async () => {
    expect(await one('NGB109', cls(`  a(frame: HTMLIFrameElement) { frame.setAttribute('sandbox', 'allow-scripts allow-same-origin'); frame.src = URL.createObjectURL(new Blob([this.title()], { type: 'text/html' })); }`))).toHaveLength(1);
  });

  it('false-positive regression: a project class named Blob', async () => {
    expect(await one('NGB109', `export class Blob { constructor(readonly parts: string[], readonly o: { type: string }) {} }
declare const store: { createObjectURL(b: Blob): string };
window.open(store.createObjectURL(new Blob([location.hash], { type: 'text/html' })));`)).toEqual([]);
  });
});
