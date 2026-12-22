import { describe, expect, it } from 'vitest';
import { NG, one } from './helpers.js';

const cls = (imports: string, body: string, template = '') => `${NG}${imports}
@Component({ selector: 'app-x', template: '${template}' })
export class X {
  private route = inject(ActivatedRoute);
  private http = inject(HttpClient);
  q() { return this.route.snapshot.queryParams['q'] as string; }
${body}
}`;
const SWAL = `import Swal from 'sweetalert2';`;

describe('NGB105 untrusted HTML in UI components', () => {
  it('traces URL data into SweetAlert2 html, title and positional arguments', async () => {
    const res = await one('NGB105', cls(SWAL, `  a() { Swal.fire({ icon: 'info', html: \`No results for <b>\${this.q()}</b>\` }); }
  b() { Swal.fire({ title: 'Hi ' + this.q(), text: this.q() }); }
  c() { const Toast = Swal.mixin({ toast: true }); void Toast.fire('Hi', this.q()); }`));
    expect(res.map((f) => [f.severity, f.confidence, f.evidenceKind])).toEqual(Array(3).fill(['high', 'high', 'dataflow']));
    expect(res[0]!.trace!.at(-1)!.kind).toBe('sink');
  });

  it('traces HTTP responses with medium confidence', async () => {
    const res = await one('NGB105', cls(SWAL, `  a() { this.http.get<{ name: string }>('/api/u').subscribe((u) => { Swal.fire({ html: u.name }); }); }`));
    expect(res.map((f) => f.confidence)).toEqual(['medium']);
  });

  it('reports Bootstrap overlays with sanitize: false (traced: high, untraced: medium)', async () => {
    const res = await one('NGB105', cls(`import { Tooltip } from 'bootstrap';\nimport * as bootstrap from 'bootstrap';`, `  a(el: HTMLElement) { new Tooltip(el, { html: true, sanitize: false, title: this.q() }); }
  b(el: HTMLElement) { new bootstrap.Popover(el, { html: true, sanitize: false }); }
  c(el: HTMLElement) { new Tooltip(el, { html: true, title: this.q() }); }
  d(el: HTMLElement) { new Tooltip(el, { html: true, sanitize: false, title: '<b>Help</b>' }); }`));
    expect(res.map((f) => [f.severity, f.evidenceKind]).sort()).toEqual([['high', 'dataflow'], ['medium', 'pattern']]);
  });

  it('reports Tippy, Toastify, PrimeNG and the Highcharts filter bypass', async () => {
    const res = await one('NGB105', cls(`import tippy from 'tippy.js';
import Toastify from 'toastify-js';
import * as Highcharts from 'highcharts';
import { MenuItem } from 'primeng/api';
Highcharts.AST.bypassHTMLFiltering = true;`, `  note = '';
  a(el: HTMLElement) { tippy(el, { allowHTML: true, content: this.q() }); }
  b() { Toastify({ text: this.q(), escapeMarkup: false }).showToast(); }
  c(): MenuItem[] { return [{ label: this.q(), escape: false }]; }`, '<i [pTooltip]="note" [escape]="false"></i>'));
    expect(res).toHaveLength(5);
    expect(res.filter((f) => f.evidenceKind === 'pattern').map((f) => f.severity)).toEqual(['medium', 'medium']);
  });

  it('safe: text options, sanitized or escaped values, defaults', async () => {
    expect(await one('NGB105', cls(`${SWAL}
import tippy from 'tippy.js';
import DOMPurify from 'dompurify';
import { escapeHtml } from './escape';`, `  a() { Swal.fire({ titleText: this.q(), text: this.q() }); }
  b() { Swal.fire({ html: DOMPurify.sanitize(this.q()) }); }
  c() { Swal.fire({ html: '<b>' + escapeHtml(this.q()) + '</b>' }); }
  d(el: HTMLElement) { tippy(el, { content: this.q() }); }
  e() { Swal.fire({ html: '<b>Saved</b>' }); }`))).toEqual([]);
  });

  it('false-positive regression: ngx-toastr sanitizes; other fire() methods; PrimeNG constants', async () => {
    expect(await one('NGB105', cls(`import { ToastrService } from 'ngx-toastr';
import { TooltipModule } from 'primeng/tooltip';
class Alarm { fire(o: object) { return o; } }`, `  private toastr = inject(ToastrService);
  a() { this.toastr.info(this.q(), 'x', { enableHtml: true }); }
  b() { new Alarm().fire({ html: this.q() }); }`, `<i [pTooltip]="\\'<b>Help</b>\\'" [escape]="false"></i>`))).toEqual([]);
  });
});
