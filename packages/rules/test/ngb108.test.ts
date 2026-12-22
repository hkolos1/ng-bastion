import { describe, expect, it } from 'vitest';
import { findings, one } from './helpers.js';

const AG = `import type { ColDef, ICellRendererParams } from 'ag-grid-community';\n`;

describe('NGB108 grid cell renderer returns unescaped HTML', () => {
  it('reports AG Grid renderers that wrap cell data in markup', async () => {
    const res = await one('NGB108', `${AG}const link = (p: ICellRendererParams) => { if (!p.value) return ''; return '<a href="/u">' + p.data.name + '</a>'; };
export const cols: ColDef[] = [
  { field: 'name', cellRenderer: (p: ICellRendererParams) => \`<b>\${p.value}</b>\` },
  { field: 'user', cellRenderer: link },
  { field: 'x', cellRenderer({ value }: ICellRendererParams) { return \`<i>\${value ?? ''}</i>\`; } },
];`);
    expect(res.map((f) => [f.severity, f.confidence])).toEqual(Array(3).fill(['medium', 'medium']));
  });

  it('reports cell data returned as is with low confidence', async () => {
    const res = await one('NGB108', `${AG}export const c: ColDef = { cellRenderer: (p: ICellRendererParams) => p.value };`);
    expect(res.map((f) => f.confidence)).toEqual(['low']);
  });

  it('resolves renderers from another file', async () => {
    const res = await findings('NGB108', {
      'src/app/render.ts': `export const bold = (p: any) => '<b>' + p.value + '</b>';`,
      'src/app/grid.ts': `${AG}import { bold } from './render';\nexport const c: ColDef = { cellRenderer: bold };`,
    });
    expect(res.map((f) => f.location.file)).toEqual(['src/app/render.ts']);
  });

  it('reports Tabulator and Handsontable HTML renderers', async () => {
    expect(await findings('NGB108', {
      'src/app/a.ts': `import { TabulatorFull as Tabulator } from 'tabulator-tables';
new Tabulator('#t', { columns: [{ field: 'a', formatter: 'html' }, { field: 'b', formatter: (cell: any) => '<b>' + cell.getValue() + '</b>' }, { field: 'c', formatter: 'plaintext' }] });`,
      'src/app/b.ts': `import Handsontable from 'handsontable';
new Handsontable(document.body, { columns: [{ data: 'a', renderer: 'html' }, { data: 'b', renderer: 'text' }] });`,
    })).toHaveLength(3);
  });

  it('safe: constants, typed numbers, escaped values, DOM elements, components', async () => {
    expect(await one('NGB108', `${AG}import { escapeHtml } from './escape';
class NameCell {}
interface Row { count: number; status: 'on' | 'off' }
export const cols: ColDef[] = [
  { cellRenderer: (p: ICellRendererParams) => p.value ? '<i class="ok"></i>' : '<i class="no"></i>' },
  { cellRenderer: (p: { data: Row }) => \`<b>\${p.data.count}</b> \${p.data.status}\` },
  { cellRenderer: (p: ICellRendererParams) => \`<b>\${escapeHtml(p.value)}</b>\` },
  { cellRenderer: (p: ICellRendererParams) => { const el = document.createElement('b'); el.textContent = p.value; return el; } },
  { cellRenderer: NameCell },
  { cellRenderer: 'agGroupCellRenderer', valueFormatter: (p: ICellRendererParams) => \`<\${p.value}>\` },
];`)).toEqual([]);
  });

  it('false-positive regression: same property names without a grid library', async () => {
    expect(await one('NGB108', `export const c = { cellRenderer: (p: any) => \`<b>\${p.value}</b>\`, formatter: 'html', renderer: 'html' };`)).toEqual([]);
  });
});
