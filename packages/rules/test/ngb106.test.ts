import { describe, expect, it } from 'vitest';
import { findings, one } from './helpers.js';

const JQ = `import $ from 'jquery';\nconst q = () => new URLSearchParams(location.search).get('q') ?? '';\n`;

describe('NGB106 untrusted HTML in jQuery or D3', () => {
  it('traces URL data into jQuery HTML methods', async () => {
    const res = await one('NGB106', `${JQ}$('#a').html('Hello ' + q());
$('#b').find('li').append('<b>', q());
const box = $('#c');
box.replaceWith(q());
$('<div>' + q() + '</div>').appendTo('body');
$.parseHTML(q());`);
    expect(res.map((f) => [f.severity, f.confidence])).toEqual(Array(5).fill(['high', 'high']));
    expect(new Set(res.map((f) => f.location.line))).toEqual(new Set([3, 4, 6, 7, 8]));
  });

  it('traces data into D3 html(), including callbacks', async () => {
    const res = await one('NGB106', `import * as d3 from 'd3';
import { select } from 'd3-selection';
d3.select('#t').append('div').html(\`<b>\${window.name}</b>\`);
select('#t').html(() => location.hash);`);
    expect(res).toHaveLength(2);
    expect(res[0]!.message).toContain('D3 .html()');
  });

  it('an ambient $ lowers confidence', async () => {
    const res = await one('NGB106', `declare const $: any;\n$('#a').html(location.hash);`);
    expect(res.map((f) => f.confidence)).toEqual(['medium']);
  });

  it('follows values through a service (cross-file)', async () => {
    const res = await findings('NGB106', {
      'src/app/state.ts': `export class State { term = new URLSearchParams(location.search).get('t') ?? ''; }`,
      'src/app/a.ts': `import $ from 'jquery';\nimport { State } from './state';\nexport const f = (s: State) => $('#a').html(s.term);`,
    });
    expect(res.map((f) => f.location.file)).toEqual(['src/app/a.ts']);
  });

  it('typed mode: another package that declares the global JQuery interface first does not hide jQuery', async () => {
    const res = await findings('NGB106', {
      'node_modules/a-dialog/index.d.ts': `interface JQuery {}\ndeclare module 'a-dialog' { const x: JQuery; export default x; }`,
      'node_modules/jquery/index.d.ts': `declare global { interface JQuery { html(v: string): this } }\ndeclare const f: (s: string) => JQuery;\nexport default f;`,
      'src/app/a.ts': `import 'a-dialog';\nimport $ from 'jquery';\n$('#a').html(location.hash);`,
    });
    expect(res.map((f) => f.confidence)).toEqual(['high']);
  });

  it('safe: text(), jQuery objects, nodes, selectors, sanitized values', async () => {
    expect(await one('NGB106', `import DOMPurify from 'dompurify';
import * as d3 from 'd3';
${JQ}$('#a').text(q());
$('#a').append($('<b>').text(q()));
$('#a').append(document.createTextNode(q()));
$('#a').html(DOMPurify.sanitize(q()));
$('#item-' + q()).show();
$(location.hash).show();
$('#a').html('<b>static</b>');
d3.select('#a').text(q());`)).toEqual([]);
  });

  it('false-positive regression: $ and html() from other libraries', async () => {
    expect(await one('NGB106', `import * as cheerio from 'cheerio';
import { html } from 'lit';
const q = () => location.hash;
const $ = cheerio.load('<p></p>');
$('p').html(q());
class Report { html(v: string) { return v; } append(v: string) { return v; } }
new Report().html(q());
new Report().append(q());
export const t = html;`)).toEqual([]);
  });
});
