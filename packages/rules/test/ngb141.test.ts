import { describe, expect, it } from 'vitest';
import { findings } from './helpers.js';

const SERVER = `import type { Request, Response } from 'express';
import libxml from 'libxmljs2';
`;

describe('NGB141 XML external entity expansion', () => {
  it('reports entity substitution and DTD loading for request data', async () => {
    const res = await findings('NGB141', {
      'src/server.ts': `${SERVER}import { parseXmlAsync, XMLParseFlags } from 'libxmljs';
export async function h(req: Request, res: Response) {
  libxml.parseXml(req.body, { noent: true });
  libxml.parseXmlString(req.body.toString(), { dtdload: true });
  await parseXmlAsync(req.body, { replaceEntities: true });
  const options = { flags: [XMLParseFlags.XML_PARSE_NOENT] };
  await parseXmlAsync(req.body, options);
}`,
    });
    expect(res.map((r) => [r.location.line, r.severity, r.confidence])).toEqual([[5, 'high', 'high'], [6, 'high', 'high'], [7, 'high', 'high'], [9, 'high', 'high']]);
    expect(res[0]!.message).toMatch(/noent.*XXE/);
    expect(res[0]!.trace?.map((s) => s.kind)).toEqual(['source', 'sink']);
  });

  it('follows the document across files and require()', async () => {
    const res = await findings('NGB141', {
      'src/xml.ts': `const libxml = require('libxmljs');
export function parse(xml: string) { return libxml.parseXml(xml, { noent: true }); }`,
      'src/server.ts': `import type { Request } from 'express';
import { parse } from './xml';
export function h(req: Request) { return parse(req.body); }`,
    });
    expect(res).toHaveLength(1);
    expect(res[0]).toMatchObject({ severity: 'high', evidenceKind: 'dataflow' });
    expect(res[0]!.location.file).toMatch(/xml\.ts$/);
  });

  it('medium severity when the origin of the document is unknown', async () => {
    const res = await findings('NGB141', { 'src/server.ts': `${SERVER}export const parse = (xml: string) => libxml.parseXml(xml, { noent: true });` });
    expect(res.map((r) => [r.severity, r.confidence, r.evidenceKind])).toEqual([['medium', 'medium', 'pattern']]);
  });

  it('safe: default options, explicit false, constant documents', async () => {
    expect(await findings('NGB141', {
      'src/server.ts': `${SERVER}export function h(req: Request, res: Response) {
  libxml.parseXml(req.body);
  libxml.parseXml(req.body, { nonet: true, noent: false });
  libxml.parseXml('<a>&amp;</a>', { noent: true });
}`,
    })).toEqual([]);
  });

  it('false-positive regression: other parsers and local functions with the same names', async () => {
    expect(await findings('NGB141', {
      'src/server.ts': `import type { Request, Response } from 'express';
import { XMLParser } from 'fast-xml-parser';
import { parseXml as other } from 'some-parser';
function parseXml(xml: string, o: { noent: boolean }) { return xml + o.noent; }
export function h(req: Request, res: Response) {
  parseXml(req.body, { noent: true });
  other(req.body, { noent: true });
  new XMLParser({ processEntities: true }).parse(req.body);
}`,
    })).toEqual([]);
  });
});
