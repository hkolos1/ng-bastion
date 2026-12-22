import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type RuleFinding } from '@ngbastion/plugin-api';
import { memberName, strip } from '../shared/common.js';
import { objectLiteral, objectProp } from '../shared/http.js';
import { isTrue, packageCall, untrustedInput } from '../shared/packages.js';

const LIBXML = ['libxmljs', 'libxmljs2'];
const PARSE = ['parseXml', 'parseXmlString', 'parseXmlAsync'];
/** Boolean options (libxmljs2, libxmljs < 1 and ≥ 1) and libxmljs ≥ 1 flags that make libxml2 follow external references. */
const OPTIONS = ['noent', 'replaceEntities', 'dtdload'];
const FLAGS = ['XML_PARSE_NOENT', 'XML_PARSE_DTDLOAD'];

/** Name of the first option / flag that enables external entities or DTDs. */
function entityOption(ctx: AnalysisContext, options: ts.ObjectLiteralExpression): string | undefined {
  const t = ctx.ts;
  const option = OPTIONS.find((o) => isTrue(ctx, objectProp(ctx, options, o)));
  if (option) return option;
  const flags = objectProp(ctx, options, 'flags');
  const list = flags && strip(ctx, flags);
  if (!list || !t.isArrayLiteralExpression(list)) return undefined;
  return list.elements.map((e) => memberName(ctx, e)).find((n) => !!n && FLAGS.includes(n));
}

export const ngb141 = defineRule({
  meta: {
    id: 'NGB141',
    name: 'XML external entity expansion enabled',
    category: 'ssr',
    defaultSeverity: 'high',
    cwe: ['CWE-611', 'CWE-776'],
    docs: {
      description:
        'Reports server code that parses XML with the libxml2 bindings `libxmljs` / `libxmljs2` and turns on entity substitution (`noent: true`, `replaceEntities: true`, `XML_PARSE_NOENT`) or external DTD loading (`dtdload: true`, `XML_PARSE_DTDLOAD`). Severity is high when request data or another untrusted source reaches the parser, medium when the origin of the document is not visible.',
      rationale:
        'With these options a document can declare `<!ENTITY x SYSTEM "file:///etc/passwd">` and have the parser insert the file, or make the server request internal URLs (XXE). Despite its name, `noent` does not mean "no entities": it means "replace entities by their content". Both options are off by default. The common pure JavaScript parsers (`xml2js` / `sax`, `fast-xml-parser`, `@xmldom/xmldom`) never load external entities, so they are not reported.',
      patterns: [
        '`parseXml(xml, { noent: true })`, `parseXmlString`, `parseXmlAsync` from `libxmljs` / `libxmljs2` (any import style or `require()`)',
        '`{ replaceEntities: true }` and `{ flags: [XMLParseFlags.XML_PARSE_NOENT] }` (`libxmljs` ≥ 1), `{ dtdload: true }` / `XML_PARSE_DTDLOAD`',
        'High: the document comes from a request body, upload, query or another traced untrusted source; medium: origin not resolved; constant documents are ignored',
      ],
      limitations: [
        'Options built at runtime or spread from another object are not evaluated.',
        'Other native bindings (`libxml2-wasm`, `libxslt`, `node-libxml`) and SAX handlers that resolve entities themselves are not analyzed.',
      ],
      falsePositives: [
        'Trusted documents, such as files shipped with the server, that need entity substitution are reported with medium severity when their origin cannot be resolved.',
      ],
      remediation:
        'Remove `noent` / `replaceEntities` / `dtdload` (the defaults are safe) and keep `nonet: true`. If documents need internal entities, expand a fixed list yourself. Reject documents containing a DOCTYPE when they come from clients.',
      example: {
        unsafe: "const doc = libxml.parseXml(req.body, { noent: true });",
        safe: "const doc = libxml.parseXml(req.body, { nonet: true });",
      },
      references: [
        { title: 'OWASP — XML External Entity Prevention Cheat Sheet', url: 'https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html' },
        { title: 'libxmljs2', url: 'https://github.com/marudor/libxmljs2' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    for (const call of ctx.index.calls) {
      const xml = call.arguments[0];
      const options = objectLiteral(ctx, call.arguments[1]);
      if (!xml || !options) continue;
      const fn = packageCall(ctx, call, LIBXML);
      if (!fn || !PARSE.includes(fn)) continue;
      const option = entityOption(ctx, options);
      if (!option) continue;
      const effect = /dtdload/i.test(option) ? 'loads external DTDs' : 'replaces entities, including external ones, by their content';
      const input = untrustedInput(ctx, xml);
      if (input) {
        findings.push(input.finding(call, `${fn}() with ${option}`, `${fn}() parses untrusted XML (${input.description}) and ${option} ${effect}; a crafted document can read server files or reach internal URLs (XXE).`, 'high', [`parser option ${option}`]));
        continue;
      }
      if (ctx.taint.trace(xml).constant) continue;
      findings.push({
        node: call,
        message: `${fn}() is called with ${option}, which ${effect}; an attacker-supplied document could read server files or reach internal URLs (XXE).`,
        confidence: 'medium',
        severity: 'medium',
        evidenceKind: 'pattern',
        evidence: [`parser option ${option}`, 'origin of the document not resolved'],
      });
    }
    return findings;
  },
});
