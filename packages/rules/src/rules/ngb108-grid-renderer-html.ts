import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type RuleFinding } from '@ngbastion/plugin-api';
import { strip } from '../shared/common.js';
import { returns } from '../shared/functions.js';
import { chainRoot, importsLibrary, textLeaves, type Library } from '../shared/ui-libs.js';

interface Grid extends Library {
  label: string;
  /** Column properties whose callbacks return HTML. */
  callbacks: readonly string[];
  /** Built-in renderers that write the cell value as HTML: property → name. */
  builtin?: { property: string; value: string };
  /** Methods of the callback parameter that return cell data. */
  accessors: ReadonlySet<string>;
}

const GRIDS: Grid[] = [
  {
    label: 'AG Grid',
    modules: ['ag-grid-community', 'ag-grid-enterprise', 'ag-grid-angular', '@ag-grid-community/core', '@ag-grid-community/angular', '@ag-grid-enterprise/all-modules'],
    callbacks: ['cellRenderer', 'innerRenderer', 'groupRowRenderer', 'fullWidthCellRenderer', 'loadingCellRenderer'],
    accessors: new Set(['getValue']),
  },
  { label: 'Tabulator', modules: ['tabulator-tables'], callbacks: ['formatter', 'titleFormatter', 'groupHeader'], builtin: { property: 'formatter', value: 'html' }, accessors: new Set(['getValue', 'getData', 'getRow', 'getInitialValue']) },
  { label: 'Handsontable', modules: ['handsontable', '@handsontable/angular', '@handsontable/angular-wrapper'], callbacks: [], builtin: { property: 'renderer', value: 'html' }, accessors: new Set() },
];

/** The static type rules out markup: numbers, booleans, string-literal unions, DOM nodes. */
function cannotBeHtml(ctx: AnalysisContext, e: ts.Expression): boolean {
  const type = ctx.checker.getTypeAtLocation(e);
  const f = ctx.ts.TypeFlags;
  const flags = f.NumberLike | f.BooleanLike | f.StringLiteral | f.EnumLike | f.Null | f.Undefined;
  return (type.isUnion() ? type.types : [type]).every((x) => !!(x.flags & flags)) || ctx.symbols.typeOrigin(e)?.module === 'dom';
}

/** Expression in the returned string that carries cell data from the callback parameter. */
function cellData(ctx: AnalysisContext, value: ts.Expression, fn: ts.SignatureDeclaration, accessors: ReadonlySet<string>): ts.Expression | undefined {
  const t = ctx.ts;
  return textLeaves(ctx, value).find((e) => {
    const root = chainRoot(ctx, e, accessors);
    if (!t.isIdentifier(root)) return false;
    let d: ts.Node | undefined = ctx.symbols.declarationOf(root);
    // ({ value }) => `<b>${value}</b>`; the undestructured parameter itself is not cell data.
    if (!(d && t.isBindingElement(d)) && root === strip(ctx, e)) return false;
    while (d && (t.isBindingElement(d) || t.isObjectBindingPattern(d))) d = d.parent;
    return !!d && t.isParameter(d) && d.parent === fn && !cannotBeHtml(ctx, e);
  });
}

/** Constant text of the returned expression contains a tag. */
function hasMarkup(ctx: AnalysisContext, value: ts.Expression): boolean {
  const t = ctx.ts;
  let found = false;
  const visit = (n: ts.Node): void => {
    if (found || t.isCallExpression(n)) return;
    if ((t.isStringLiteralLike(n) || t.isTemplateHead(n) || t.isTemplateMiddle(n) || t.isTemplateTail(n)) && /<[a-z/]/i.test(n.text)) found = true;
    t.forEachChild(n, visit);
  };
  visit(value);
  return found;
}

export const ngb108 = defineRule({
  meta: {
    id: 'NGB108',
    name: 'Grid cell renderer returns unescaped HTML',
    category: 'angular-xss',
    defaultSeverity: 'medium',
    cwe: ['CWE-79'],
    docs: {
      description:
        'Reports data-grid renderer callbacks that put cell data into the string they return, which the grid inserts as HTML: AG Grid `cellRenderer` / `innerRenderer` functions, Tabulator `formatter` functions, and the built-in `formatter: "html"` (Tabulator) and `renderer: "html"` (Handsontable).',
      rationale:
        'AG Grid documents a function cell renderer as "a function returning an HTML string or a DOM object" and assigns the string to `innerHTML`; without a renderer the same value is written as text. Adding `<b>…</b>` around a customer name therefore turns safe output into stored XSS, usually in the back-office screens of privileged users.',
      patterns: [
        'AG Grid: `cellRenderer`, `innerRenderer`, `groupRowRenderer`, `fullWidthCellRenderer`, `loadingCellRenderer` functions (inline, method or referenced) whose returned string contains markup together with `params.value`, `params.data.x` or a destructured `value` → medium confidence',
        'The same callbacks returning cell data as is (`(p) => p.value`), which is parsed as HTML too → low confidence',
        'Tabulator `formatter` / `titleFormatter` / `groupHeader` functions using `cell.getValue()` / `getData()`; `formatter: "html"`; Handsontable `renderer: "html"`',
        'Only in files that import the grid library',
        'Not reported: values whose type is number, boolean or a string-literal union, values passed through any function (`escapeHtml(p.value)`, `formatDate(p.value)`), DOM elements and component renderers',
      ],
      limitations: [
        'Whether the column contains user-entered text is not known; the finding describes the missing escaping.',
        'Renderers registered by name, and column definitions in files that do not import the grid library, are not analyzed.',
        'Functions applied to the value are assumed to escape it.',
      ],
      falsePositives: [
        'Untyped columns that only hold numbers or server-generated codes. Type the row data (`ICellRendererParams<Row>`) or return a DOM element.',
      ],
      remediation:
        'Use an Angular component as `cellRenderer`, or create an element and set `textContent`. Use `valueFormatter` when only the text changes: its result is written as text.',
      example: {
        unsafe: `{ field: 'name', cellRenderer: (p: ICellRendererParams) => \`<b>\${p.value}</b>\` }`,
        safe: `{ field: 'name', cellRenderer: (p: ICellRendererParams) => {
  const b = document.createElement('b');
  b.textContent = p.value;
  return b;
} }`,
      },
      references: [
        { title: 'AG Grid — Cell renderer functions', url: 'https://www.ag-grid.com/angular-data-grid/component-cell-renderer/' },
        { title: 'Tabulator — Formatters', url: 'https://tabulator.info/docs/6.3/format' },
        { title: 'Handsontable — Security', url: 'https://handsontable.com/docs/javascript-data-grid/security/' },
      ],
    },
  },
  analyze(ctx) {
    const t = ctx.ts;
    const findings: RuleFinding[] = [];
    for (const sf of ctx.sourceFiles) {
      for (const grid of GRIDS.filter((g) => importsLibrary(ctx, g, sf))) {
        const visit = (n: ts.Node): void => {
          t.forEachChild(n, visit);
          if (!(t.isPropertyAssignment(n) || t.isMethodDeclaration(n)) || !t.isObjectLiteralExpression(n.parent)) return;
          const key = t.isIdentifier(n.name) || t.isStringLiteralLike(n.name) ? n.name.text : '';
          if (grid.builtin?.property === key && t.isPropertyAssignment(n) && ctx.symbols.constantString(n.initializer) === grid.builtin.value) {
            findings.push({
              node: n,
              message: `${grid.label} ${key}: '${grid.builtin.value}' writes the cell value to the page as HTML without sanitization.`,
              confidence: 'medium',
              evidenceKind: 'pattern',
              evidence: [`built-in ${grid.label} HTML ${key}`],
            });
            return;
          }
          if (!grid.callbacks.includes(key)) return;
          const fn = t.isMethodDeclaration(n) ? n : ctx.flow.resolveFunction(n.initializer);
          for (const r of fn ? returns(ctx, fn) : []) {
            const data = cellData(ctx, r, fn!, grid.accessors);
            if (!data) continue;
            const markup = hasMarkup(ctx, r);
            findings.push({
              node: r,
              message: `${grid.label} ${key} returns '${data.getText().slice(0, 50)}' ${markup ? 'inside an HTML string' : 'as a string'} without escaping; the grid inserts it with innerHTML.`,
              confidence: markup ? 'medium' : 'low',
              evidenceKind: 'pattern',
              evidence: [`${key} callback of ${grid.label}`, markup ? 'returned string contains markup and cell data' : 'a returned string is parsed as HTML even without markup'],
            });
            break;
          }
        };
        visit(sf);
      }
    }
    return findings;
  },
});
