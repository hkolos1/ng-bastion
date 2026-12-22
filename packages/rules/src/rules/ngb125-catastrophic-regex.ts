import type * as ts from 'typescript';
import { defineRule, lowerConfidence, type AnalysisContext, type RuleFinding, type Severity } from '@ngbastion/plugin-api';
import { memberName, receiverOf, strip } from '../shared/common.js';
import { exponentialBacktracking } from '../shared/regex-backtracking.js';
import { flowFinding, REQUEST_KINDS, taintedFlow } from '../shared/server-flow.js';
import { isServerFile } from '../shared/server.js';

const STRING_METHODS = ['match', 'matchAll', 'search', 'replace', 'replaceAll', 'split'];

/** Source and flags of a regex literal, `new RegExp('constant')`, or a `const` / property holding one. */
function regexOf(ctx: AnalysisContext, e: ts.Expression, depth = 0): { source: string; flags: string } | undefined {
  const t = ctx.ts;
  const x = strip(ctx, e);
  if (t.isRegularExpressionLiteral(x)) {
    const end = x.text.lastIndexOf('/');
    return { source: x.text.slice(1, end), flags: x.text.slice(end + 1) };
  }
  if ((t.isNewExpression(x) || t.isCallExpression(x)) && t.isIdentifier(x.expression) && x.expression.text === 'RegExp' && x.arguments?.[0]) {
    const own = ctx.symbols.declarationOf(x.expression);
    if (own && !own.getSourceFile().isDeclarationFile) return undefined;
    const source = ctx.symbols.constantString(x.arguments[0]);
    return source === undefined ? regexOf(ctx, x.arguments[0], depth + 1) : { source, flags: (x.arguments[1] && ctx.symbols.constantString(x.arguments[1])) ?? '' };
  }
  if (depth > 3 || !(t.isIdentifier(x) || t.isPropertyAccessExpression(x))) return undefined;
  const d = ctx.symbols.declarationOf(x);
  return d && (t.isVariableDeclaration(d) || t.isPropertyDeclaration(d) || t.isPropertyAssignment(d)) && d.initializer ? regexOf(ctx, d.initializer, depth + 1) : undefined;
}

export const ngb125 = defineRule({
  meta: {
    id: 'NGB125',
    name: 'Catastrophic regular expression on untrusted input',
    category: 'security-config',
    defaultSeverity: 'medium',
    cwe: ['CWE-1333', 'CWE-400'],
    docs: {
      description:
        'Reports constant regular expressions with provable exponential backtracking that are applied to untrusted text (URL and route parameters, postMessage data, form input, server request data). A pattern is reported only when the analysis can name an attack string: a character to repeat, which the nested quantifiers can split in exponentially many ways, and a character that makes the match fail.',
      rationale:
        'JavaScript engines try every way to split the input before they give up. With a pattern such as `^(\\w+\\s?)*$`, about 30 characters are enough to block the thread for seconds, and each further character doubles the time. In an SSR server one request stops rendering for all users; in the browser a prepared link freezes the tab.',
      patterns: [
        'Nested unbounded quantifiers over the same character: `(a+)+$`, `(\\w+\\s?)*$`, `([a-z0-9]+[._-]?)+@`, `(.*a)*b`',
        'Unbounded groups whose alternatives match the same character: `(\\w|\\d)+$`, `(a|aa)+$`',
        'Only when a required element after the group must fail; `(a+)+` at the end of a pattern without `$` always succeeds and is not reported',
        'Regex literals, `new RegExp(\'constant\')`, and `const` variables or class fields holding them, used with `.test()`, `.exec()`, `.match()`, `.matchAll()`, `.search()`, `.replace()`, `.replaceAll()`, `.split()`',
        'Severity: high in server code, medium for values another party controls (URL, message), low for text the user types into their own page',
      ],
      limitations: [
        'Polynomial backtracking (`\\s+$`, `(.*),(.*),(.*)`) is not reported.',
        'Patterns with lookarounds, backreferences or the `v` flag, and ambiguity that needs a repeated text of several characters (`(ab|abab)+$`), are not analyzed.',
        '`Validators.pattern()` and the HTML `pattern` attribute are not checked; they run on text typed by the user.',
      ],
      falsePositives: [
        'A length check before the match helps only when it allows fewer than about 25 characters; such checks are not evaluated.',
      ],
      remediation:
        'Rewrite the pattern so that every input can be matched in only one way: remove the inner quantifier (`^[\\w\\s]*$`), or make the separator mandatory (`^\\w+(?:\\s\\w+)*$`). For untrusted input on the server, a linear-time engine such as RE2 is an alternative.',
      example: {
        unsafe: `const NAME = /^(\\w+\\s?)*$/;
if (NAME.test(req.query.name)) { /* … */ }`,
        safe: `const NAME = /^\\w+(?:\\s\\w+)*$/;
if (NAME.test(req.query.name)) { /* … */ }`,
      },
      references: [
        { title: 'OWASP — Regular expression Denial of Service (ReDoS)', url: 'https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS' },
        { title: 'V8 — An additional non-backtracking RegExp engine', url: 'https://v8.dev/blog/non-backtracking-regexp' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    for (const call of ctx.index.calls) {
      const method = memberName(ctx, call.expression);
      const recv = receiverOf(ctx, call.expression);
      const arg = call.arguments[0];
      if (!method || !recv || !arg) continue;
      const [pattern, text] = method === 'test' || method === 'exec' ? [recv, arg] : STRING_METHODS.includes(method) ? [arg, recv] : [];
      const re = pattern && regexOf(ctx, pattern);
      const attack = re && exponentialBacktracking(re.source, re.flags);
      if (!attack || !text) continue;
      const tv = taintedFlow(ctx, text, { kinds: [...REQUEST_KINDS, 'window-name', 'referrer'] });
      if (!tv) continue;
      const self = tv.flow.source.kind === 'user-input';
      const server = isServerFile(ctx, call.getSourceFile());
      const severity: Severity = server ? 'high' : self ? 'low' : 'medium';
      const shown = `/${re.source.length > 80 ? `${re.source.slice(0, 80)}…` : re.source}/${re.flags}`;
      const f = flowFinding(ctx, call, tv, `${method}() with ${shown}`, `${shown} backtracks exponentially and is applied to ${tv.flow.source.description}; a short crafted value blocks ${server ? 'the server' : 'the page'} (ReDoS).`, {
        severity,
        evidence: [`attack string: ${JSON.stringify(attack.pump)} repeated about 30 times, then ${JSON.stringify(attack.fail)} (after any text the pattern requires first)`],
      });
      findings.push(severity === 'low' ? { ...f, confidence: lowerConfidence(f.confidence) } : f);
    }
    return findings;
  },
});
