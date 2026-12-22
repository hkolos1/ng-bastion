import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type Confidence, type RuleFinding, type Severity } from '@ngbastion/plugin-api';
import { constantPrefix, memberName, strip } from '../shared/common.js';
import { browserCode, importOf } from '../shared/browser-code.js';
import { headerNames, objectLiteral, objectProp, requestCalls } from '../shared/http.js';
import { isPlaceholder } from '../shared/secrets.js';

/** SDKs that refuse to run in a browser unless `dangerouslyAllowBrowser` is set. */
const GUARDED_SDKS = ['openai', '@anthropic-ai/sdk', 'groq-sdk'];
/** LangChain wrappers and the option that is passed on to the guarded SDK. */
const WRAPPERS: Record<string, string> = { '@langchain/openai': 'configuration', '@langchain/anthropic': 'clientOptions' };
/** SDKs that accept a key in the browser without any opt-in. */
const UNGUARDED: Record<string, string> = { '@google/genai': 'GoogleGenAI', '@google/generative-ai': 'GoogleGenerativeAI' };
const PROVIDER_HOST = /^https:\/\/(api\.openai\.com|api\.anthropic\.com|api\.groq\.com|api\.mistral\.ai|generativelanguage\.googleapis\.com)(?=[/?#]|$)/i;
const KEY_HEADER = /^(authorization|x-api-key|x-goog-api-key)$/i;

/**
 * Where the key comes from. `none`: placeholder / empty (the key is added by a proxy) or a short-lived
 * token fetched from a backend; `user`: the visitor enters their own key; `app`: everything else.
 */
function keyOrigin(ctx: AnalysisContext, key: ts.Expression | undefined): 'none' | 'user' | 'app' {
  if (!key) return 'app';
  const r = ctx.taint.trace(key, { context: 'generic' });
  if (r.flows.some((f) => f.source.kind === 'http-response')) return 'none';
  if (r.flows.some((f) => ['user-input', 'storage'].includes(f.source.kind))) return 'user';
  const value = ctx.symbols.constantString(key);
  return value !== undefined && (value.length < 12 || isPlaceholder(value)) ? 'none' : 'app';
}

export const ngb123 = defineRule({
  meta: {
    id: 'NGB123',
    name: 'AI provider key exposed in the browser',
    category: 'sensitive-data',
    defaultSeverity: 'high',
    cwe: ['CWE-522', 'CWE-200'],
    docs: {
      description:
        'Reports AI provider clients that run in the browser with a provider API key: OpenAI, Anthropic and Groq SDK clients created with `dangerouslyAllowBrowser: true` (also through LangChain), Google Gen AI clients created with an API key, and direct requests to a provider API that send a key.',
      rationale:
        'A key used in the browser can be read by every visitor from the bundle or the network panel. It is then used to run requests at your expense, exhaust your quota and, depending on the provider, read files, batches or fine-tuned models of the same project. The SDKs block browsers for this reason and require an explicit opt-out.',
      patterns: [
        '`new OpenAI({ dangerouslyAllowBrowser: true })` and other clients of `openai`, `@anthropic-ai/sdk` and `groq-sdk` (matched by import)',
        '`new ChatOpenAI({ configuration: { dangerouslyAllowBrowser: true } })` (`@langchain/openai`) and `new ChatAnthropic({ clientOptions: { dangerouslyAllowBrowser: true } })` (`@langchain/anthropic`)',
        '`new GoogleGenAI({ apiKey })` (`@google/genai`) and `new GoogleGenerativeAI(key)` (`@google/generative-ai`)',
        '`fetch()` / `HttpClient` requests to `api.openai.com`, `api.anthropic.com`, `api.groq.com`, `api.mistral.ai` or `generativelanguage.googleapis.com` with an `Authorization`, `x-api-key` or `x-goog-api-key` header, or a `key=` query parameter',
        'Low severity when the visitor enters their own key (form input or browser storage)',
        'Not reported: placeholder keys (the key is added by a proxy), short-lived tokens fetched from a backend, and server code',
      ],
      limitations: [
        'Keys attached by an HTTP interceptor and options objects built at runtime are not followed.',
        'Other providers, and other SDKs that accept a key in the browser without an opt-in, are not recognized.',
      ],
      falsePositives: [
        'A custom `baseURL` that points to your own proxy together with a real-looking key value is reported with medium confidence.',
        'Internal tools whose users are all allowed to know the key.',
      ],
      remediation:
        'Call the provider from a backend endpoint that authenticates the user, applies rate limits and holds the key. For realtime features, let the backend issue a short-lived client token. Revoke any key that was shipped in a bundle.',
      example: {
        unsafe: `const ai = new OpenAI({ apiKey: environment.openAiKey, dangerouslyAllowBrowser: true });`,
        safe: `// The backend holds the key, authenticates the user and limits usage.
return this.http.post<Answer>('/api/assistant', { question });`,
      },
      references: [
        { title: 'OpenAI — Best practices for API key safety', url: 'https://help.openai.com/en/articles/5112595-best-practices-for-api-key-safety' },
        { title: 'Anthropic TypeScript SDK — browser support', url: 'https://github.com/anthropics/anthropic-sdk-typescript' },
        { title: 'Google — Using Gemini API keys', url: 'https://ai.google.dev/gemini-api/docs/api-key' },
      ],
    },
  },
  wholeProgram: true,
  analyze(ctx) {
    const t = ctx.ts;
    const findings: RuleFinding[] = [];
    const report = (node: ts.Node, what: string, origin: 'user' | 'app', confidence: Confidence, evidence: string[]) => {
      const severity: Severity = origin === 'user' ? 'low' : 'high';
      findings.push({
        node,
        message: origin === 'user'
          ? `${what} with a key the visitor enters; any script on the page can read it, and it is often kept in browser storage.`
          : `${what}; every visitor can extract the provider API key and use it at your expense.`,
        confidence,
        severity,
        evidenceKind: 'pattern',
        evidence,
        redactSnippet: true,
      });
    };

    for (const n of ctx.index.newExpressions) {
      const origin = importOf(ctx, n.expression);
      const arg = n.arguments?.[0];
      if (!origin || !arg) continue;
      const options = objectLiteral(ctx, arg);
      const wrapper = WRAPPERS[origin.module];
      if (GUARDED_SDKS.includes(origin.module) || wrapper) {
        const sdk = wrapper ? objectLiteral(ctx, objectProp(ctx, options, wrapper)) : options;
        const flag = objectProp(ctx, sdk, 'dangerouslyAllowBrowser');
        if (!flag || strip(ctx, flag).kind !== t.SyntaxKind.TrueKeyword) continue;
        const confidence = browserCode(ctx, n.getSourceFile());
        const key = objectProp(ctx, options, 'apiKey') ?? objectProp(ctx, sdk, 'apiKey') ?? objectProp(ctx, options, 'openAIApiKey') ?? objectProp(ctx, options, 'anthropicApiKey');
        const from = keyOrigin(ctx, key);
        if (!confidence || from === 'none') continue;
        const baseUrl = objectProp(ctx, sdk, 'baseURL');
        const proxied = !!baseUrl && !PROVIDER_HOST.test(ctx.symbols.constantString(baseUrl) ?? '');
        // The opt-in itself proves that the client is meant to run in a browser.
        report(n, `The ${origin.module} client is allowed to run in the browser (dangerouslyAllowBrowser: true)`, from, proxied ? 'medium' : 'high', ['dangerouslyAllowBrowser: true', ...(proxied ? ['custom baseURL: the key may be handled by a proxy'] : [])]);
      } else if (UNGUARDED[origin.module] === origin.name) {
        const key = origin.module === '@google/genai' ? objectProp(ctx, options, 'apiKey') : arg;
        const confidence = key && browserCode(ctx, n.getSourceFile());
        const from = keyOrigin(ctx, key);
        if (confidence && from !== 'none') report(n, `${origin.name} is created with an API key in browser code`, from, confidence, [`${origin.module} client in browser code`]);
      }
    }

    for (const r of requestCalls(ctx)) {
      const host = PROVIDER_HOST.exec(constantPrefix(ctx, r.url) ?? '')?.[1];
      if (!host || r.transport !== 'http') continue;
      const headers = objectProp(ctx, objectLiteral(ctx, r.options), 'headers');
      const header = headerNames(ctx, headers).find((h) => KEY_HEADER.test(h));
      const inQuery = /[?&]key=/.test(r.url.getText()) || /[?&]key=/.test(constantPrefix(ctx, r.url) ?? '');
      if (!header && !inQuery) continue;
      const confidence = browserCode(ctx, r.node.getSourceFile());
      const from = keyOrigin(ctx, header ? headerValue(ctx, headers!, header) : r.url);
      if (confidence && from !== 'none') report(r.node, `${r.api} sends a key to ${host} from browser code`, from, confidence, [header ? `header: ${header}` : 'query parameter: key', `host: ${host}`]);
    }
    return findings;
  },
});

/** Value of a header in `{ Name: v }`, `new HttpHeaders({ Name: v })` or `.set('Name', v)`. */
function headerValue(ctx: AnalysisContext, headers: ts.Expression, name: string): ts.Expression | undefined {
  const t = ctx.ts;
  let found: ts.Expression | undefined;
  const visit = (n: ts.Node): void => {
    if (found) return;
    if (t.isPropertyAssignment(n) && (t.isIdentifier(n.name) || t.isStringLiteralLike(n.name)) && n.name.text === name) found = n.initializer;
    else if (t.isCallExpression(n) && ['set', 'append'].includes(memberName(ctx, n.expression) ?? '') && n.arguments[1] && ctx.symbols.constantString(n.arguments[0]!) === name) found = n.arguments[1];
    else t.forEachChild(n, visit);
  };
  visit(objectLiteral(ctx, headers) ?? headers);
  return found;
}
