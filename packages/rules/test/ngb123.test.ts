import { describe, expect, it } from 'vitest';
import { findings, NG, one } from './helpers.js';

const ENV = `declare const environment: { aiKey: string };\n`;

describe('NGB123 AI provider key exposed in the browser', () => {
  it('reports SDK clients with the browser opt-in', async () => {
    const res = await one('NGB123', `${ENV}import OpenAI, { AzureOpenAI } from 'openai';
import Anthropic from '@anthropic-ai/sdk';
import { Groq } from 'groq-sdk';
import { ChatOpenAI } from '@langchain/openai';
export const a = new OpenAI({ apiKey: environment.aiKey, dangerouslyAllowBrowser: true });
export const b = new AzureOpenAI({ apiKey: environment.aiKey, dangerouslyAllowBrowser: true });
const options = { apiKey: environment.aiKey, dangerouslyAllowBrowser: true };
export const c = new Anthropic(options);
export const d = new Groq({ apiKey: environment.aiKey, dangerouslyAllowBrowser: true });
export const e = new ChatOpenAI({ apiKey: environment.aiKey, configuration: { dangerouslyAllowBrowser: true } });`);
    expect(res.map((f) => f.location.line)).toEqual([6, 7, 9, 10, 11]);
    expect(res.every((f) => f.severity === 'high' && f.confidence === 'high')).toBe(true);
  });

  it('reports Google Gen AI clients and direct provider requests', async () => {
    const res = await one('NGB123', `${NG}${ENV}import { GoogleGenAI } from '@google/genai';
export const g = new GoogleGenAI({ apiKey: environment.aiKey });
export const f = () => fetch('https://api.openai.com/v1/responses', { method: 'POST', headers: { Authorization: 'Bearer ' + environment.aiKey } });
export class S { private http = inject(HttpClient);
  ask() { return this.http.post(\`https://generativelanguage.googleapis.com/v1beta/models/m:generateContent?key=\${environment.aiKey}\`, {}); } }`);
    expect(res).toHaveLength(3);
    expect(res.every((f) => f.severity === 'high' && f.confidence === 'medium')).toBe(true);
  });

  it('lowers severity when the visitor enters their own key, and confidence behind a custom baseURL', async () => {
    const res = await one('NGB123', `${ENV}import OpenAI from 'openai';
export const own = new OpenAI({ apiKey: localStorage.getItem('key') ?? '', dangerouslyAllowBrowser: true });
export const proxied = new OpenAI({ apiKey: environment.aiKey, baseURL: '/api/openai', dangerouslyAllowBrowser: true });`);
    expect(res.map((f) => [f.severity, f.confidence])).toEqual([['high', 'medium'], ['low', 'high']]);
  });

  it('safe: server code, no opt-in, placeholder key with a proxy, short-lived backend token', async () => {
    expect(await findings('NGB123', {
      'src/server.ts': `import OpenAI from 'openai';\nexport const a = new OpenAI({ apiKey: process.env['KEY'], dangerouslyAllowBrowser: true });`,
      'src/app/ai.ts': `import OpenAI from 'openai';
export const a = new OpenAI({ apiKey: 'unused', baseURL: '/api/openai', dangerouslyAllowBrowser: true });
export const b = new OpenAI({ dangerouslyAllowBrowser: false, apiKey: 'x' });
export async function realtime() {
  const token = await (await fetch('/api/token')).text();
  return fetch('https://api.openai.com/v1/realtime/calls', { method: 'POST', headers: { Authorization: 'Bearer ' + token } });
}`,
    })).toEqual([]);
  });

  it('false-positive regression: look-alike classes and other hosts', async () => {
    expect(await one('NGB123', `${ENV}class OpenAI { constructor(readonly o: object) {} }
export const a = new OpenAI({ apiKey: environment.aiKey, dangerouslyAllowBrowser: true });
export const f = () => fetch('https://api.openai.com.example.org/v1', { headers: { Authorization: environment.aiKey } });
export const g = () => fetch('https://api.openai.com/v1/models');`)).toEqual([]);
  });
});
