import { describe, expect, it } from 'vitest';
import { one } from './helpers.js';

describe('NGB119 weak WebAuthn ceremony', () => {
  it('reports constant challenges in the browser', async () => {
    const res = await one('NGB119', `import { startAuthentication } from '@simplewebauthn/browser';
const publicKey = { challenge: new TextEncoder().encode('login'), rpId: 'example.com' };
export const a = () => navigator.credentials.get({ publicKey });
export const b = () => navigator.credentials.create({ publicKey: { challenge: new Uint8Array([1, 2, 3]) } as never });
export const c = () => startAuthentication({ optionsJSON: { challenge: 'AAAA' } });`);
    expect(res).toHaveLength(3);
    expect(res[0]).toMatchObject({ severity: 'high', confidence: 'high' });
  });

  it('reports browser-generated challenges with medium confidence', async () => {
    const res = await one('NGB119', `export async function a() {
  const challenge = new Uint8Array(32);
  crypto.getRandomValues(challenge);
  return navigator.credentials.get({ publicKey: { challenge } });
}
export const b = () => navigator.credentials.get({ publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)) } });`);
    expect(res.map((f) => `${f.severity}/${f.confidence}`)).toEqual(['medium/medium', 'medium/medium']);
  });

  it('reports server verification against values from the same request', async () => {
    const res = await one('NGB119', `import { generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse } from '@simplewebauthn/server';
import type { Request, Response } from 'express';
export async function finish(req: Request, res: Response) {
  const { challenge } = req.body;
  await verifyAuthenticationResponse({ response: req.body, expectedChallenge: challenge, expectedOrigin: req.headers.origin } as never);
  await verifyRegistrationResponse({ response: req.body, expectedChallenge: () => true, expectedOrigin: 'https://example.com' } as never);
  await generateRegistrationOptions({ challenge: 'static' } as never);
}`);
    expect(res).toHaveLength(4);
    expect(res.every((f) => f.severity === 'high')).toBe(true);
  });

  it('safe: server-issued challenge, session lookup keyed by request data', async () => {
    expect(await one('NGB119', `import { startRegistration } from '@simplewebauthn/browser';
import { generateAuthenticationOptions, verifyAuthenticationResponse } from '@simplewebauthn/server';
import type { Request, Response } from 'express';
declare const challenges: Map<string, string>;
export async function browser(options: any) {
  await navigator.credentials.get({ publicKey: options });
  await navigator.credentials.get({ publicKey: { ...options, challenge: Uint8Array.from(atob(options.challenge), (c) => c.charCodeAt(0)) } });
  await startRegistration({ optionsJSON: options });
}
export async function finish(req: Request, res: Response) {
  await generateAuthenticationOptions({ rpID: 'example.com' });
  await verifyAuthenticationResponse({ response: req.body, expectedChallenge: challenges.get(req.body.userId)!, expectedOrigin: 'https://example.com' } as never);
  await verifyAuthenticationResponse({ response: req.body, expectedChallenge: (req as any).session.challenge, expectedOrigin: 'https://example.com' } as never);
}`)).toEqual([]);
  });

  it('false-positive regression: local PRF use, password credentials and look-alikes', async () => {
    expect(await one('NGB119', `export const a = () => navigator.credentials.get({ publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)), extensions: { prf: { eval: { first: new Uint8Array(32) } } } } } as never);
export const b = () => navigator.credentials.get({ password: true } as never);
const vault = { credentials: { get: (o: unknown) => o } };
vault.credentials.get({ publicKey: { challenge: 'static' } });`)).toEqual([]);
  });

  it('false-positive regression: local key derivation with the prf extension and a constant challenge', async () => {
    const code = (extensions: string) => `export async function unlock(salt: ArrayBuffer) {
  const options: CredentialRequestOptions = { publicKey: { challenge: new Uint8Array(32), ${extensions} } };
  return navigator.credentials.get(options);
}`;
    expect(await one('NGB119', code('extensions: { prf: { eval: { first: salt } } } as any'))).toEqual([]);
    expect(await one('NGB119', code('extensions: { credProps: true } as any'))).toHaveLength(1);
  });
});
