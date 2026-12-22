// NGB119: a fixed challenge makes a captured assertion valid forever.
const PASSKEY_CHALLENGE = new TextEncoder().encode('showcase-login');

export function signInWithPasskey(): Promise<Credential | null> {
  return navigator.credentials.get({ publicKey: { challenge: PASSKEY_CHALLENGE, rpId: 'example.com' } });
}

/** Safe counterpart: the options, including the challenge, are issued by the server. */
export async function signInWithServerChallenge(): Promise<Credential | null> {
  const response = await fetch('/api/webauthn/options', { method: 'POST' });
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(await response.json());
  return navigator.credentials.get({ publicKey });
}
