import { describe, expect, it } from 'vitest';
import { findings } from './helpers.js';

const lines = (res: { location: { line: number } }[]) => res.map((r) => r.location.line);

describe('NGB145 JWT lifetime not enforced', () => {
  it('reports ignoreExpiration in every supported library', async () => {
    const res = await findings('NGB145', {
      'src/server.ts': `import jwt from 'jsonwebtoken';
import { expressjwt } from 'express-jwt';
import { Strategy } from 'passport-jwt';
import { PassportStrategy } from '@nestjs/passport';
import { JwtService } from '@nestjs/jwt';
declare const key: string;
export const a = (t: string) => jwt.verify(t, key, { algorithms: ['RS256'], ignoreExpiration: true });
export const b = expressjwt({ secret: key, algorithms: ['RS256'], ignoreExpiration: true });
export const c = new Strategy({ secretOrKey: key, ignoreExpiration: true }, () => undefined);
export class JwtStrategy extends PassportStrategy(Strategy) { constructor() { super({ secretOrKey: key, ignoreExpiration: true }); } }
export class Auth { constructor(private jwtService: JwtService) {} check(t: string) { return this.jwtService.verifyAsync(t, { ignoreExpiration: true }); } }`,
    });
    expect(lines(res).sort((x, y) => x - y)).toEqual([7, 8, 9, 10, 11]);
    expect(new Set(res.map((r) => `${r.severity}/${r.confidence}`))).toEqual(new Set(['high/high']));
  });

  it('medium: tokens issued without an expiry', async () => {
    const res = await findings('NGB145', {
      'src/server.ts': `import * as jwt from 'jsonwebtoken';
import { SignJWT } from 'jose';
declare const key: string;
export const a = (id: string) => jwt.sign({ sub: id }, key);
export const b = (id: string) => jwt.sign({ sub: id }, key, { algorithm: 'HS256' });
export const c = (id: string, k: Uint8Array) => new SignJWT({ sub: id }).setProtectedHeader({ alg: 'HS256' }).setIssuedAt().sign(k);`,
    });
    expect(res.map((r) => [r.location.line, r.severity, r.confidence])).toEqual([[4, 'medium', 'medium'], [5, 'medium', 'medium'], [6, 'medium', 'medium']]);
  });

  it('safe: expiry set, unknown payloads or options, manual exp check', async () => {
    expect(await findings('NGB145', {
      'src/server.ts': `import jwt from 'jsonwebtoken';
import { SignJWT } from 'jose';
declare const key: string; declare const options: jwt.SignOptions; declare const k: Uint8Array;
export const a = (id: string) => jwt.sign({ sub: id }, key, { expiresIn: '15m' });
export const b = (id: string) => jwt.sign({ sub: id, exp: 1 }, key);
export const c = (id: string) => jwt.sign({ sub: id }, key, options);
export const d = (user: object) => jwt.sign({ ...user }, key);
export const e = (user: object) => jwt.sign(user, key);
export const f = (id: string) => new SignJWT({ sub: id }).setProtectedHeader({ alg: 'HS256' }).setExpirationTime('2h').sign(k);
export const g = (t: string) => jwt.verify(t, key, { ignoreExpiration: false });
export function rotate(t: string) {
  const claims = jwt.verify(t, key, { ignoreExpiration: true }) as jwt.JwtPayload;
  if (claims.exp! < Date.now() / 1000 - 3600) throw new Error('too old');
  return claims;
}`,
    })).toEqual([]);
  });

  it('false-positive regression: other sign() / verify() functions', async () => {
    expect(await findings('NGB145', {
      'src/server.ts': `import { sign, verify } from 'node:crypto';
import { sign as cookieSign } from 'cookie-signature';
class Signer { sign(o: object, k: string) { return k; } verify(t: string, k: string, o: { ignoreExpiration: boolean }) { return o; } }
const jwt = new Signer();
export const a = jwt.sign({ sub: '1' }, 'k');
export const b = jwt.verify('t', 'k', { ignoreExpiration: true });
export const c = [sign, verify, cookieSign({ sub: 1 } as never, 'k')];`,
    })).toEqual([]);
  });
});
