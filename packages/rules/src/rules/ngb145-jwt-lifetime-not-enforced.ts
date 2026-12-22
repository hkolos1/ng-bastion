import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type RuleFinding } from '@ngbastion/plugin-api';
import { memberName, receiverOf, strip } from '../shared/common.js';
import { objectLiteral, objectProp } from '../shared/http.js';
import { exportOf, hasSpread, isTrue, packageCall, packageType } from '../shared/packages.js';

/** Options literal of a JWT verification that supports `ignoreExpiration`, with the API name. */
function verification(ctx: AnalysisContext, call: ts.CallExpression): { api: string; options: ts.Expression | undefined } | undefined {
  const t = ctx.ts;
  const x = exportOf(ctx, call.expression);
  if (x?.module === 'jsonwebtoken' && x.name === 'verify') return { api: 'jwt.verify()', options: call.arguments[2] };
  if (x?.module === 'express-jwt' && ['default', 'expressjwt', 'expressJwt'].includes(x.name)) return { api: 'express-jwt', options: call.arguments[0] };
  // class JwtStrategy extends PassportStrategy(Strategy) { constructor() { super({ … }) } }
  if (call.expression.kind === t.SyntaxKind.SuperKeyword) {
    let c: ts.Node = call;
    while (c.parent && !t.isClassLike(c)) c = c.parent;
    const base = t.isClassLike(c) ? c.heritageClauses?.find((h) => h.token === t.SyntaxKind.ExtendsKeyword)?.types[0]?.expression : undefined;
    const strategy = base && t.isCallExpression(base) ? base.arguments[0] : base;
    return strategy && exportOf(ctx, strategy)?.module === 'passport-jwt' ? { api: 'passport-jwt Strategy', options: call.arguments[0] } : undefined;
  }
  const method = memberName(ctx, call.expression);
  if (method === 'verify' || method === 'verifyAsync') {
    const type = packageType(ctx, receiverOf(ctx, call.expression)!);
    if (type?.module === '@nestjs/jwt' && type.name === 'JwtService') return { api: `JwtService.${method}()`, options: call.arguments[1] };
  }
  return undefined;
}

/** Visible payload literal without an `exp` claim. */
function payloadWithoutExp(ctx: AnalysisContext, e: ts.Expression | undefined): boolean {
  const o = objectLiteral(ctx, e);
  return !!o && !hasSpread(ctx, o) && !objectProp(ctx, o, 'exp');
}

/** Names of the methods chained between `new SignJWT(payload)` and `.sign()`. */
function joseChain(ctx: AnalysisContext, call: ts.CallExpression): { methods: string[]; payload: ts.Expression | undefined } | undefined {
  const t = ctx.ts;
  const methods: string[] = [];
  let e = receiverOf(ctx, call.expression);
  while (e) {
    const x = strip(ctx, e);
    if (t.isNewExpression(x)) return packageCall(ctx, x, ['jose']) === 'SignJWT' ? { methods, payload: x.arguments?.[0] } : undefined;
    if (!t.isCallExpression(x)) return undefined;
    methods.push(memberName(ctx, x.expression) ?? '');
    e = receiverOf(ctx, x.expression);
  }
  return undefined;
}

export const ngb145 = defineRule({
  meta: {
    id: 'NGB145',
    name: 'JWT lifetime not enforced',
    category: 'ssr',
    defaultSeverity: 'high',
    cwe: ['CWE-613'],
    docs: {
      description:
        'Reports server code that accepts expired JSON Web Tokens (`ignoreExpiration: true` in `jsonwebtoken`, `express-jwt`, `passport-jwt` or the NestJS `JwtService`) — high — and tokens issued without an expiry: `jwt.sign()` without `expiresIn` / `exp`, `new SignJWT()` (`jose`) without `setExpirationTime()` — medium. Missing signature verification and the `none` algorithm are NGB059.',
      rationale:
        'JWTs cannot be revoked without extra state, so the expiry is what limits the damage of a leaked token. With `ignoreExpiration` a token copied from a log, a backup or an old device stays valid forever; a token issued without `exp` has the same problem because verifiers only check the claim when it exists.',
      patterns: [
        '`jwt.verify(token, key, { ignoreExpiration: true })`, `expressjwt({ …, ignoreExpiration: true })`, `new Strategy({ …, ignoreExpiration: true })` / `super({ … })` in a class extending `PassportStrategy(Strategy)` (`passport-jwt`), `jwtService.verify(token, { ignoreExpiration: true })` (`@nestjs/jwt`) — high',
        'Not reported when the function that calls `verify` reads the `exp` claim itself',
        '`jwt.sign({ … }, key)` whose payload literal has no `exp` and whose options have no `expiresIn` — medium',
        '`new SignJWT({ … })….sign(key)` without `.setExpirationTime()` in the chain and without `exp` — medium',
      ],
      limitations: [
        'Payloads and options that are not visible as object literals, or that contain a spread, are not judged.',
        'Very long lifetimes (`expiresIn: "10y"`) are not reported. NestJS `JwtService.sign()` takes its lifetime from the module configuration and is not checked.',
      ],
      falsePositives: [
        'Logout and token-rotation endpoints sometimes accept an expired token on purpose to identify the session to revoke; document an exception there.',
        'Tokens stored and revoked on the server (API keys in JWT form) may intentionally have no expiry.',
      ],
      remediation:
        'Remove `ignoreExpiration` and issue short-lived access tokens (`expiresIn: "15m"`) together with revocable refresh tokens. Use `clockTolerance` for clock skew. Require the claim when verifying (`maxAge`, or `requiredClaims: ["exp"]` in jose).',
      example: {
        unsafe: 'const claims = jwt.verify(token, publicKey, { algorithms: ["RS256"], ignoreExpiration: true });',
        safe: 'const claims = jwt.verify(token, publicKey, { algorithms: ["RS256"], clockTolerance: 30 });',
      },
      references: [
        { title: 'jsonwebtoken — verify options and token expiration', url: 'https://github.com/auth0/node-jsonwebtoken' },
        { title: 'OWASP — JSON Web Token Cheat Sheet', url: 'https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html' },
      ],
    },
  },
  analyze(ctx) {
    const t = ctx.ts;
    const findings: RuleFinding[] = [];
    const ignoring = (node: ts.Node, api: string, options: ts.Expression | undefined) => {
      const flag = objectProp(ctx, objectLiteral(ctx, options), 'ignoreExpiration');
      if (!isTrue(ctx, flag)) return;
      const fn = ctx.flow.enclosingFunction(node);
      if (fn && /\.exp\b|[{,]\s*exp\b/.test(fn.getText())) return;
      findings.push({ node: flag!, message: `${api} accepts expired tokens (ignoreExpiration: true); a leaked token stays valid forever.`, confidence: 'high', severity: 'high', evidenceKind: 'pattern', evidence: ['ignoreExpiration: true', 'no check of the exp claim in the same function'] });
    };
    const issued = (node: ts.Node, api: string) => findings.push({
      node,
      message: `${api} issues a token without an expiry; it stays valid until the signing key changes.`,
      confidence: 'medium',
      severity: 'medium',
      evidenceKind: 'pattern',
      evidence: ['no exp claim in the payload', 'no expiry option'],
    });
    for (const n of ctx.index.newExpressions) if (packageCall(ctx, n, ['passport-jwt']) === 'Strategy') ignoring(n, 'passport-jwt Strategy', n.arguments?.[0]);
    for (const call of ctx.index.calls) {
      const v = verification(ctx, call);
      if (v) {
        ignoring(call, v.api, v.options);
        continue;
      }
      if (packageCall(ctx, call, ['jsonwebtoken']) === 'sign') {
        const arg = call.arguments[2];
        const o = objectLiteral(ctx, arg);
        const callback = !!arg && (t.isArrowFunction(arg) || t.isFunctionExpression(arg));
        if (payloadWithoutExp(ctx, call.arguments[0]) && (!arg || callback || (o && !hasSpread(ctx, o) && !objectProp(ctx, o, 'expiresIn')))) issued(call, 'jwt.sign()');
        continue;
      }
      if (memberName(ctx, call.expression) !== 'sign') continue;
      const chain = joseChain(ctx, call);
      if (chain && !chain.methods.includes('setExpirationTime') && (!chain.payload || payloadWithoutExp(ctx, chain.payload))) issued(call, 'SignJWT.sign()');
    }
    return findings;
  },
});
