import type * as ts from 'typescript';
import { defineRule, type AnalysisContext, type RuleFinding } from '@ngbastion/plugin-api';
import { memberName, receiverOf, sinkStep, strip } from '../shared/common.js';
import { objectLiteral, objectProp } from '../shared/http.js';
import { exportOf, initializerOf, isRequest, packageType, valueDeclaration } from '../shared/packages.js';

type Orm = 'mongoose' | 'sequelize' | 'typeorm' | 'prisma';

/** Methods that write the given argument(s) to the database. */
const WRITES: Record<Exclude<Orm, 'prisma'>, Record<string, number[]>> = {
  mongoose: {
    create: [0], insertMany: [0], insertOne: [0], updateOne: [1], updateMany: [1], findOneAndUpdate: [1], findByIdAndUpdate: [1], replaceOne: [1], findOneAndReplace: [1],
  },
  sequelize: { create: [0], bulkCreate: [0], build: [0], upsert: [0], update: [0] },
  typeorm: { create: [0], insert: [0], save: [0], upsert: [0], update: [1], merge: [1, 2] },
};
const PRISMA = ['create', 'update', 'upsert', 'createMany', 'updateMany', 'createManyAndReturn', 'updateManyAndReturn'];

/** ORM model classes: `class User extends Model` (sequelize, sequelize-typescript), `extends BaseEntity` (typeorm). */
function modelClass(ctx: AnalysisContext, e: ts.Expression): Orm | undefined {
  const t = ctx.ts;
  const d = t.isIdentifier(e) ? valueDeclaration(ctx, e) : undefined;
  if (!d || !t.isClassLike(d)) return undefined;
  const base = d.heritageClauses?.find((h) => h.token === t.SyntaxKind.ExtendsKeyword)?.types[0]?.expression;
  const x = base && exportOf(ctx, base);
  if (x?.name === 'Model' && (x.module === 'sequelize' || x.module === 'sequelize-typescript')) return 'sequelize';
  return x?.module === 'typeorm' && x.name === 'BaseEntity' ? 'typeorm' : undefined;
}

/** ORM behind a model / repository expression. */
function ormOf(ctx: AnalysisContext, expr: ts.Expression): Exclude<Orm, 'prisma'> | undefined {
  const t = ctx.ts;
  const e = strip(ctx, expr);
  const cls = modelClass(ctx, e);
  if (cls) return cls as Exclude<Orm, 'prisma'>;
  const made = initializerOf(ctx, e);
  if (t.isCallExpression(made)) {
    const x = exportOf(ctx, made.expression);
    if (x?.module === 'mongoose' && x.name === 'model') return 'mongoose';
    const owner = receiverOf(ctx, made.expression);
    const ownerType = owner && packageType(ctx, owner);
    const method = memberName(ctx, made.expression);
    if (method === 'define' && ownerType?.module === 'sequelize') return 'sequelize';
    if (method === 'model' && ownerType?.module === 'mongoose') return 'mongoose';
    if (method === 'getRepository' && ownerType?.module === 'typeorm') return 'typeorm';
  }
  const type = packageType(ctx, e);
  if (type?.module === 'typeorm' && /^(Mongo|Tree)?Repository$|EntityManager$/.test(type.name)) return 'typeorm';
  if (type?.module === 'mongoose' && type.name === 'Model') return 'mongoose';
  return undefined;
}

/** `prisma.user` where `prisma` is a (generated) `PrismaClient`. */
function isPrismaDelegate(ctx: AnalysisContext, expr: ts.Expression): boolean {
  const owner = receiverOf(ctx, expr);
  if (!owner) return false;
  const made = initializerOf(ctx, owner);
  return ctx.symbols.typeOrigin(owner)?.name === 'PrismaClient' || (ctx.ts.isNewExpression(made) && exportOf(ctx, made.expression)?.name === 'PrismaClient');
}

interface Body {
  node: ts.Expression;
  /** Reached through a function parameter. */
  indirect: boolean;
}

/** The complete request body (`req.body`, `{ ...req.body }`, `{ $set: req.body }`), not selected fields of it. */
function wholeBody(ctx: AnalysisContext, expr: ts.Expression | undefined, depth = 0): Body | undefined {
  const t = ctx.ts;
  if (!expr || depth > 6) return undefined;
  const e = strip(ctx, expr);
  if (t.isPropertyAccessExpression(e)) return e.name.text === 'body' && isRequest(ctx, e.expression) ? { node: e, indirect: false } : undefined;
  if (t.isObjectLiteralExpression(e)) {
    for (const p of e.properties) {
      const inner = t.isSpreadAssignment(p) ? p.expression : t.isPropertyAssignment(p) && /^\$(set|setOnInsert)$/.test(p.name.getText()) ? p.initializer : undefined;
      const hit = wholeBody(ctx, inner, depth + 1);
      if (hit) return hit;
    }
    return undefined;
  }
  if (!t.isIdentifier(e)) return undefined;
  const d = valueDeclaration(ctx, e);
  if (!d) return undefined;
  if (t.isVariableDeclaration(d)) return wholeBody(ctx, d.initializer, depth + 1);
  if (t.isBindingElement(d) && !d.dotDotDotToken && t.isObjectBindingPattern(d.parent)) {
    const from = d.parent.parent;
    const isBody = (d.propertyName ?? d.name).getText() === 'body';
    if (isBody && t.isVariableDeclaration(from) && from.initializer && isRequest(ctx, from.initializer)) return { node: from.initializer, indirect: false };
    return undefined;
  }
  if (t.isParameter(d) && !d.dotDotDotToken) {
    const fn = d.parent;
    const i = fn.parameters.indexOf(d);
    for (const site of ctx.index.callsTo(fn)) {
      const hit = wholeBody(ctx, site.arguments?.[i], depth + 1);
      if (hit) return { ...hit, indirect: true };
    }
  }
  return undefined;
}

export const ngb146 = defineRule({
  meta: {
    id: 'NGB146',
    name: 'Mass assignment from the request body',
    category: 'ssr',
    defaultSeverity: 'medium',
    cwe: ['CWE-915'],
    docs: {
      description:
        'Reports server code that writes the complete request body to the database through an ORM: Mongoose, Sequelize, TypeORM and Prisma create / update calls that receive `req.body`, a copy of it (`{ ...req.body }`) or `{ $set: req.body }`.',
      rationale:
        'The client decides which properties the body has. If the model contains `role`, `isAdmin`, `balance`, `ownerId` or `emailVerified`, adding that property to the JSON is enough to change it, although no form offers the field. TypeScript types and `as CreateUserDto` casts are erased at runtime and do not remove anything.',
      patterns: [
        '`User.create(req.body)`, `new User(req.body)`, `User.findByIdAndUpdate(id, req.body)`, `updateOne(filter, { $set: req.body })` … on models created with `mongoose.model()`',
        '`User.create(req.body)`, `User.update(req.body, …)`, `bulkCreate`, `build`, `upsert` on Sequelize models (`sequelize.define()`, `class … extends Model`) without the `fields` allowlist option',
        '`repository.save / insert / create / update / merge` on TypeORM repositories, entity managers and `BaseEntity` classes',
        '`prisma.user.create({ data: req.body })`, `update`, `upsert`, `createMany` … on a `PrismaClient`',
        'The body is followed through local variables, object spread and function parameters (`service.create(req.body)`)',
      ],
      limitations: [
        '`Object.assign(entity, req.body)` followed by `entity.save()`, NestJS `@Body()` parameters, query builders and raw collections are not analyzed.',
        'The schema is not inspected, so the finding does not name the sensitive field.',
      ],
      falsePositives: [
        'Models without any protected field, and routes where a middleware replaces `req.body` with a stripped, validated object (for example `celebrate` with `stripUnknown`), are reported.',
      ],
      remediation:
        'Copy the allowed fields explicitly (`const { name, email } = req.body; User.create({ name, email })`) or store the result of a schema that strips unknown keys (`CreateUser.parse(req.body)` with zod). In Sequelize pass `fields: [...]`.',
      example: {
        unsafe: 'await User.findByIdAndUpdate(req.user.id, req.body);',
        safe: 'const { displayName, locale } = req.body;\nawait User.findByIdAndUpdate(req.user.id, { displayName: String(displayName), locale: String(locale) });',
      },
      references: [
        { title: 'OWASP — Mass Assignment Cheat Sheet', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html' },
        { title: 'OWASP API3:2023 — Broken Object Property Level Authorization', url: 'https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/' },
      ],
    },
  },
  analyze(ctx) {
    const findings: RuleFinding[] = [];
    const report = (sink: ts.Node, body: Body, api: string) => findings.push({
      node: sink,
      message: `${api} stores the complete request body; a client can add properties such as role or ownerId that the form does not offer (mass assignment).`,
      confidence: 'medium',
      evidenceKind: 'dataflow',
      trace: [{ kind: 'source', location: ctx.location(body.node), description: 'complete server request body' }, sinkStep(ctx, sink, `data of ${api}`)],
      evidence: ['no field selection between request body and database write', ...(body.indirect ? ['body passed through a function parameter'] : [])],
    });
    for (const call of ctx.index.calls) {
      const method = memberName(ctx, call.expression);
      const recv = receiverOf(ctx, call.expression);
      if (!method || !recv || !call.arguments[0]) continue;
      if (PRISMA.includes(method)) {
        const o = objectLiteral(ctx, call.arguments[0]);
        const body = o && ['data', 'create', 'update'].map((k) => wholeBody(ctx, objectProp(ctx, o, k))).find(Boolean);
        if (body && isPrismaDelegate(ctx, recv)) {
          report(call, body, `prisma ${method}()`);
          continue;
        }
      }
      if (!Object.values(WRITES).some((w) => Object.hasOwn(w, method))) continue;
      // Resolve the body first: it is rare, the receiver lookup is not free.
      const bodies = call.arguments.map((a) => wholeBody(ctx, a));
      if (!bodies.some(Boolean)) continue;
      const orm = ormOf(ctx, recv);
      if (!orm || !Object.hasOwn(WRITES[orm], method)) continue;
      // EntityManager methods take the entity class first: manager.save(User, req.body).
      const shift = orm === 'typeorm' && /EntityManager$/.test(packageType(ctx, recv)?.name ?? '') ? 1 : 0;
      const body = WRITES[orm][method]!.map((i) => bodies[i + shift] ?? (shift ? bodies[i] : undefined)).find(Boolean);
      if (!body) continue;
      if (orm === 'sequelize' && call.arguments.slice(1).some((a) => objectProp(ctx, objectLiteral(ctx, a), 'fields'))) continue;
      report(call, body, `${orm} ${method}()`);
    }
    for (const n of ctx.index.newExpressions) {
      const body = wholeBody(ctx, n.arguments?.[0]);
      if (!body) continue;
      const orm = ormOf(ctx, n.expression);
      if (orm === 'mongoose') report(n, body, `new ${n.expression.getText()}()`);
    }
    return findings;
  },
});
