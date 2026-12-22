import { describe, expect, it } from 'vitest';
import { findings } from './helpers.js';

const EXPRESS = `import type { Request, Response } from 'express';\n`;
const lines = (res: { location: { line: number } }[]) => res.map((r) => r.location.line).sort((a, b) => a - b);

describe('NGB146 mass assignment', () => {
  it('Mongoose: create, new, update with the whole body', async () => {
    const res = await findings('NGB146', {
      'src/server.ts': `${EXPRESS}import mongoose from 'mongoose';
const User = mongoose.model('User', new mongoose.Schema({ role: String }));
export async function h(req: Request, res: Response) {
  await User.create(req.body);
  await new User({ ...req.body, createdAt: 1 }).save();
  await User.findByIdAndUpdate(req.params.id, req.body as { name: string });
  const { body } = req;
  await User.updateOne({ _id: req.params.id }, { $set: body });
}`,
    });
    expect(lines(res)).toEqual([5, 6, 7, 9]);
    expect(new Set(res.map((r) => `${r.severity}/${r.confidence}`))).toEqual(new Set(['medium/medium']));
  });

  it('Sequelize, TypeORM and Prisma', async () => {
    const res = await findings('NGB146', {
      'src/server.ts': `${EXPRESS}import { Model, Sequelize } from 'sequelize';
import { EntityManager, Repository } from 'typeorm';
import { PrismaClient } from '@prisma/client';
const sequelize = new Sequelize('sqlite::memory:');
class User extends Model {}
const Order = sequelize.define('Order', {});
const prisma = new PrismaClient();
class Item { id = 0; }
export async function h(req: Request, res: Response, repo: Repository<Item>, manager: EntityManager) {
  await User.create(req.body);
  await Order.update(req.body, { where: { id: 1 } });
  await repo.save(req.body);
  await repo.update(1, req.body);
  await manager.save(Item, req.body);
  await prisma.user.create({ data: req.body });
  await prisma.user.upsert({ where: { id: 1 }, create: { id: 1 }, update: { ...req.body } });
}`,
    });
    expect(lines(res)).toEqual([11, 12, 13, 14, 15, 16, 17]);
  });

  it('follows the body into a service in another file', async () => {
    const res = await findings('NGB146', {
      'src/users.service.ts': `import { model, Schema } from 'mongoose';
const User = model('User', new Schema({}));
export function createUser(data: object) { return User.create(data); }`,
      'src/server.ts': `${EXPRESS}import { createUser } from './users.service';\nexport const h = (req: Request, res: Response) => createUser(req.body);`,
    });
    expect(res).toHaveLength(1);
    expect(res[0]!.location.file).toMatch(/users\.service\.ts$/);
    expect(res[0]!.trace?.[0]?.file).toMatch(/server\.ts$/);
  });

  it('safe: selected fields, validated copies, Sequelize fields option, filters', async () => {
    expect(await findings('NGB146', {
      'src/server.ts': `${EXPRESS}import mongoose from 'mongoose';
import { Model } from 'sequelize';
import { z } from 'zod';
const User = mongoose.model('User', new mongoose.Schema({}));
class Order extends Model {}
const Input = z.object({ name: z.string() });
export async function h(req: Request, res: Response) {
  const { name, email } = req.body;
  await User.create({ name, email });
  await User.create({ name: req.body.name });
  await User.create(Input.parse(req.body));
  await User.updateOne(req.body, { seen: true });
  await Order.create(req.body, { fields: ['name'] });
}`,
    })).toEqual([]);
  });

  it('false-positive regression: create / save / update of other APIs', async () => {
    expect(await findings('NGB146', {
      'src/server.ts': `${EXPRESS}import { createHash } from 'node:crypto';
class Mailer { create(x: unknown) { return x; } save(x: unknown) { return x; } }
const mailer = new Mailer();
export function h(req: Request, res: Response) {
  createHash('sha256').update(req.body);
  mailer.create(req.body);
  mailer.save(req.body);
  Object.create(req.body);
}`,
    })).toEqual([]);
  });
});
