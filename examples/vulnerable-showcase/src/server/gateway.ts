import { ApolloServer } from '@apollo/server';
import express from 'express';
import helmet from 'helmet';
import { createProxyMiddleware } from 'http-proxy-middleware';
import jwt from 'jsonwebtoken';
import mongoose from 'mongoose';

declare const typeDefs: string;
declare const publicKey: string;

/** Synthetic API gateway in front of the SSR server (the showcase is never deployed). */
export const gateway = express();
const Account = mongoose.model('Account', new mongoose.Schema({ email: String, role: String }));

// NGB148: browsers may interpret uploaded files as scripts, and any site may frame the pages.
gateway.use(helmet({ noSniff: false, contentSecurityPolicy: false, frameguard: false }));

// NGB147: package.json, server bundles and configuration become downloadable.
gateway.use(express.static(process.cwd()));

// NGB150: a request header selects the host the gateway connects to.
gateway.use('/proxy', createProxyMiddleware({
  target: 'https://api.example.com',
  router: (req) => req.headers['x-target'] as string,
}));

export function currentAccount(token: string): unknown {
  // NGB145: a token that leaked years ago is still accepted.
  return jwt.verify(token, publicKey, { algorithms: ['RS256'], ignoreExpiration: true });
}

export async function updateAccount(req: express.Request, res: express.Response): Promise<void> {
  // NGB146: {"role": "admin"} in the JSON body is stored as well.
  await Account.findByIdAndUpdate(req.params['id'], req.body);
  res.sendStatus(204);
}

// NGB149: the schema, including admin mutations, is public in production.
export const graphql = new ApolloServer({ typeDefs, introspection: true });
