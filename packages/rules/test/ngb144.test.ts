import { describe, expect, it } from 'vitest';
import { findings } from './helpers.js';

const IMPORTS = `import multer from 'multer';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
`;
const summary = (res: { location: { line: number }; severity: string; confidence: string }[]) => res.map((r) => [r.location.line, r.severity, r.confidence]);

describe('NGB144 unsafe file upload handling', () => {
  it('reports client-chosen names and extensions', async () => {
    const res = await findings('NGB144', {
      'src/server.ts': `${IMPORTS}const a = multer.diskStorage({ destination: 'u', filename: (req, file, cb) => cb(null, file.originalname) });
const b = multer.diskStorage({ filename(req, file, cb) { const name = Date.now() + '-' + file.originalname; cb(null, name); } });
const c = multer.diskStorage({ filename: function (req, file, cb) { cb(null, randomUUID() + path.extname(file.originalname)); } });
export const uploads = [multer({ storage: a }), multer({ storage: b }), multer({ storage: c })];`,
    });
    expect(summary(res)).toEqual([[4, 'medium', 'high'], [5, 'low', 'medium'], [6, 'low', 'medium']]);
  });

  it('high when preservePath keeps client folders', async () => {
    const res = await findings('NGB144', {
      'src/server.ts': `${IMPORTS}const storage = multer.diskStorage({ filename: (req, file, cb) => cb(null, file.originalname) });
export const upload = multer({ storage, preservePath: true });`,
    });
    expect(res.map((r) => r.severity)).toEqual(['high']);
    expect(res[0]!.message).toMatch(/outside the upload folder/);
  });

  it('a mimetype filter does not count, an extension filter does (cross-file)', async () => {
    const storage = `import multer from 'multer';\nexport const storage = multer.diskStorage({ filename: (req, file, cb) => cb(null, file.originalname) });`;
    const use = (filter: string) => `${IMPORTS}import { storage } from './storage';\nexport const upload = multer({ storage, fileFilter: (req, file, cb) => cb(null, ${filter}) });`;
    expect(await findings('NGB144', { 'src/storage.ts': storage, 'src/server.ts': use(`file.mimetype.startsWith('image/')`) })).toHaveLength(1);
    expect(await findings('NGB144', { 'src/storage.ts': storage, 'src/server.ts': use(`['.png'].includes(path.extname(file.originalname))`) })).toEqual([]);
  });

  it('reports memory buffering without a size limit', async () => {
    const res = await findings('NGB144', {
      'src/server.ts': `${IMPORTS}import fileUpload from 'express-fileupload';
export const a = multer();
export const b = multer({ storage: multer.memoryStorage(), limits: { files: 1 } });
export const c = fileUpload();`,
    });
    expect(summary(res)).toEqual([[5, 'medium', 'medium'], [6, 'medium', 'medium'], [7, 'medium', 'medium']]);
  });

  it('safe: generated names, limits, dest, text-only forms, guarded callback', async () => {
    expect(await findings('NGB144', {
      'src/server.ts': `${IMPORTS}import fileUpload from 'express-fileupload';
declare const app: { post(...a: unknown[]): void };
declare const options: multer.Options;
export const a = multer({ dest: 'uploads/' });
export const b = multer({ limits: { fileSize: 1000 } });
export const c = multer(options);
export const d = fileUpload({ limits: { fileSize: 1000 } });
export const e = fileUpload({ useTempFiles: true });
const form = multer();
app.post('/x', form.none());
app.post('/y', multer().none());
export const s = multer.diskStorage({ filename: (req, file, cb) => cb(null, randomUUID() + '.png') });
export const t = multer.diskStorage({ filename: (req, file, cb) => {
  const ext = path.extname(file.originalname);
  if (!['.png', '.jpg'].includes(ext)) return cb(new Error('type'), '');
  cb(null, randomUUID() + ext);
} });`,
    })).toEqual([]);
  });

  it('false-positive regression: local functions with the same names', async () => {
    expect(await findings('NGB144', {
      'src/server.ts': `const multer = Object.assign((o?: object) => o, { diskStorage: (o: object) => o });
export const a = multer();
export const b = multer.diskStorage({ filename: (req: unknown, file: { originalname: string }, cb: (e: null, n: string) => void) => cb(null, file.originalname) });`,
    })).toEqual([]);
  });

  it('false-positive regression: unique names with an extension chosen by the server', async () => {
    const run = (name: string) => findings('NGB144', {
      'src/server.ts': `${IMPORTS}const EXT: Record<string, string> = { 'image/png': 'png' };
export const s = multer.diskStorage({ filename: (req, file, cb) => { const ext = EXT[file.mimetype]; const base = file.originalname; cb(null, ${name}); } });`,
    });
    for (const name of ["base + '-' + Date.now() + '.' + ext", '`${base}-${Date.now()}.${ext}`', "Date.now() + base + '.png'"]) expect(await run(name), name).toEqual([]);
    for (const name of ["Date.now() + '.' + base", "Date.now() + '-' + base + ext", "base + Date.now() + '.' + file.mimetype.split('/')[1]", "Date.now() + '.' + base.split('.')[1]"]) expect(await run(name), name).toHaveLength(1);
  });
});
