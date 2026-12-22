import type { Request, Response } from 'express';
import { writeFileSync } from 'node:fs';
import path from 'node:path';
import AdmZip from 'adm-zip';
import libxml from 'libxmljs2';
import multer from 'multer';
import serialize from 'node-serialize';

/** Synthetic upload routes of the BFF (the showcase is never deployed). */
const uploadDir = path.join(process.cwd(), 'uploads');

// NGB144: the client chooses the stored file name, including .html and .svg.
export const avatars = multer({
  storage: multer.diskStorage({
    destination: uploadDir,
    filename: (_req, file, cb) => cb(null, file.originalname),
  }),
});

export function importInvoice(req: Request, res: Response): void {
  // NGB141: "noent" replaces entities — <!ENTITY x SYSTEM "file:///etc/passwd"> is read from disk.
  const doc = libxml.parseXml(req.body, { noent: true });
  res.send({ root: doc.root()?.name() });
}

export function restorePreferences(req: Request, res: Response): void {
  // NGB142: functions inside the cookie are evaluated while it is deserialized.
  const preferences = serialize.unserialize(Buffer.from(req.cookies.preferences, 'base64').toString());
  res.send({ theme: preferences.theme });
}

export function importTheme(archive: Buffer): void {
  // NGB143: an entry named "../../server.mjs" overwrites the application (Zip Slip).
  for (const entry of new AdmZip(archive).getEntries()) {
    writeFileSync(path.join(uploadDir, entry.entryName), entry.getData());
  }
}

/** Safe counterpart: the resolved path must stay inside the upload folder. */
export function importThemeSafely(archive: Buffer): void {
  for (const entry of new AdmZip(archive).getEntries()) {
    const target = path.resolve(uploadDir, entry.entryName);
    if (!target.startsWith(uploadDir + path.sep)) continue;
    writeFileSync(target, entry.getData());
  }
}
