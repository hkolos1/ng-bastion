import { describe, expect, it } from 'vitest';
import { findings } from './helpers.js';

const IMPORTS = `import fs from 'node:fs';
import path from 'node:path';
import AdmZip from 'adm-zip';
import unzipper from 'unzipper';
import tar from 'tar-stream';
`;
const lines = (res: { location: { line: number } }[]) => res.map((r) => r.location.line);

describe('NGB143 archive extraction path traversal', () => {
  it('reports entry names joined into written paths', async () => {
    const res = await findings('NGB143', {
      'src/server.ts': `${IMPORTS}export async function run(file: string, dir: string) {
  for (const entry of new AdmZip(file).getEntries()) fs.writeFileSync(path.join(dir, entry.entryName), entry.getData());
  const zip = new AdmZip(file);
  zip.getEntries().forEach((e) => { const out = path.resolve(dir, e.entryName); fs.writeFileSync(out, e.getData()); });
  fs.createReadStream(file).pipe(unzipper.Parse()).on('entry', (entry) => entry.pipe(fs.createWriteStream(\`\${dir}/\${entry.path}\`)));
  const directory = await unzipper.Open.file(file);
  for (const f of directory.files) fs.writeFileSync(dir + '/' + f.path, await f.buffer());
  const extract = tar.extract();
  extract.on('entry', (header, stream, next) => { stream.pipe(fs.createWriteStream(path.join(dir, header.name))); next(); });
}`,
    });
    expect(lines(res)).toEqual([7, 9, 10, 12, 14]);
    expect(new Set(res.map((r) => `${r.severity}/${r.confidence}`))).toEqual(new Set(['high/high']));
    expect(res[0]!.message).toMatch(/Zip Slip/);
  });

  it('typed entries passed to another function', async () => {
    expect(await findings('NGB143', {
      'src/extract.ts': `import { writeFile } from 'node:fs/promises';
import type { IZipEntry } from 'adm-zip';
export const save = (dir: string, entry: IZipEntry) => writeFile(dir + entry.entryName, entry.getData());`,
    })).toHaveLength(1);
  });

  it('reports disabled library protections', async () => {
    const res = await findings('NGB143', {
      'src/server.ts': `import * as tar from 'tar';
import StreamZip from 'node-stream-zip';
export const a = () => tar.x({ file: 'a.tgz', preservePaths: true });
export const b = () => new StreamZip({ file: 'a.zip', skipEntryNameValidation: true });
export const c = () => tar.create({ file: 'b.tgz', preservePaths: true }, ['.']);
export const d = () => tar.x({ file: 'a.tgz', cwd: 'out' });`,
    });
    expect(lines(res).sort()).toEqual([3, 4]);
    expect(res[0]!.evidenceKind).toBe('pattern');
  });

  it('safe: containment checks, basename', async () => {
    expect(await findings('NGB143', {
      'src/server.ts': `${IMPORTS}export function run(file: string, dir: string) {
  for (const entry of new AdmZip(file).getEntries()) {
    fs.writeFileSync(path.join(dir, path.basename(entry.entryName)), entry.getData());
    const out = path.resolve(dir, entry.entryName);
    if (!out.startsWith(dir + path.sep)) throw new Error('bad entry');
    fs.writeFileSync(out, entry.getData());
  }
  for (const entry of new AdmZip(file).getEntries()) {
    if (entry.entryName.includes('..')) continue;
    fs.writeFileSync(path.join(dir, entry.entryName), entry.getData());
  }
}`,
    })).toEqual([]);
  });

  it('a filter on a literal prefix is not a containment check', async () => {
    expect(await findings('NGB143', {
      'src/server.ts': `${IMPORTS}export function run(file: string, dir: string) {
  for (const entry of new AdmZip(file).getEntries()) {
    if (entry.entryName.startsWith('__MACOSX')) continue;
    fs.writeFileSync(path.join(dir, entry.entryName), entry.getData());
  }
}`,
    })).toHaveLength(1);
  });

  it('false-positive regression: same property names on other objects, sanitized jszip names', async () => {
    expect(await findings('NGB143', {
      'src/server.ts': `${IMPORTS}import JSZip from 'jszip';
interface Page { path: string; name: string; entryName: string }
export async function run(pages: Page[], dir: string, data: Buffer) {
  for (const page of pages) {
    fs.writeFileSync(path.join(dir, page.path), '');
    fs.writeFileSync(path.join(dir, page.name), '');
    fs.writeFileSync(path.join(dir, page.entryName), '');
  }
  const zip = await JSZip.loadAsync(data);
  zip.forEach((name, f) => fs.writeFileSync(path.join(dir, f.name), ''));
}`,
    })).toEqual([]);
  });
});
