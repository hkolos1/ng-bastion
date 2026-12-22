import type { AnalysisContext, SourceLocation } from '@ngbastion/plugin-api';
import { relative } from './common.js';
import { textLocation } from './files.js';
import { configFiles } from './workflows.js';

export interface DockerVariable {
  instruction: 'ARG' | 'ENV';
  name: string;
  /** Undefined for `ARG NAME` without a default. */
  value?: string;
  /** Declared in the last build stage, whose layers and metadata become the image. */
  finalStage: boolean;
  location: SourceLocation;
}

export interface Dockerfile {
  file: string;
  rel: string;
  variables: DockerVariable[];
}

const FILE = /(^|[/\\])((Dockerfile|Containerfile)(\.[\w-]+)?|[\w.-]+\.(Dockerfile|Containerfile))$/i;

/** `ARG` / `ENV` declarations of a Dockerfile (comments, line continuations and both `ENV` forms handled). */
export function parseDockerfile(text: string): (Omit<DockerVariable, 'location' | 'finalStage'> & { stage: number; index: number; length: number })[] {
  const out: ReturnType<typeof parseDockerfile> = [];
  let stage = 0;
  let heredoc: string | undefined;
  // Continuation lines are joined; comment lines inside them are blanked, so offsets stay valid.
  const src = text.slice(0, 1_000_000).replace(/^[ \t]*#[^\n]*/gm, (c) => ' '.repeat(c.length));
  for (const m of src.matchAll(/[^\n]*?(?:[\\`][ \t]*\r?\n(?:[ \t]*\r?\n)*[^\n]*?)*(?:\n|$)/g)) {
    const line = m[0];
    if (!line) break;
    if (heredoc) {
      if (line.trim() === heredoc) heredoc = undefined;
      continue;
    }
    const head = /^\s*(FROM|ARG|ENV|RUN|COPY|ADD)\s+/i.exec(line);
    if (!head) continue;
    const instruction = head[1]!.toUpperCase();
    if (instruction === 'FROM') stage++;
    if (['RUN', 'COPY', 'ADD'].includes(instruction)) heredoc = /<<-?\s*["']?(\w+)["']?/.exec(line)?.[1];
    if (instruction !== 'ARG' && instruction !== 'ENV') continue;
    const body = line.slice(head[0].length);
    const base = m.index + head[0].length;
    const legacy = instruction === 'ENV' ? /^(\w+)[ \t]+([^=\s][^\n]*)/.exec(body) : null;
    if (legacy) {
      out.push({ instruction, name: legacy[1]!, value: legacy[2]!.trim().replace(/^(["'])(.*)\1$/, '$2'), stage, index: base, length: legacy[0].trimEnd().length });
      continue;
    }
    for (const v of body.matchAll(/(?<![^\s])([A-Za-z_]\w*)(?:=((?:"(?:\\[\s\S]|[^"\\])*"|'[^']*'|\\[^\r\n]|[^\s"'\\])*))?/g)) {
      out.push({ instruction, name: v[1]!, ...(v[2] === undefined ? {} : { value: v[2].replace(/^(["'])([\s\S]*)\1$/, '$2') }), stage, index: base + v.index, length: v[0].length });
    }
  }
  return out;
}

/** Dockerfiles / Containerfiles of the project and the workspace. */
export function dockerfiles(ctx: AnalysisContext): Dockerfile[] {
  return configFiles(ctx, '**/*{ocker,ontainer}file*').filter((f) => FILE.test(f) && !/\.(dockerignore|md)$/i.test(f)).flatMap((file) => {
    const text = ctx.readFile(file);
    if (!text) return [];
    const vars = parseDockerfile(text);
    const last = [...text.matchAll(/^\s*FROM\s/gim)].length;
    return [{ file, rel: relative(ctx, file), variables: vars.map(({ stage, index, length, ...v }) => ({ ...v, finalStage: stage === last, location: textLocation(file, text, index, length) })) }];
  });
}
