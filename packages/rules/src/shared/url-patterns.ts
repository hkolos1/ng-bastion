/**
 * What a regular expression, tested against a whole URL / host / identifier, proves. Only shapes that
 * are understood completely are `strong`; everything else is a bypassable (`weak`) check.
 */

/** Top-level alternatives of a pattern (`a|b`), honouring escapes, classes and groups. */
function alternatives(source: string): string[] {
  const out = [''];
  let depth = 0;
  let inClass = false;
  for (let i = 0; i < source.length; i++) {
    const c = source[i]!;
    if (c === '\\') {
      out[out.length - 1] += c + (source[++i] ?? '');
      continue;
    }
    if (inClass) inClass = c !== ']';
    else if (c === '[') inClass = true;
    else if (c === '(') depth++;
    else if (c === ')') depth--;
    else if (c === '|' && !depth) {
      out.push('');
      continue;
    }
    out[out.length - 1] += c;
  }
  return out;
}

/** `/source/flags` → parts. Multiline patterns anchor at any line, so nothing they match is proven. */
function parse(literal: string): { alts: string[]; multiline: boolean } {
  const end = literal.lastIndexOf('/');
  return { alts: alternatives(literal.slice(1, end)), multiline: literal.slice(end + 1).includes('m') };
}

const r = String.raw;
/** Character class without `/`, `\`, `%`, `?`, `#`, negation, or ranges other than letters and digits. */
const charClass = (extra: string) => r`\[-?(?:\\[wd.]-?|\\-|[a-z]-[a-z]|[A-Z]-[A-Z]|[0-9]-[0-9]|[A-Za-z0-9_.${extra}])+-?\]`;
const QUANT = r`(?:[+*?]|\{\d+(?:,\d*)?\})`;
const SLASH = r`\\?/`;
const SCHEME = r`(?:(?:https?|wss?)\??:|\((?:\?:)?(?:(?:https?|wss?)\??\|?)+\):)`;
/** Optional sub-domain part: labels made of host characters, always ending in an escaped dot. */
const LABEL = r`(?:${charClass('')}${QUANT}?|[A-Za-z0-9-]+)\\\.`;
const SUBDOMAIN = r`(?:\((?:\?:)?${LABEL}\)${QUANT}?|${LABEL}|\((?:\?:)?[A-Za-z0-9-]+(?:\|[A-Za-z0-9-]+)*\)\\\.)*`;
/** Registrable part, spelled out with escaped dots. */
const HOST = r`(?:localhost|[A-Za-z0-9-]+(?:\\\.[A-Za-z0-9-]+)+)`;
const PORT = r`(?::\d+|\((?:\?:)?:\\d\+\)\?)?`;
const HOST_END = r`(?:${SLASH}(?!${QUANT})|\$|\[${SLASH}\?#\](?!${QUANT})|\((?:\?[:=])?(?:${SLASH}|\[${SLASH}\?#\])\|\$\)(?!${QUANT})|\((?:\?:)?${SLASH}\.\*\)\?\$)`;

const ORIGIN_RE = new RegExp(r`^\^${SCHEME}${SLASH}${SLASH}${SUBDOMAIN}${HOST}${PORT}${HOST_END}`);
const HOSTNAME_RE = new RegExp(r`^(?:\^${SUBDOMAIN}|\^\((?:\?:)?\.[+*]\\\.\)\?|\((?:\?:)?\^\|\\\.\))${HOST}\$$`);
/** `/x` where the second character cannot be a slash. */
const RELATIVE_RE = new RegExp(r`^\^${SLASH}(?:\$$|\(\?!(?:${SLASH}|\[[^\]]*/[^\]]*\])\)|(?:\[\^[^\]]*/[^\]]*\]|${charClass('')}|[A-Za-z0-9])(?!\?|\*|\{))`);
const SCHEME_RE = new RegExp(r`^\^(?:${SCHEME}|\((?:\?:)?https?\??:(?:${SLASH}){0,2}\)(?!\?|\*|\{))`);
const PROTOCOL_RE = new RegExp(r`^\^${SCHEME}\$?$`);
const ATOM = r`(?:${charClass(' ~+=@:,')}|\\[wd.-]|[A-Za-z0-9_~=@:,-])${QUANT}?`;
const SEGMENT_RE = new RegExp(r`^\^(?:${ATOM}|\((?:\?:)?(?:${ATOM}|\|)+\)${QUANT}?)+\$$`);

export interface PatternCredit {
  host: 'strong' | 'weak';
  scheme: boolean;
}

/** A pattern tested against the complete URL. */
export function urlPattern(literal: string): PatternCredit {
  const { alts, multiline } = parse(literal);
  if (multiline) return { host: 'weak', scheme: false };
  const strong = alts.every((a) => ORIGIN_RE.test(a) || RELATIVE_RE.test(a));
  return { host: strong ? 'strong' : 'weak', scheme: alts.every((a) => SCHEME_RE.test(a) || RELATIVE_RE.test(a)) };
}

/** A pattern tested against `URL.hostname`. */
export function hostPattern(literal: string): 'strong' | 'weak' {
  const { alts, multiline } = parse(literal);
  return !multiline && alts.every((a) => HOSTNAME_RE.test(a)) ? 'strong' : 'weak';
}

/** `/^https?:$/` tested against `URL.protocol`. */
export function protocolPattern(literal: string): boolean {
  const { alts, multiline } = parse(literal);
  return !multiline && alts.every((a) => PROTOCOL_RE.test(a));
}

/** The complete value consists of characters that cannot leave a path segment (`/^[\w-]{11}$/`, `/^\d+$/`). */
export function segmentPattern(literal: string): boolean {
  const { alts, multiline } = parse(literal);
  return !multiline && alts.every((a) => SEGMENT_RE.test(a));
}
