/**
 * Proves exponential backtracking for a small, well-understood class of regular expressions:
 * an unbounded group whose iterations can split a run of one character in several ways
 * (`(a+)+`, `(\w+\s?)*`, `(\w|\d)+`), followed by something that must fail on a crafted input.
 * Lookarounds, backreferences, named groups in odd positions and the `v` flag are not analyzed
 * (no result), so a result is always backed by a concrete attack string.
 */
type Atom = { t: 'set'; has: (c: string) => boolean } | { t: 'group'; alts: Item[][] } | { t: 'end' } | { t: 'assert' };
interface Item { atom: Atom; min: number; max: number; lazy: boolean }

export interface Backtracking {
  /** Character to repeat and character that makes the match fail. */
  pump: string;
  fail: string;
}

class Unsupported extends Error {}

/** Representative characters: readable ones first, then printable ASCII, whitespace controls and a few non-ASCII letters. */
const ALPHABET = ['a', '0', '!', ...Array.from({ length: 95 }, (_, i) => String.fromCharCode(32 + i)), '\t', '\n', '\r', '\0', 'é', 'Ж', '中', '\u2028'];

function parse(src: string, flags: string): Item[][] {
  let i = 0;
  const set = (s: string): Atom => {
    const re = new RegExp(`^(?:${s})$`, flags.replace(/[gymd]/g, ''));
    return { t: 'set', has: (c) => re.test(c) };
  };
  const alternatives = (depth: number): Item[][] => {
    if (depth > 20) throw new Unsupported();
    const alts: Item[][] = [[]];
    while (i < src.length && src[i] !== ')') {
      const c = src[i]!;
      if (c === '|') {
        alts.push([]);
        i++;
        continue;
      }
      let atom: Atom;
      if (c === '(') {
        const m = /^\((\?:|\?<[A-Za-z_$][\w$]*>|(?!\?))/.exec(src.slice(i));
        if (!m) throw new Unsupported();
        i += m[0].length;
        atom = { t: 'group', alts: alternatives(depth + 1) };
        i++; // ')'
      } else if (c === '[') {
        const m = /^\[(?:\\[\s\S]|[^\]\\])*\]/.exec(src.slice(i))!;
        i += m[0].length;
        atom = set(m[0]);
      } else if (c === '\\') {
        const m = /^\\(?:u\{[\da-fA-F]+\}|u[\da-fA-F]{4}|x[\da-fA-F]{2}|c[A-Za-z]|[pP]\{[^}]*\}|[\s\S])/.exec(src.slice(i))!;
        if (/^\\[1-9k]/.test(m[0])) throw new Unsupported();
        i += m[0].length;
        atom = /^\\[bB]$/.test(m[0]) ? { t: 'assert' } : set(m[0]);
      } else {
        i++;
        atom = c === '^' ? { t: 'assert' } : c === '$' ? { t: flags.includes('m') ? 'assert' : 'end' } : set(/[\]{}/]/.test(c) ? `\\${c}` : c);
      }
      const q = /^(?:([*+?])|\{(\d+)(,(\d*))?\})(\??)/.exec(src.slice(i));
      let [min, max] = [1, 1];
      if (q) {
        i += q[0].length;
        if (q[1]) [min, max] = q[1] === '*' ? [0, Infinity] : q[1] === '+' ? [1, Infinity] : [0, 1];
        else [min, max] = [Number(q[2]), q[3] ? (q[4] ? Number(q[4]) : Infinity) : Number(q[2])];
      }
      alts[alts.length - 1]!.push({ atom, min, max, lazy: !!q?.[5] });
    }
    return alts;
  };
  const root = alternatives(0);
  if (i < src.length) throw new Unsupported();
  return root;
}

/** Runs of `c` the node can match: minimum length, whether it can consume any, and whether arbitrarily long ones match. */
interface Run { min: number; some: boolean; unbounded: boolean }

function seqRun(items: Item[], c: string): Run | undefined {
  let [min, some, unbounded] = [0, false, false];
  for (const it of items) {
    const inner = atomRun(it.atom, c);
    if (!inner) {
      if (it.min > 0) return undefined;
      continue;
    }
    min += it.min * inner.min;
    if (!inner.some || it.max === 0) continue;
    some = true;
    if (it.max === Infinity || inner.unbounded) unbounded = true;
  }
  return { min, some, unbounded };
}

function atomRun(a: Atom, c: string): Run | undefined {
  if (a.t === 'set') return a.has(c) ? { min: 1, some: true, unbounded: false } : undefined;
  if (a.t !== 'group') return undefined;
  const runs = a.alts.map((s) => seqRun(s, c)).filter((r): r is Run => !!r);
  return runs.length ? { min: Math.min(...runs.map((r) => r.min)), some: runs.some((r) => r.some), unbounded: runs.some((r) => r.unbounded) } : undefined;
}

/** Iterations of the group can split a run of `c` in exponentially many ways. */
function ambiguous(alts: Item[][], c: string): boolean {
  const runs = alts.map((s) => seqRun(s, c)).filter((r): r is Run => !!r && r.min <= 3);
  return runs.some((r) => r.unbounded) || runs.filter((r) => r.some).length >= 2;
}

function accepts(a: Atom, c: string): boolean {
  return a.t === 'set' ? a.has(c) : a.t === 'group' && a.alts.some((s) => s.some((it) => accepts(it.atom, c)));
}

/** Contains only consuming atoms, so a required occurrence really needs one of its characters. */
const consumes = (a: Atom): boolean => a.t === 'set' || (a.t === 'group' && a.alts.every((s) => s.some((it) => it.min > 0 && consumes(it.atom))));

/** Finds an attack for one regular expression, or nothing when none can be proven. */
export function exponentialBacktracking(source: string, flags = ''): Backtracking | undefined {
  if (source.length > 2_000 || flags.includes('v')) return undefined;
  let root: Item[][];
  try {
    root = parse(source, flags);
  } catch {
    return undefined;
  }
  /** Items that run after the group (innermost level first) and what the engine tries before it on that level. */
  interface Level { rest: Item[]; loop?: Atom; earlier: Item[][]; skippable: boolean }

  const attack = (group: Item & { atom: { t: 'group' } }, levels: Level[]): Backtracking | undefined => {
    for (const pump of ALPHABET) {
      if (!ambiguous(group.atom.alts, pump)) continue;
      fail: for (const fail of ALPHABET) {
        if (accepts(group.atom, fail)) continue;
        let doomed = false;
        for (const l of levels) {
          for (const it of l.rest) {
            // Everything before this item can only consume `pump`, so a required item that accepts neither character fails.
            if (accepts(it.atom, fail)) {
              if (doomed) break;
              continue fail;
            }
            if (it.min > 0 && (it.atom.t === 'end' || (consumes(it.atom) && !accepts(it.atom, pump)))) doomed = true;
          }
          // An earlier alternative (or skipping a lazy group) could still make the whole match succeed.
          const alive = l.earlier.filter((s) => !s.some((it) => it.min > 0 && consumes(it.atom) && !accepts(it.atom, pump) && !accepts(it.atom, fail)));
          if (alive.some((s) => s.some((it) => accepts(it.atom, fail)))) continue fail;
          if (alive.length || l.skippable) doomed = false;
          if (l.loop && accepts(l.loop, fail) && !doomed) continue fail;
        }
        if (doomed) return { pump, fail };
      }
    }
    return undefined;
  };

  const search = (alts: Item[][], outer: Level[], loop: Atom | undefined, lazy: boolean): Backtracking | undefined => {
    for (const [k, seq] of alts.entries()) {
      for (const [j, it] of seq.entries()) {
        if (it.atom.t !== 'group') continue;
        const levels: Level[] = [{ rest: seq.slice(j + 1), earlier: alts.slice(0, k), skippable: lazy, ...(loop ? { loop } : {}) }, ...outer];
        const hit = (it.max === Infinity ? attack(it as Item & { atom: { t: 'group' } }, levels) : undefined)
          ?? search(it.atom.alts, levels, it.max > 1 ? it.atom : undefined, it.lazy && it.min === 0);
        if (hit) return hit;
      }
    }
    return undefined;
  };
  return search(root, [], undefined, false);
}
