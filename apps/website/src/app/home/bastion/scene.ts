/**
 * The bastion scene: geometry, camera and packet motion as pure functions, without DOM or WebGL.
 * Two consumers draw exactly the same picture from it: `renderer.ts` (WebGL, in the browser) and
 * `scripts/bastion-still.mjs` (the SVG fallback, written by scripts/generate.mjs).
 * Only erasable TypeScript here: Node runs this file directly.
 */
export type V3 = [number, number, number];
export type Theme = 'dark' | 'light';
/** Width / height of the stage. Must match `aspect-ratio` of `.bastion-stage` in styles.css. */
export const ASPECT = 1.42;

export const MATERIALS = ['stone', 'floor', 'lit', 'shade', 'edge', 'lane', 'plan', 'shadow', 'gate', 'pad', 'check', 'void'] as const;
export type Material = (typeof MATERIALS)[number];
type Rgba = [number, number, number, number];
const hex = (h: string, a = 1): Rgba => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16) / 255).concat(a) as Rgba;

/** Same hues as the design tokens in styles.css. Stone stays quiet; the shield carries the brand. */
export const PALETTE: Record<Theme, Record<Material | 'untrusted' | 'caught' | 'safe', Rgba>> = {
  dark: {
    stone: hex('#31449a'), floor: hex('#141c42'), lit: hex('#7f9bff'), shade: hex('#315bff'), edge: hex('#8ba3ff', 0.42),
    lane: hex('#7290ff', 0.3), plan: hex('#7290ff', 0.17), shadow: hex('#020308', 0.5), gate: hex('#060916'), pad: hex('#33437f'), check: hex('#7f9bff'), void: hex('#070a14'),
    untrusted: hex('#f0b45b'), caught: hex('#f2557a'), safe: hex('#a9bbff'),
  },
  light: {
    stone: hex('#cfd8fb'), floor: hex('#aebcf0'), lit: hex('#4a70ff'), shade: hex('#2446dc'), edge: hex('#2f4bb8', 0.42),
    lane: hex('#2448e6', 0.26), plan: hex('#2448e6', 0.16), shadow: hex('#26376f', 0.16), gate: hex('#22306b'), pad: hex('#b7c4f5'), check: hex('#315bff'), void: hex('#f8f9fc'),
    untrusted: hex('#d98a14'), caught: hex('#dc2457'), safe: hex('#315bff'),
  },
};

// ------------------------------------------------------------------ vectors and camera
const sub = (a: V3, b: V3): V3 => [a[0] - b[0], a[1] - b[1], a[2] - b[2]];
export const dot = (a: V3, b: V3): number => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
const cross = (a: V3, b: V3): V3 => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];
const norm = (a: V3): V3 => {
  const l = Math.hypot(...a) || 1;
  return [a[0] / l, a[1] / l, a[2] / l];
};
export const mix = (a: number, b: number, t: number): number => a + (b - a) * t;
const mix3 = (a: V3, b: V3, t: number): V3 => [mix(a[0], b[0], t), mix(a[1], b[1], t), mix(a[2], b[2], t)];
const clamp01 = (x: number): number => Math.min(1, Math.max(0, x));

export const LIGHT: V3 = norm([-0.42, 1, 0.38]);
/** Shade falls off towards blue instead of black. The fragment shader in renderer.ts repeats this formula. */
export const SHADE: V3 = [0.24, 0.32, 0.72];
export const light = (n: V3): V3 => {
  const k = 0.46 + 0.6 * Math.max(0, dot(n, LIGHT));
  return SHADE.map((s) => mix(s, 1.04, k)) as V3;
};

const TARGET: V3 = [0, 0.2, 0.2];
const DISTANCE = 6.4;
const FOCAL = 4.72; // cot(fov / 2) on the vertical axis
export const REST = { yaw: -0.14, pitch: 0.56 };

export interface Camera { eye: V3; matrix: number[] }
/** Column-major view-projection matrix of a camera orbiting the bastion. */
export function camera(yaw: number, pitch: number): Camera {
  const back: V3 = [Math.sin(yaw) * Math.cos(pitch), Math.sin(pitch), Math.cos(yaw) * Math.cos(pitch)];
  const eye: V3 = [TARGET[0] + back[0] * DISTANCE, TARGET[1] + back[1] * DISTANCE, TARGET[2] + back[2] * DISTANCE];
  const right = norm(cross([0, 1, 0], back));
  const up = cross(back, right);
  const [near, far] = [2, 14];
  const x = FOCAL / ASPECT;
  const a = (far + near) / (near - far);
  const b = (2 * far * near) / (near - far);
  const matrix: number[] = [];
  for (let c = 0; c < 3; c++) matrix.push(right[c]! * x, up[c]! * FOCAL, back[c]! * a, -back[c]!);
  matrix.push(-dot(right, eye) * x, -dot(up, eye) * FOCAL, -dot(back, eye) * a + b, dot(back, eye));
  return { eye, matrix };
}
/** Projects to stage coordinates: 0…1 from the top left. */
export function project(p: V3, { matrix: m }: Camera): [number, number] {
  const w = m[3]! * p[0] + m[7]! * p[1] + m[11]! * p[2] + m[15]!;
  const x = m[0]! * p[0] + m[4]! * p[1] + m[8]! * p[2] + m[12]!;
  const y = m[1]! * p[0] + m[5]! * p[1] + m[9]! * p[2] + m[13]!;
  return [0.5 + x / w / 2, 0.5 - y / w / 2];
}

// ------------------------------------------------------------------ plan of the fort
type P2 = [number, number];
const RAD = Math.PI / 180;
/** Angle 0 faces the viewer (+z), positive to the right (+x). */
const polar = (deg: number, r: number): P2 => [Math.sin(deg * RAD) * r, Math.cos(deg * RAD) * r];
const at = ([x, z]: P2, y: number): V3 => [x, y, z];
const BASTIONS = [0, 1, 2, 3, 4].map((i) => 36 + i * 72);

/** Moves every edge of a counter-clockwise (seen from above) polygon outwards by `d`. */
function offset(poly: P2[], d: number): P2[] {
  return poly.map((p, i) => {
    const a = poly[(i + poly.length - 1) % poly.length]!;
    const b = poly[(i + 1) % poly.length]!;
    const [n1, n2] = [outward(a, p), outward(p, b)];
    const k = d / (1 + n1[0] * n2[0] + n1[1] * n2[1]);
    return [p[0] + (n1[0] + n2[0]) * k, p[1] + (n1[1] + n2[1]) * k];
  });
}
function outward(a: P2, b: P2): P2 {
  const [dx, dz] = [b[0] - a[0], b[1] - a[1]];
  const l = Math.hypot(dx, dz);
  return [-dz / l, dx / l];
}

const STAR: P2[] = BASTIONS.flatMap((a) => [polar(a - 17, 0.6), polar(a - 20, 0.8), polar(a, 1.06), polar(a + 20, 0.8), polar(a + 17, 0.6)]);
const COURT: P2[] = BASTIONS.map((a) => polar(a, 0.58));
const WALL = 0.2;
const COURT_Y = 0.07;

// ------------------------------------------------------------------ faces
export interface Face {
  /** Even-odd loops in one plane. */
  loops: V3[][];
  normal: V3;
  material: Material;
  /** Painter's order for the SVG still; WebGL uses the depth buffer. */
  layer: number;
  edges: boolean;
}

function face(material: Material, layer: number, loops: V3[][], edges = true, toward?: V3): Face {
  const [a, b, c] = loops[0]! as [V3, V3, V3];
  let normal = norm(cross(sub(b, a), sub(c, a)));
  if (toward && dot(normal, toward) < 0) normal = [-normal[0], -normal[1], -normal[2]];
  return { loops, normal, material, layer, edges };
}
const UP: V3 = [0, 1, 0];
const flat = (m: Material, layer: number, y: number, polys: P2[][], edges = true): Face => face(m, layer, polys.map((p) => p.map((q) => at(q, y))), edges, UP);

/** Side walls between two outlines with the same number of points. */
function walls(m: Material, layer: number, bottom: V3[], top: V3[], sign: 1 | -1 = 1): Face[] {
  return bottom.map((p, i) => {
    const j = (i + 1) % bottom.length;
    const out = outward([p[0], p[2]], [bottom[j]![0], bottom[j]![2]]);
    return face(m, layer, [[p, bottom[j]!, top[j]!, top[i]!]], true, [out[0] * sign, 0, out[1] * sign]);
  });
}
/** An upright box: centre, unit direction along its length, half length, half depth, bottom and top. */
function box(m: Material, layer: number, c: P2, dir: P2, l: number, d: number, y0: number, y1: number): Face[] {
  const side: P2 = [-dir[1], dir[0]];
  const ring: P2[] = [[-l, -d], [l, -d], [l, d], [-l, d]].map(([a, b]) => [c[0] + dir[0] * a! + side[0] * b!, c[1] + dir[1] * a! + side[1] * b!]);
  return [...walls(m, layer, ring.map((p) => at(p, y0)), ring.map((p) => at(p, y1))), flat(m, layer, y1, [ring])];
}
function strip(m: Material, layer: number, y: number, a: P2, b: P2, width: number): Face {
  const [nx, nz] = outward(a, b);
  const w = width / 2;
  return flat(m, layer, y, [[[a[0] + nx * w, a[1] + nz * w], [b[0] + nx * w, b[1] + nz * w], [b[0] - nx * w, b[1] - nz * w], [a[0] - nx * w, a[1] - nz * w]]], false);
}

// The logo (scripts/brand.mjs, 64 × 64 grid) as an extruded, ridged shield with the prompt chevron cut through.
const SHIELD: P2[] = [[5, 5], [18, 5], [18, 14], [26, 14], [26, 5], [38, 5], [38, 14], [46, 14], [46, 5], [59, 5], [55, 41], [32, 59], [9, 41]];
const CHEVRON: P2[] = [[22.5, 24], [29.5, 24], [41.5, 35], [29.5, 46], [22.5, 46], [34.5, 35]];
const SHIELD_SCALE = 0.0152;
const shieldFront = ([x, y]: P2, back = false): V3 => {
  const ridge = back ? 0 : 0.05 + 0.07 * (1 - Math.abs(x - 32) / 27);
  return [(x - 32) * SHIELD_SCALE, 0.14 + (59 - y) * SHIELD_SCALE, ridge - 0.03];
};
/** Keeps the part of a polygon left (-1) or right (1) of the ridge at x = 32. */
function half(poly: P2[], side: 1 | -1): P2[] {
  return poly.flatMap((p, i) => {
    const q = poly[(i + 1) % poly.length]!;
    const [a, b] = [(p[0] - 32) * side, (q[0] - 32) * side];
    const out: P2[] = a >= 0 ? [p] : [];
    if (a * b < 0) out.push([32, p[1] + ((q[1] - p[1]) * a) / (a - b)]);
    return out;
  });
}
function shield(layer: number): Face[] {
  const rim = (poly: P2[], sign: 1 | -1): Face[] => poly.map((p, i) => {
    const q = poly[(i + 1) % poly.length]!;
    // Outlines run clockwise on screen (y down), so the outside is to the left of the direction of travel.
    const out: V3 = [(q[1] - p[1]) * sign, (q[0] - p[0]) * sign, 0];
    return face(p[0] + q[0] < 64 ? 'lit' : 'shade', layer, [[shieldFront(p), shieldFront(q), shieldFront(q, true), shieldFront(p, true)]], true, out);
  });
  return [
    // Backing plate: the chevron shows the page colour, as in the logo.
    face('void', layer - 0.5, [CHEVRON.map((p) => shieldFront(p, true))], false, [0, 0, 1]),
    ...rim(SHIELD, 1), ...rim(CHEVRON, -1),
    face('lit', layer + 1, [half(SHIELD, -1), half(CHEVRON, -1)].map((l) => l.map((p) => shieldFront(p))), true, [0, 0, 1]),
    face('shade', layer + 1, [half(SHIELD, 1), half(CHEVRON, 1)].map((l) => l.map((p) => shieldFront(p))), true, [0, 0, 1]),
  ];
}

/** Clips a polygon to a convex counter-clockwise outline (Sutherland–Hodgman). */
function clip(poly: P2[], to: P2[]): P2[] {
  return to.reduce((subject, a, i) => {
    const n = outward(a, to[(i + 1) % to.length]!);
    const d = (p: P2): number => (p[0] - a[0]) * n[0] + (p[1] - a[1]) * n[1];
    return subject.flatMap((p, k) => {
      const q = subject[(k + 1) % subject.length]!;
      const [dp, dq] = [d(p), d(q)];
      const out: P2[] = dp <= 0 ? [p] : [];
      if (dp * dq < 0) out.push([mix(p[0], q[0], dp / (dp - dq)), mix(p[1], q[1], dp / (dp - dq))]);
      return out;
    });
  }, poly);
}

// ------------------------------------------------------------------ lanes: where data travels
export interface Lane {
  source: V3;
  /** Points of the two routes that leave the service node. */
  safe: V3[];
  untrusted: V3[];
}
const HOVER = 0.075;
const LANES: Lane[] = [
  { angle: -72, hit: -47 },
  { angle: 0, hit: 25 },
  { angle: 72, hit: 47 },
].map(({ angle, hit }) => {
  const source = at(polar(angle, angle ? 1.66 : 1.72), HOVER);
  const fork = at(polar(angle, 1.3), HOVER);
  const target = at(polar(hit, 0.975), HOVER + 0.02);
  return { source, safe: [source, fork, at(polar(angle, 0.5), HOVER), at(polar(angle, 0.3), 0.3), [0.09, 0.505, 0.09]], untrusted: [source, fork, target] };
});
export const SOURCES: V3[] = LANES.map((l) => l.source);
const CHECK_R = 0.98;

/** Everything that does not move. */
export function buildFaces(): Face[] {
  const out: Face[] = [];
  const base = offset(STAR, 0.05);
  const shadowShift = (h: number): P2 => [-LIGHT[0] / LIGHT[1] * h, -LIGHT[2] / LIGHT[1] * h];
  const [sx, sz] = shadowShift(WALL);
  // Fortification plan on the ground, then shadow and lanes.
  for (const [tip, inner] of [[1.26, 0.84], [1.46, 1.02]] as P2[]) {
    const glacis = BASTIONS.flatMap((b) => [polar(b, tip), polar(b + 36, inner)]);
    out.push(flat('plan', 0, 0, [glacis, offset(glacis, -0.008)], false));
  }
  out.push(flat('shadow', 1, 0.001, [STAR.map(([x, z]) => [x + sx * 1.4, z + sz * 1.4])], false));
  for (const l of LANES) {
    const xz = (p: V3): P2 => [p[0], p[2]];
    const angle = Math.atan2(l.source[0], l.source[2]) / RAD;
    out.push(strip('lane', 2, 0.003, xz(l.safe[0]!), polar(angle, 0.64), 0.014));
    out.push(strip('lane', 2, 0.003, xz(l.untrusted[1]!), xz(l.untrusted[2]!), 0.014));
    const diamond = (p: P2, r: number): P2[] => [0, 90, 180, 270].map((a) => { const q = polar(a + angle, r); return [p[0] + q[0], p[1] + q[1]]; });
    for (const [p, r, h] of [[xz(l.source), 0.1, 0.035], [xz(l.safe[1]!), 0.06, 0.03]] as [P2, number, number][]) {
      const ring = diamond(p, r);
      out.push(...walls('pad', 3, ring.map((q) => at(q, 0)), ring.map((q) => at(q, h))), flat('pad', 3, h, [ring]));
    }
  }
  // Fort: courtyard, inner walls, rampart, outer walls.
  out.push(flat('floor', 10, COURT_Y, [COURT]));
  out.push(...walls('stone', 11, COURT.map((p) => at(p, COURT_Y)), COURT.map((p) => at(p, WALL)), -1));
  out.push(flat('stone', 12, WALL, [STAR, COURT]));
  out.push(...walls('stone', 13, base.map((p) => at(p, 0)), STAR.map((p) => at(p, WALL))));
  // Merlons along the parapet, echoing the battlements of the logo.
  const parapet = offset(STAR, -0.022);
  parapet.forEach((p, i) => {
    const q = parapet[(i + 1) % parapet.length]!;
    const len = Math.hypot(q[0] - p[0], q[1] - p[1]);
    const dir: P2 = [(q[0] - p[0]) / len, (q[1] - p[1]) / len];
    const count = Math.max(1, Math.round(len / 0.105));
    for (let k = 0; k < count; k++) {
      const s = ((k + 0.5) / count) * len;
      const c: P2 = [p[0] + dir[0] * s, p[1] + dir[1] * s];
      out.push(...box('stone', c[1] > 0.1 ? 30 : 15, c, dir, 0.028, 0.016, WALL, WALL + 0.05));
    }
  });
  // Gates and checkpoints on the three lanes.
  for (const l of LANES) {
    const angle = Math.atan2(l.source[0], l.source[2]) / RAD;
    const n = polar(angle, 1);
    const t: P2 = [n[1], -n[0]];
    const apothem = 0.6 * Math.cos(19 * RAD);
    const quad = (r0: number, r1: number, y0: number, y1: number, w: number): V3[] => [
      at([n[0] * r0 + t[0] * w, n[1] * r0 + t[1] * w], y0), at([n[0] * r0 - t[0] * w, n[1] * r0 - t[1] * w], y0),
      at([n[0] * r1 - t[0] * w, n[1] * r1 - t[1] * w], y1), at([n[0] * r1 + t[0] * w, n[1] * r1 + t[1] * w], y1),
    ];
    out.push(face('gate', 14, [quad(apothem + 0.053, apothem + 0.053 - 0.05 * 0.68, 0.001, 0.136, 0.062)], true, [n[0], 0, n[1]]));
    out.push(face('gate', 11.5, [quad(0.469 - 0.002, 0.469 - 0.002, COURT_Y, 0.15, 0.062)], true, [-n[0], 0, -n[1]]));
    const c = polar(angle, CHECK_R);
    for (const side of [-1, 1]) out.push(...box('check', 20, [c[0] + t[0] * 0.075 * side, c[1] + t[1] * 0.075 * side], t, 0.011, 0.014, 0, 0.17));
    out.push(...box('check', 21, c, t, 0.086, 0.014, 0.148, 0.172));
  }
  // The keep: a low plinth, the shield's shadow and the shield.
  const cast = SHIELD.map(([x, y]): P2 => {
    const [px, py] = shieldFront([x, y]);
    const [dx, dz] = shadowShift(py - COURT_Y);
    return [px + dx, dz];
  });
  out.push(flat('shadow', 10.5, COURT_Y + 0.001, [clip(cast, COURT)], false));
  const plinth = BASTIONS.map((a) => polar(a, 0.2));
  out.push(...walls('stone', 16, plinth.map((p) => at(p, COURT_Y)), plinth.map((p) => at(p, 0.115))), flat('stone', 16, 0.115, [plinth]));
  out.push(...shield(24));
  return out;
}

/**
 * Triangles of an even-odd face: cut into trapezoids at every vertex along the face's second axis.
 * Handles holes and concave outlines, which is all the scene needs.
 */
export function triangulate({ loops, normal }: Face): V3[] {
  const n = normal.map(Math.abs) as V3;
  const [u, v] = n[1] >= n[0] && n[1] >= n[2] ? [0, 2] : n[2] >= n[0] ? [0, 1] : [2, 1];
  if (loops.length === 1 && loops[0]!.length === 4) {
    const [a, b, c, d] = loops[0]! as [V3, V3, V3, V3];
    return [a, b, c, a, c, d];
  }
  const edges = loops.flatMap((l) => l.map((p, i) => [p, l[(i + 1) % l.length]!] as const));
  const levels = [...new Set(loops.flat().map((p) => p[v]!))].sort((a, b) => a - b);
  const out: V3[] = [];
  for (let i = 0; i + 1 < levels.length; i++) {
    const [lo, hi] = [levels[i]!, levels[i + 1]!];
    if (hi - lo < 1e-9) continue;
    const spans = edges
      .filter(([p, q]) => Math.min(p[v]!, q[v]!) <= lo && Math.max(p[v]!, q[v]!) >= hi)
      .map(([p, q]) => [lo, hi].map((y) => mix3(p, q, (y - p[v]!) / (q[v]! - p[v]!))) as [V3, V3])
      .sort((a, b) => a[0][u]! + a[1][u]! - b[0][u]! - b[1][u]!);
    for (let k = 0; k + 1 < spans.length; k += 2) {
      const [[a, d], [b, c]] = [spans[k]!, spans[k + 1]!];
      out.push(a, b, c, a, c, d);
    }
  }
  return out;
}

// ------------------------------------------------------------------ packets: a pure function of time
export interface Packet {
  position: V3;
  size: number;
  /** 0 untrusted, 1 checked (safe), 2 caught at the wall. */
  state: number;
  alpha: number;
  spin: number;
}
export interface Frame {
  packets: Packet[];
  /** Per lane: impact point and glow strength on the wall. */
  hits: { position: V3; glow: number }[];
  /** Glow of the shield when a checked value arrives. */
  arrival: number;
}

const SPEED = 0.3;
const GAP = 1.9; // seconds between packets on one lane
const HOLD = 2.4; // seconds a caught packet stays pinned to the wall
const TRAIL = 7;
/** The moment shown by the still, and where the animation starts. */
export const START = 41.6;

function along(points: V3[], distance: number): { p: V3; done: boolean } {
  let left = Math.max(0, distance);
  for (let i = 0; i + 1 < points.length; i++) {
    const l = Math.hypot(...sub(points[i + 1]!, points[i]!));
    if (left <= l) return { p: mix3(points[i]!, points[i + 1]!, left / l), done: false };
    left -= l;
  }
  return { p: points[points.length - 1]!, done: true };
}
const length = (points: V3[]): number => points.reduce((s, p, i) => (i ? s + Math.hypot(...sub(p, points[i - 1]!)) : 0), 0);
const ROUTES = LANES.map((l) => ({ ...l, safeLength: length(l.safe), hitLength: length(l.untrusted), check: Math.hypot(l.source[0], l.source[2]) - CHECK_R }));

export function frameAt(t: number): Frame {
  const packets: Packet[] = [];
  const hits = ROUTES.map((r) => ({ position: r.untrusted[2]!, glow: 0 }));
  let arrival = 0;
  ROUTES.forEach((r, lane) => {
    const local = t + lane * 0.7;
    const newest = Math.floor(local / GAP);
    for (let k = newest; k > newest - 8; k--) {
      const age = local - k * GAP;
      const spin = age * 1.6 + k;
      const caught = (((k + lane) % 3) + 3) % 3 === 0;
      const [points, total] = caught ? [r.untrusted, r.hitLength] : [r.safe, r.safeLength];
      const travel = total / SPEED;
      const after = age - travel;
      const fade = clamp01(age / 0.35) * (caught ? 1 - clamp01((after - HOLD) / 0.6) : 1 - clamp01((after + 0.5) / 0.5));
      if (fade <= 0) continue;
      if (caught && after > 0) hits[lane]!.glow = Math.max(hits[lane]!.glow, clamp01(after / 0.15) * (1 - clamp01((after - 0.2) / (HOLD + 0.2))));
      if (!caught) arrival = Math.max(arrival, clamp01((after + 0.5) / 0.4) * (1 - clamp01(after / 1.2)));
      for (let g = 0; g <= TRAIL; g++) {
        const d = age * SPEED - g * 0.034;
        if (d < 0 || (g && d >= total)) continue;
        const state = caught ? (g ? 0 : 2 * clamp01(after / 0.2)) : clamp01((d - r.check) / 0.05);
        packets.push({
          position: along(points, d).p,
          size: g ? 0.017 * (1 - g / (TRAIL + 1)) : 0.047 + (caught ? 0.02 * clamp01(after / 0.15) * (1 - clamp01((after - 0.15) / 0.5)) : 0),
          state, alpha: fade * (g ? 0.75 * (1 - g / (TRAIL + 1)) : 1), spin,
        });
      }
    }
  });
  return { packets, hits, arrival };
}
