// The bastion scene at rest as an SVG: what visitors see without WebGL, with reduced motion or data saver, and while loading.
import { ASPECT, PALETTE, REST, SOURCES, START, buildFaces, camera, dot, frameAt, light, mix, project } from '../src/app/home/bastion/scene.ts';

const W = 1200;
const H = W / ASPECT;
const css = (c, k = [1, 1, 1]) => `#${c.slice(0, 3).map((x, i) => Math.round(Math.min(1, x * k[i]) * 255).toString(16).padStart(2, '0')).join('')}`;
const alpha = (a) => (a < 1 ? ` fill-opacity="${+a.toFixed(2)}"` : '');
const FLAT = ['plan', 'lane', 'shadow', 'void'];

/** The scene at rest as an SVG, drawn back to front. Same camera, light and moment as the first WebGL frame. */
export function renderStill(theme) {
  const cam = camera(REST.yaw, REST.pitch);
  const colors = PALETTE[theme];
  const xy = (p) => project(p, cam).map((v, i) => +(v * (i ? H : W)).toFixed(1)).join(' ');
  const faces = buildFaces()
    .map((f) => {
      const pts = f.loops[0];
      const c = [0, 1, 2].map((i) => pts.reduce((s, p) => s + p[i], 0) / pts.length);
      const view = [cam.eye[0] - c[0], cam.eye[1] - c[1], cam.eye[2] - c[2]];
      return { f, depth: Math.hypot(...view), front: dot(f.normal, view) > 0 };
    })
    .filter((x) => x.front)
    .sort((a, b) => a.f.layer - b.f.layer || b.depth - a.depth)
    .map(({ f }) => {
      const c = colors[f.material];
      const d = f.loops.map((l) => `M${l.map(xy).join('L')}Z`).join('');
      const lit = FLAT.includes(f.material) ? undefined : light(f.normal);
      return `<path d="${d}" fill="${css(c, lit)}"${alpha(c[3])}${f.edges ? '' : ' stroke="none"'}/>`;
    });
  const edge = colors.edge;
  const packets = frameAt(START).packets.filter(outsideWalls).map((p) => diamond(p, cam, theme));
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}"><g fill-rule="evenodd" stroke="${css(edge)}" stroke-opacity="${edge[3]}" stroke-width="1" stroke-linejoin="round">${faces.join('')}</g>${packets.join('')}</svg>\n`;
}

/** The still has no depth buffer, so packets inside a wall are left out. */
const outsideWalls = ({ position: [x, , z] }) => Math.abs(Math.hypot(x, z) - 0.58) > 0.13;

function diamond(p, cam, theme) {
  const { untrusted, safe, caught } = PALETTE[theme];
  const to = p.state > 1 ? caught : safe;
  const color = [0, 1, 2].map((i) => mix(untrusted[i], to[i], Math.min(1, p.state)));
  const [x, y] = project(p.position, cam).map((v, i) => v * (i ? H : W));
  const r = p.size * 355;
  const half = (s, k) => `<path d="M${x.toFixed(1)} ${(y - r).toFixed(1)}l${(s * r * 0.8).toFixed(1)} ${r.toFixed(1)}l${(-s * r * 0.8).toFixed(1)} ${r.toFixed(1)}z" fill="${css(color, [k, k, k])}"${alpha(p.alpha)}/>`;
  return half(-1, 1.08) + half(1, 0.82);
}

/** Where the source labels sit, in percent of the stage. */
export const labelPositions = () => {
  const cam = camera(REST.yaw, REST.pitch);
  return SOURCES.map((s) => {
    const [x, y] = project(s, cam);
    return { x: +(x * 100).toFixed(2), y: +(y * 100).toFixed(2) };
  });
};
