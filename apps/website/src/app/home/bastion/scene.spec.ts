import type { V3 } from './scene';
import { REST, SOURCES, START, buildFaces, camera, frameAt, project, triangulate } from './scene';

const cross = (a: V3, b: V3, c: V3): V3 => {
  const [u, v] = [b, c].map((p) => p.map((x, i) => x - a[i]!) as V3) as [V3, V3];
  return [u[1] * v[2] - u[2] * v[1], u[2] * v[0] - u[0] * v[2], u[0] * v[1] - u[1] * v[0]];
};
const half = (v: V3) => Math.hypot(...v) / 2;

describe('bastion scene', () => {
  it('triangulates every face without gaps, including the chevron cut through the shield', () => {
    for (const f of buildFaces()) {
      const t = triangulate(f);
      let area = 0;
      for (let i = 0; i < t.length; i += 3) area += half(cross(t[i]!, t[i + 1]!, t[i + 2]!));
      // The first loop is the outline; any further loop is a hole.
      const loop = f.loops.map((l) => half(l.reduce<V3>((s, _, i) => (i ? cross(l[0]!, l[i]!, l[(i + 1) % l.length]!).map((x, k) => x + s[k]!) as V3 : s), [0, 0, 0])));
      expect(area).toBeCloseTo(loop[0]! - loop.slice(1).reduce((a, b) => a + b, 0), 4);
    }
  });

  it('keeps the source labels inside the stage at rest', () => {
    for (const s of SOURCES) for (const v of project(s, camera(REST.yaw, REST.pitch))) expect(v > 0.05 && v < 0.95).toBe(true);
  });

  it('is level at rest: left and right sources at one height, the front one centred', () => {
    const [left, front, right] = SOURCES.map((s) => project(s, camera(REST.yaw, REST.pitch)));
    expect(left![1]).toBeCloseTo(right![1], 6);
    expect(front![0]).toBeCloseTo(0.5, 6);
  });

  it('never marks a value as caught and checked, and glows only while one is pinned to the wall', () => {
    let caught = 0;
    for (let t = START; t < START + 30; t += 0.1) {
      const f = frameAt(t);
      expect(f.packets.length).toBeLessThan(200);
      for (const p of f.packets) expect(p.alpha > 0 && p.alpha <= 1 && p.state >= 0 && p.state <= 2).toBe(true);
      const pinned = f.packets.filter((p) => p.state > 1).length;
      caught += pinned;
      if (f.hits.some((h) => h.glow > 0.5)) expect(pinned).toBeGreaterThan(0);
    }
    expect(caught).toBeGreaterThan(0);
  });
});
