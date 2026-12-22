import type { Theme, V3 } from './scene';
import { ASPECT, LIGHT, MATERIALS, PALETTE, REST, SHADE, SOURCES, START, buildFaces, camera, frameAt, project, triangulate } from './scene';

/**
 * Draws scene.ts with plain WebGL 2: three small draw calls (faces, outlines, instanced packets), no library.
 * Loaded on demand by BastionScene; the server-rendered still is the same picture at `START`.
 */
export interface BastionRenderer {
  resize(cssWidth: number): void;
  setTheme(theme: Theme): void;
  /** Pointer position over the stage, -1…1 on both axes. */
  point(x: number, y: number): void;
  /** Advances by `dt` seconds and draws. Returns the current stage positions of the source labels. */
  draw(dt: number): [number, number][];
  destroy(): void;
}

const MAX_DPR = 2;
const vec = (v: readonly number[]): string => `vec3(${v.map((x) => x.toFixed(4)).join(',')})`;

const FACE_VS = `#version 300 es
layout(location=0) in vec3 p; layout(location=1) in vec3 n; layout(location=2) in float m;
uniform mat4 cam; out vec3 vp; out vec3 vn; flat out int vm;
void main(){ vp=p; vn=n; vm=int(m+.5); gl_Position=cam*vec4(p,1.); }`;
const FACE_FS = `#version 300 es
precision highp float;
in vec3 vp; in vec3 vn; flat in int vm;
uniform vec4 colors[${MATERIALS.length}]; uniform vec4 hits[3]; uniform vec3 caught; uniform vec3 safe; uniform float arrival;
out vec4 o;
void main(){
  vec4 c=colors[vm]; vec3 rgb=c.rgb;
  bool ink=vm==${MATERIALS.indexOf('plan')}||vm==${MATERIALS.indexOf('lane')}||vm==${MATERIALS.indexOf('shadow')}||vm==${MATERIALS.indexOf('edge')}||vm==${MATERIALS.indexOf('void')};
  if(!ink){
    float k=.46+.6*max(0.,dot(vn,${vec(LIGHT)}));
    rgb*=mix(${vec(SHADE)},vec3(1.04),k);
    if(vm==${MATERIALS.indexOf('stone')}&&vp.y<.2) rgb*=mix(.8,1.,smoothstep(0.,.17,vp.y));
  }
  if(vm!=${MATERIALS.indexOf('shadow')}) for(int i=0;i<3;i++){
    float d=distance(vp,hits[i].xyz);
    rgb=mix(rgb,caught,hits[i].w*(.8*exp(-d*d*22.)+(ink?.5*exp(-d*d*9.):0.)));
  }
  if(vm==${MATERIALS.indexOf('lit')}||vm==${MATERIALS.indexOf('shade')}) rgb=mix(rgb,safe,arrival*.35*exp(-pow(distance(vp,vec3(0.,.52,.06))*3.4,2.)));
  o=vec4(rgb*c.a,c.a);
}`;

// Octahedra: the diamond trace markers used across the site, in three dimensions.
const PACKET_VS = `#version 300 es
layout(location=0) in vec3 p; layout(location=1) in vec3 n; layout(location=2) in vec4 at; layout(location=3) in vec3 look;
uniform mat4 cam; uniform vec3 untrusted; uniform vec3 caught; uniform vec3 safe; out vec4 v;
void main(){
  float c=cos(look.z), s=sin(look.z); mat3 r=mat3(c,0.,-s, 0.,1.,0., s,0.,c);
  vec3 q=r*(p*vec3(.8,1.,.8));
  float k=.74+.42*max(0.,dot(r*n,${vec(LIGHT)}));
  vec3 rgb=look.x>1.?mix(untrusted,caught,look.x-1.):mix(untrusted,safe,look.x);
  v=vec4(min(rgb*k,1.)*look.y,look.y);
  gl_Position=cam*vec4(at.xyz+q*at.w,1.);
}`;
const PACKET_FS = `#version 300 es
precision mediump float; in vec4 v; out vec4 o; void main(){ o=v; }`;

export function createRenderer(canvas: HTMLCanvasElement): BastionRenderer | null {
  const gl = canvas.getContext('webgl2', { alpha: true, antialias: true, premultipliedAlpha: true, powerPreference: 'low-power' });
  if (!gl) return null;

  const program = (vs: string, fs: string): WebGLProgram => {
    const p = gl.createProgram();
    for (const [type, source] of [[gl.VERTEX_SHADER, vs], [gl.FRAGMENT_SHADER, fs]] as const) {
      const shader = gl.createShader(type)!;
      gl.shaderSource(shader, source);
      gl.compileShader(shader);
      gl.attachShader(p, shader);
      gl.deleteShader(shader);
    }
    gl.linkProgram(p);
    if (!gl.getProgramParameter(p, gl.LINK_STATUS)) throw new Error(`bastion shader: ${gl.getProgramInfoLog(p) ?? ''}`);
    return p;
  };
  /** Interleaved float attributes in one vertex array. */
  const attributes = (buffer: WebGLBuffer, first: number, sizes: number[], divisor = 0): void => {
    gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
    const stride = sizes.reduce((a, b) => a + b) * 4;
    let offset = 0;
    sizes.forEach((size, i) => {
      gl.enableVertexAttribArray(first + i);
      gl.vertexAttribPointer(first + i, size, gl.FLOAT, false, stride, offset);
      gl.vertexAttribDivisor(first + i, divisor);
      offset += size * 4;
    });
  };
  const mesh = (data: number[]): { vao: WebGLVertexArrayObject; buffer: WebGLBuffer } => {
    const vao = gl.createVertexArray();
    const buffer = gl.createBuffer();
    gl.bindVertexArray(vao);
    gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(data), gl.STATIC_DRAW);
    return { vao, buffer };
  };

  const faceProgram = program(FACE_VS, FACE_FS);
  const packetProgram = program(PACKET_VS, PACKET_FS);
  const uniforms = new Map<string, WebGLUniformLocation | null>();
  const u = (p: WebGLProgram, name: string): WebGLUniformLocation | null => {
    const key = (p === faceProgram ? 'f' : 'p') + name;
    if (!uniforms.has(key)) uniforms.set(key, gl.getUniformLocation(p, name));
    return uniforms.get(key)!;
  };

  // Faces first (opaque ink and stone in painter's order), then their outlines in the same buffer.
  const faces = buildFaces().sort((a, b) => a.layer - b.layer);
  const vertices: number[] = [];
  const push = (p: V3, n: V3, m: number) => vertices.push(...p, ...n, m);
  for (const f of faces) for (const p of triangulate(f)) push(p, f.normal, MATERIALS.indexOf(f.material));
  const faceCount = vertices.length / 7;
  for (const f of faces) {
    if (!f.edges) continue;
    for (const l of f.loops) l.forEach((p, i) => [p, l[(i + 1) % l.length]!].forEach((q) => push(q, f.normal, MATERIALS.indexOf('edge'))));
  }
  const lineCount = vertices.length / 7 - faceCount;
  const fort = mesh(vertices);
  attributes(fort.buffer, 0, [3, 3, 1]);

  const octahedron: number[] = [];
  for (const sx of [1, -1]) for (const sy of [1, -1]) for (const sz of [1, -1]) {
    const n = [sx, sy, sz].map((x) => x / Math.sqrt(3));
    for (const p of [[sx, 0, 0], [0, sy, 0], [0, 0, sz]]) octahedron.push(...p, ...n);
  }
  const packet = mesh(octahedron);
  attributes(packet.buffer, 0, [3, 3]);
  const instances = gl.createBuffer();
  attributes(instances, 2, [4, 3], 1);

  gl.enable(gl.DEPTH_TEST);
  gl.enable(gl.BLEND);
  gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
  gl.depthFunc(gl.LEQUAL);
  gl.polygonOffset(1, 1);

  let time = START;
  let drift = 0;
  const pointer = { x: 0, y: 0 };
  const eased = { x: 0, y: 0 };

  return {
    resize(cssWidth) {
      const width = Math.round(cssWidth * Math.min(devicePixelRatio || 1, MAX_DPR));
      if (canvas.width === width) return;
      canvas.width = width;
      canvas.height = Math.round(width / ASPECT);
      gl.viewport(0, 0, canvas.width, canvas.height);
    },
    setTheme(theme) {
      const c = PALETTE[theme];
      gl.useProgram(faceProgram);
      gl.uniform4fv(u(faceProgram, 'colors'), MATERIALS.flatMap((m) => c[m]));
      for (const p of [faceProgram, packetProgram]) {
        gl.useProgram(p);
        for (const k of ['untrusted', 'caught', 'safe'] as const) gl.uniform3fv(u(p, k), c[k].slice(0, 3));
      }
    },
    point(x, y) {
      pointer.x = x;
      pointer.y = y;
    },
    draw(dt) {
      time += dt;
      drift += dt;
      const ease = 1 - Math.exp(-dt * 4);
      eased.x += (pointer.x - eased.x) * ease;
      eased.y += (pointer.y - eased.y) * ease;
      const cam = camera(REST.yaw + 0.035 * Math.sin(drift * 0.22) - eased.x * 0.13, REST.pitch + eased.y * 0.06);
      const frame = frameAt(time);

      gl.clearColor(0, 0, 0, 0);
      gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
      gl.useProgram(faceProgram);
      gl.uniformMatrix4fv(u(faceProgram, 'cam'), false, cam.matrix);
      gl.uniform4fv(u(faceProgram, 'hits'), frame.hits.flatMap((h) => [...h.position, h.glow]));
      gl.uniform1f(u(faceProgram, 'arrival'), frame.arrival);
      gl.bindVertexArray(fort.vao);
      gl.enable(gl.POLYGON_OFFSET_FILL);
      gl.drawArrays(gl.TRIANGLES, 0, faceCount);
      gl.disable(gl.POLYGON_OFFSET_FILL);
      gl.depthMask(false);
      gl.drawArrays(gl.LINES, faceCount, lineCount);
      gl.depthMask(true);

      const data = new Float32Array(frame.packets.flatMap((p) => [...p.position, p.size, p.state, p.alpha, p.spin]));
      gl.useProgram(packetProgram);
      gl.uniformMatrix4fv(u(packetProgram, 'cam'), false, cam.matrix);
      gl.bindVertexArray(packet.vao);
      gl.bindBuffer(gl.ARRAY_BUFFER, instances);
      gl.bufferData(gl.ARRAY_BUFFER, data, gl.DYNAMIC_DRAW);
      gl.drawArraysInstanced(gl.TRIANGLES, 0, 24, frame.packets.length);
      return SOURCES.map((s) => project(s, cam));
    },
    destroy() {
      for (const b of [fort.buffer, packet.buffer, instances]) gl.deleteBuffer(b);
      for (const v of [fort.vao, packet.vao]) gl.deleteVertexArray(v);
      for (const p of [faceProgram, packetProgram]) gl.deleteProgram(p);
      // Frees the context right away; browsers allow only a few at a time.
      gl.getExtension('WEBGL_lose_context')?.loseContext();
    },
  };
}
