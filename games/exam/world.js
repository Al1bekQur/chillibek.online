/* Classroom and people, built from primitives and merged so the whole room is a handful of draw calls. */
import * as THREE from 'three';
import { mergeGeometries } from 'three/addons/utils/BufferGeometryUtils.js';
import { RoundedBoxGeometry } from 'three/addons/geometries/RoundedBoxGeometry.js';
import { COLS, ROWS, seat } from './brain.js';
import { gibberish } from './questions.js';

const PI = Math.PI, col = new THREE.Color(), M = new THREE.Matrix4(), E = new THREE.Euler(), Q = new THREE.Quaternion(), V = new THREE.Vector3(), S = new THREE.Vector3();
export class Kit {
  constructor() { this.list = []; }
  add(g, color, x = 0, y = 0, z = 0, rx = 0, ry = 0, rz = 0, sx = 1, sy = 1, sz = 1) {
    g = g.index ? g.toNonIndexed() : g.clone(); g.deleteAttribute('uv'); g.morphAttributes = {};
    g.applyMatrix4(M.compose(V.set(x, y, z), Q.setFromEuler(E.set(rx, ry, rz)), S.set(sx, sy, sz)));
    col.set(color); const n = g.attributes.position.count, a = new Float32Array(n * 3); for (let i = 0; i < n; i++) col.toArray(a, i * 3);
    g.setAttribute('color', new THREE.BufferAttribute(a, 3)); this.list.push(g); return this;
  }
  box(c, w, h, d, x, y, z, rx, ry, rz) { return this.add(new THREE.BoxGeometry(w, h, d), c, x, y, z, rx, ry, rz); }
  soft(c, w, h, d, x, y, z, rx, ry, rz, r = .04) { return this.add(new RoundedBoxGeometry(w, h, d, 3, Math.min(r, w / 2.01, h / 2.01, d / 2.01)), c, x, y, z, rx, ry, rz); }
  ball(c, r, x, y, z, sx, sy, sz) { return this.add(new THREE.SphereGeometry(r, 20, 14), c, x, y, z, 0, 0, 0, sx, sy, sz); }
  tube(c, r1, r2, h, x, y, z, rx, ry, rz, n = 16) { return this.add(new THREE.CylinderGeometry(r1, r2, h, n), c, x, y, z, rx, ry, rz); }
  /* capsule between two points */
  limb(c, r, a, b) { const A = new THREE.Vector3(...a), B = new THREE.Vector3(...b), d = B.clone().sub(A), L = d.length(); const e = new THREE.Euler().setFromQuaternion(new THREE.Quaternion().setFromUnitVectors(new THREE.Vector3(0, 1, 0), d.normalize())); const m = A.add(B).multiplyScalar(.5); return this.add(new THREE.CapsuleGeometry(r, L, 5, 12), c, m.x, m.y, m.z, e.x, e.y, e.z); }
  mesh(mat = PAINT, shadow = true) { const m = new THREE.Mesh(mergeGeometries(this.list), mat); m.castShadow = shadow; m.receiveShadow = true; return m; }
}
export const PAINT = new THREE.MeshStandardMaterial({ vertexColors: true, roughness: .72, metalness: 0 });

export function canvasTex(w, h, draw) {
  const c = document.createElement('canvas'); c.width = w; c.height = h; const g = c.getContext('2d'); draw(g, w, h);
  const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace; t.anisotropy = 8; t.g = g; t.redraw = d => { d(g, w, h); t.needsUpdate = true; }; return t;
}
const plane = (w, h, mat, x, y, z, rx = 0, ry = 0) => { const m = new THREE.Mesh(new THREE.PlaneGeometry(w, h), mat); m.position.set(x, y, z); m.rotation.set(rx, ry, 0); m.receiveShadow = true; return m; };

export function room(scene) {
  const X = 4.75, Z0 = -5.35, Z1 = 5.9, H = 3.3, L = Z1 - Z0, ZC = (Z0 + Z1) / 2, k = new Kit();
  /* floor: herringbone parquet */
  const fl = canvasTex(1024, 1024, (g, w) => { g.fillStyle = '#6d4526'; g.fillRect(0, 0, w, w); const a = 128, b = 32; for (let r = -8; r < 40; r++) for (let q = -8; q < 24; q++) for (let s = 0; s < 2; s++) { g.save(); g.translate(q * b * 2 * 2 + (r % 4) * b, r * b); g.rotate(s ? PI / 2 : 0); const l = 25 + Math.random() * 9; g.fillStyle = `hsl(${25 + Math.random() * 5} 46% ${l + 8}%)`; g.fillRect(1, s ? -b * 2 : 1, a - 2, b - 2); g.restore(); } });
  fl.wrapS = fl.wrapT = THREE.RepeatWrapping; fl.repeat.set(4, 4.7); scene.add(plane(X * 2, L, new THREE.MeshStandardMaterial({ map: fl, roughness: .42 }), 0, 0, ZC, -PI / 2));
  /* walls: cream above, green oil paint below */
  const G = '#5f8672', C = '#e6dcc0', T = '#3c5a4b';
  const wall = (w, d, x, z) => { k.box(G, w, 1.35, d, x, .675, z); k.box(C, w, H - 1.35, d, x, (H + 1.35) / 2, z); k.box(T, w + .02, .035, d + .02, x, 1.36, z); k.box('#5a3a22', w + .04, .12, d + .04, x, .06, z); };
  wall(X * 2, .1, 0, Z0 - .05); wall(X * 2, .1, 0, Z1 + .05); wall(.1, L, X + .05, ZC);
  /* window wall with real openings, the sun comes through them */
  const wins = [-3.3, 0.1, 3.5], ww = 2.2, y0 = .95, y1 = 2.85; k.box(G, .2, y0, L, -X - .1, y0 / 2, ZC); k.box(C, .2, H - y1, L, -X - .1, (H + y1) / 2, ZC);
  let z = Z0; [...wins, null].forEach(w => { const e = w == null ? Z1 : w - ww / 2; k.box(C, .2, y1 - y0, e - z, -X - .1, (y0 + y1) / 2, (e + z) / 2); if (w != null) z = w + ww / 2; });
  wins.forEach(w => { k.box('#f4f1e6', .34, .05, ww + .16, -X + .05, y0, w); for (const dz of [-ww / 2, 0, ww / 2]) k.box('#f4f1e6', .07, y1 - y0, .07, -X - .05, (y0 + y1) / 2, w + dz); for (const y of [y0 + .04, 2.25, y1 - .03]) k.box('#f4f1e6', .07, .06, ww, -X - .05, y, w);
    for (let i = 0; i < 9; i++) k.soft('#e9e6da', .1, .6, .13, -X + .1, .48, w - .72 + i * .18, 0, 0, 0, .03); k.tube('#c46a3a', .1, .075, .16, -X + .08, 1.05, w + .6); for (let i = 0; i < 7; i++) k.limb('#3f7d3d', .013, [-X + .08, 1.12, w + .6], [-X + .08 + Math.cos(i) * .12, 1.36 + (i % 3) * .07, w + .6 + Math.sin(i * 2) * .17]); });
  scene.add(plane(X * 2, L, new THREE.MeshStandardMaterial({ color: '#efe9d8', emissive: '#efe9d8', emissiveIntensity: .32, roughness: 1 }), 0, H, ZC, PI / 2));
  /* blackboard, desk for the teacher, door, cupboard, clock */
  k.box('#8a5a33', 4.5, 1.6, .06, -.25, 1.85, Z0 + .03); k.box('#8a5a33', 4.4, .06, .14, -.25, 1.06, Z0 + .1); k.box('#fff', .09, .025, .025, .4, 1.1, Z0 + .11);
  k.soft('#8b572e', 1.5, .06, .7, 3.35, .78, -4.35); k.box('#75471f', .06, .75, .62, 2.68, .38, -4.35); k.box('#75471f', .06, .75, .62, 4.02, .38, -4.35); k.box('#75471f', 1.3, .5, .04, 3.35, .5, -4.05);
  [['#a33327', 0], ['#2c5a86', .05], ['#d8b24a', .1]].forEach(([c, y], i) => k.box(c, .3, .05, .22, 3.75, .835 + y, -4.4, 0, i * .3)); k.ball('#b5271d', .045, 3, .85, -4.25);
  k.tube('#3f7fae', .11, .11, .22, 3.35, 1.02, -4.5); k.ball('#3f7fae', .14, 3.35, 1.16, -4.5);
  k.box('#6d4424', .08, 2.15, 1, X - .02, 1.08, -3.4); k.box('#543218', .1, .7, .7, X - .03, 1.55, -3.4); k.box('#543218', .1, .7, .7, X - .03, .6, -3.4); k.ball('#d9b75b', .035, X - .1, 1.05, -3.8);
  k.box('#94602f', .5, 2.1, 1.7, X - .27, 1.05, 4.6); k.box('#7b4c22', .03, 1.9, .03, X - .53, 1.05, 4.6);
  k.tube('#2a2a2a', .22, .22, .05, 2.9, 2.55, Z0 + .05, PI / 2);
  /* desks and chairs */
  COLS.forEach((x, c) => ROWS.forEach((zr, r) => {
    k.soft('#c18a4f', 1.12, .035, .52, x, .74, zr, 0, 0, 0, .015); for (const sx of [-.5, .5]) { k.box('#4b6a73', .035, .72, .035, x + sx, .36, zr - .2); k.box('#4b6a73', .035, .72, .035, x + sx, .36, zr + .2); k.box('#4b6a73', .035, .035, .42, x + sx, .12, zr); } k.box('#a87440', 1, .26, .02, x, .55, zr - .2);
    const s = zr + .62; k.soft('#b57c42', .42, .03, .4, x, .45, s, 0, 0, 0, .012); k.soft('#b57c42', .42, .2, .025, x, .84, s + .22, .1, 0, 0, .01); for (const sx of [-.18, .18]) { k.box('#4b6a73', .03, .45, .03, x + sx, .22, s - .16); k.box('#4b6a73', .03, .95, .03, x + sx, .47, s + .2); }
    if (!(c === 1 && r === 2)) { k.box('#fbfaf3', .21, .004, .29, x, .76, zr + .02, 0, Math.sin(c * 7 + r) * .15); if ((c + r) % 2) k.tube('#2b4fb0', .006, .006, .14, x + .16, .765, zr, 0, 0, PI / 2); if ((c * 3 + r) % 4 === 0) k.tube('#a7d3e6', .032, .03, .2, x - .4, .85, zr - .08); }
    k.soft(['#7b3340', '#2e4a63', '#54693a', '#6b4a7a'][(c * 5 + r * 3) % 4], .3, .36, .15, x + .52 * (c % 2 ? 1 : -1) * .98, .2, s + .05, 0, 0, .12, .05);
  }));
  scene.add(k.mesh());
  /* lamps */
  const lamp = new THREE.MeshBasicMaterial({ color: '#fffbe9' }); for (const x of [-2, 2]) for (const zz of [-3.2, .2, 3.6]) { const b = new THREE.Mesh(new THREE.BoxGeometry(.22, .05, 1.3), lamp); b.position.set(x, H - .06, zz); scene.add(b); }
  /* outside */
  const sky = canvasTex(1024, 512, (g, w, h) => { const s = g.createLinearGradient(0, 0, 0, h); s.addColorStop(0, '#86bfe8'); s.addColorStop(.62, '#e8f3ef'); g.fillStyle = s; g.fillRect(0, 0, w, h); for (let i = 0; i < 9; i++) { g.fillStyle = ['#c9b79c', '#b9c3c4', '#d2c2ae'][i % 3]; const x = i * 120 - 20, t = 200 + (i * 73 % 90); g.fillRect(x, t, 100, h); g.fillStyle = '#7f95a3'; for (let a = 0; a < 5; a++) for (let b = 0; b < 9; b++) g.fillRect(x + 9 + a * 18, t + 12 + b * 22, 9, 12); } for (let i = 0; i < 60; i++) { g.fillStyle = `hsl(${95 + Math.random() * 30} 38% ${28 + Math.random() * 14}%)`; g.beginPath(); g.arc(Math.random() * w, 420 + Math.random() * 60, 26 + Math.random() * 30, 0, 7); g.fill(); } });
  scene.add(plane(22, 9, new THREE.MeshBasicMaterial({ map: sky, toneMapped: false }), -11, 2.6, .3, 0, PI / 2));
  /* board */
  const boardDraw = (g, w, h) => { g.fillStyle = '#254a3b'; g.fillRect(0, 0, w, h); for (let i = 0; i < 26; i++) { g.fillStyle = `rgb(255 255 255 / ${Math.random() * .035})`; g.save(); g.translate(Math.random() * w, Math.random() * h); g.rotate(Math.random() * .6 - .3); g.fillRect(-150, -20, 300, 46); g.restore(); } g.fillStyle = '#f2f4ec'; g.font = '92px Neucha'; g.fillText('ЭКЗАМЕН', 70, 118); g.font = '56px Neucha'; g.fillStyle = '#ffe58a'; g.fillText('Телефоны убрать!!!', 520, 112); g.fillRect(520, 128, 400, 4); board.line = 0; };
  const board = canvasTex(1400, 480, () => {}); board.reset = () => board.redraw(boardDraw); board.reset();
  board.scribble = () => { const i = board.line++ % 6; if (i === 0 && board.line > 1) { board.reset(); board.line = 1; } board.redraw((g) => { g.fillStyle = 'rgb(242 244 236 / .88)'; g.font = '46px Neucha'; g.fillText(gibberish(3).slice(0, 26), 70 + (i % 2) * 660, 220 + (i >> 1) * 88); }); };
  scene.add(plane(4.3, 1.45, new THREE.MeshStandardMaterial({ map: board, roughness: .9 }), -.25, 1.85, Z0 + .065));
  /* posters and clock */
  const poster = (w, h, x, y, zz, ry, d) => scene.add(plane(w, h, new THREE.MeshStandardMaterial({ map: canvasTex(384, 512, d), roughness: .8 }), x, y, zz, 0, ry));
  poster(.9, 1.2, X - .01, 2.05, -1.4, -PI / 2, (g, w, h) => { g.fillStyle = '#e9d9a8'; g.fillRect(0, 0, w, h); g.fillStyle = '#a82a1e'; g.fillRect(0, 0, w, 96); g.fillStyle = '#fff'; g.font = '700 52px "PT Sans Narrow"'; g.textAlign = 'center'; g.fillText('НЕ СПИСЫВАЙ', w / 2, 66); g.strokeStyle = '#a82a1e'; g.lineWidth = 22; g.beginPath(); g.arc(w / 2, 290, 128, 0, 7); g.moveTo(w / 2 - 88, 202); g.lineTo(w / 2 + 88, 378); g.stroke(); g.fillStyle = '#222'; g.globalCompositeOperation = 'destination-over'; g.globalCompositeOperation = 'source-over'; g.fillRect(w / 2 - 38, 220, 76, 140); g.fillStyle = '#7fb3d8'; g.fillRect(w / 2 - 31, 232, 62, 108); g.fillStyle = '#222'; g.font = '700 36px "PT Sans Narrow"'; g.fillText('Он всё видит', w / 2, 482); });
  poster(1.2, .9, X - .01, 2.05, .6, -PI / 2, (g, w, h) => { g.fillStyle = '#f5f2e4'; g.fillRect(0, 0, w, h); for (let r = 0; r < 7; r++) for (let q = 0; q < 9; q++) if (r > 1 || q < 1 || q > 6) { g.fillStyle = ['#e58f7b', '#8fb8d9', '#a9cc8f', '#e8cf74'][(r + q * 2) % 4]; g.fillRect(16 + q * 40, 70 + r * 58, 36, 53); } g.fillStyle = '#333'; g.font = '700 40px "PT Sans Narrow"'; g.fillText('Таблица чего-то', 60, 50); });
  poster(.75, 1, X - .01, 2.05, 2.3, -PI / 2, (g, w, h) => { g.fillStyle = '#5b3b21'; g.fillRect(0, 0, w, h); g.fillStyle = '#c7b48d'; g.fillRect(26, 26, w - 52, h - 52); g.fillStyle = '#3a332c'; g.fillRect(100, 330, 184, 160); g.fillStyle = '#d9ad86'; g.beginPath(); g.ellipse(192, 220, 74, 96, 0, 0, 7); g.fill(); g.fillStyle = '#5a5148'; g.fillRect(142, 262, 100, 30); g.fillStyle = '#222'; g.fillRect(156, 200, 18, 12); g.fillRect(210, 200, 18, 12); g.fillRect(146, 176, 38, 9); g.fillRect(200, 176, 38, 9); });
  const face = canvasTex(256, 256, () => {}); { const m = new THREE.Mesh(new THREE.CircleGeometry(.2, 40), new THREE.MeshStandardMaterial({ map: face })); m.position.set(2.9, 2.55, Z0 + .08); scene.add(m); }
  let shown = -1; const clock = s => { if ((s | 0) === shown) return; shown = s | 0; face.redraw((g, w) => { g.fillStyle = '#fbf8ec'; g.fillRect(0, 0, w, w); g.translate(128, 128); g.strokeStyle = g.fillStyle = '#222'; for (let i = 0; i < 12; i++) { g.rotate(PI / 6); g.fillRect(-3, -112, 6, 18); } [[s / 43200 + .8, 58, 10], [s / 3600 + .1, 88, 7], [s / 60, 96, 3]].forEach(([a, l, lw]) => { g.save(); g.rotate(a * 2 * PI); g.lineWidth = lw; g.beginPath(); g.moveTo(0, 14); g.lineTo(0, -l); g.stroke(); g.restore(); }); g.setTransform(1, 0, 0, 1, 0, 0); }); };
  /* sun shafts */
  const shaft = new THREE.MeshBasicMaterial({ color: '#ffe9b8', transparent: true, opacity: .045, blending: THREE.AdditiveBlending, depthWrite: false, side: THREE.DoubleSide });
  wins.forEach(w => { for (let i = 0; i < 4; i++) { const g = new THREE.BufferGeometry(), dz = w - ww / 2 + .15 + i * .62; g.setAttribute('position', new THREE.Float32BufferAttribute([-X, y1, dz, -X, y0, dz, -X + 1.9, 0, dz + .55, -X, y1, dz, -X + 1.9, 0, dz + .55, -X + 5.2, 0, dz + 1.5], 3)); scene.add(new THREE.Mesh(g, shaft)); } });
  return { board, clock };
}

const SKIN = ['#f0c3a0', '#e0a57c', '#c98a5e', '#f5d2b8', '#d89a72'], HAIR = ['#2a1a12', '#4b2c18', '#0f0d10', '#8a5a2a', '#b8452a', '#d8b46a'], TOP = ['#b8443a', '#3c6fa8', '#e0a93a', '#4e8a5c', '#7c5aa0', '#d9d4c7', '#2f3b52', '#cf6f9a', '#3f9a9a'];
/* Seated student facing -z. The head is a separate doll-like part, for reasons. */
export function student(i, me) {
  const g = new THREE.Group(), h = n => { const x = Math.sin(i * 91.7 + n * 37.3) * 4371.1; return x - Math.floor(x); }, sk = SKIN[h(1) * 5 | 0], hr = me ? '#3a2216' : HAIR[h(2) * 6 | 0], top = me ? '#d9782d' : TOP[i % 9], pants = ['#2b3550', '#3a3a3e', '#5b4a3a'][h(4) * 3 | 0];
  const b = new Kit(); for (const s of [-1, 1]) { b.limb(pants, .072, [s * .09, .53, .02], [s * .11, .53, -.34]); b.limb(pants, .058, [s * .11, .5, -.36], [s * .11, .12, -.32]); b.soft(h(5) > .5 ? '#eee' : '#2a2a2a', .09, .08, .23, s * .11, .05, -.37, 0, 0, 0, .03); }
  b.add(new THREE.CapsuleGeometry(.155, .3, 6, 16), top, 0, .78, -.03, -.16, 0, 0, 1.12, 1, .8); b.soft(top, .4, .13, .2, 0, 1, -.07, -.1, 0, 0, .06); b.tube(sk, .05, .055, .1, 0, 1.09, -.08);
  b.limb(top, .055, [-.2, .98, -.07], [-.27, .81, -.3]); b.limb(top, .047, [-.27, .81, -.3], [-.13, .8, -.5]); b.ball(sk, .05, -.11, .8, -.54);
  if (me) { b.ball(top, .1, 0, 1.0, .06, 1.6, .9, .7); b.limb('#fff', .008, [-.05, 1.02, -.2], [-.05, .88, -.21]); b.limb('#fff', .008, [.05, 1.02, -.2], [.05, .88, -.21]); }
  const body = b.mesh(); g.add(body);
  const a = new Kit(); a.limb(top, .055, [0, 0, 0], [.07, -.17, -.23]); a.limb(top, .047, [.07, -.17, -.23], [-.07, -.18, -.43]); a.ball(sk, .05, -.09, -.18, -.47); a.tube('#2b4fb0', .006, .006, .15, -.1, -.13, -.49, .5, 0, .3);
  const arm = a.mesh(); arm.position.set(.2, .98, -.07); g.add(arm);
  const f = new Kit(); f.ball(sk, .155, 0, .14, 0, .92, 1.06, .96); for (const s of [-1, 1]) { f.ball('#fff', .034, s * .055, .155, -.127, 1, 1.15, .6); f.ball('#1a1412', .018, s * .053, .15, -.146); f.ball(sk, .032, s * .145, .13, .005, .5, 1, .8); f.box(hr, .055, .011, .012, s * .056, .213, -.139, 0, 0, s * -.12); } f.ball(sk, .021, 0, .117, -.152); f.box('#8c3b34', .05, .011, .012, 0, .062, -.134);
  const st = me ? 1 : h(6) * 6 | 0; f.add(new THREE.SphereGeometry(.166, 22, 12, 0, PI * 2, 0, PI * .47), hr, 0, .15, .014, -.0 + .3, 0, 0, .95, 1.06, .98);
  f.ball(hr, .15, 0, .115, .035, 1.02, 1, .92);
  if (st === 0 || st === 3) { f.ball(hr, .15, 0, .08, .07, 1, 1.35, .62); for (const s of [-1, 1]) f.limb(hr, .032, [s * .14, .16, .02], [s * .13, -.06, .02]); } if (st === 1) for (let j = 0; j < 7; j++) f.ball(hr, .05, -.12 + j * .04, .275 + (j % 2) * .015, -.06 + (j % 3) * .03); if (st === 2) { f.ball(hr, .075, 0, .3, .1); } if (st === 4) { f.tube('#b8443a', .16, .165, .1, 0, .24, .01); f.add(new THREE.SphereGeometry(.16, 18, 8, 0, PI * 2, 0, PI / 2), '#b8443a', 0, .28, .01, 0, 0, 0, 1, .6, 1); f.ball('#fff', .035, 0, .39, .01); } if (st === 5) for (const s of [-1, 1]) f.limb(hr, .034, [s * .15, .17, .07], [s * .19, -.03, .08]);
  const head = f.mesh(); head.position.set(0, 1.12, -.08); g.add(head);
  /* what is left on the neck: a spring */
  const pts = []; for (let j = 0; j <= 90; j++) { const t = j / 90; pts.push(new THREE.Vector3(Math.cos(t * PI * 10) * .034, t * .17, Math.sin(t * PI * 10) * .034)); } const spring = new THREE.Mesh(new THREE.TubeGeometry(new THREE.CatmullRomCurve3(pts), 120, .007, 6), new THREE.MeshStandardMaterial({ color: '#c9ccd1', metalness: .8, roughness: .3 })); spring.position.set(0, 1.13, -.08); spring.visible = false; g.add(spring);
  const phone = new Kit().soft('#15171b', .07, .012, .14, 0, 0, 0, 0, 0, 0, .005).mesh(); phone.add(plane(.062, .125, new THREE.MeshBasicMaterial({ color: '#bfe3ff' }), 0, .0068, 0, -PI / 2)); phone.position.set(.06, .95, -.36); phone.rotation.x = .75; phone.visible = false; g.add(phone);
  return Object.assign(g, { body, arm, head, spring, phone, home: head.position.clone(), alive: true, i });
}

/* The examiner, facing +z. */
export function teacher() {
  const g = new THREE.Group(), suit = '#39404e', sk = '#e3b08c', pants = '#2c313c', j = (p, x, y, z) => { const o = new THREE.Group(); o.position.set(x, y, z); p.add(o); return o; };
  const hips = j(g, 0, .93, 0), legs = [-1, 1].map(s => { const up = j(hips, s * .095, 0, 0); up.add(new Kit().limb(pants, .075, [0, -.02, 0], [0, -.42, 0]).mesh()); const lo = j(up, 0, -.44, 0); lo.add(new Kit().limb(pants, .06, [0, 0, 0], [0, -.38, 0]).soft('#17130f', .1, .08, .28, 0, -.45, .06, 0, 0, 0, .035).mesh()); return { up, lo }; });
  const torso = j(hips, 0, .02, 0), t = new Kit(); t.add(new THREE.CylinderGeometry(.2, .175, .58, 20), suit, 0, .27, 0, 0, 0, 0, 1.08, 1, .7); t.soft(suit, .5, .16, .25, 0, .53, 0, 0, 0, 0, .075); t.add(new THREE.CylinderGeometry(.19, .22, .22, 20), suit, 0, -.06, 0, 0, 0, 0, 1.03, 1, .72);
  t.add(new THREE.BoxGeometry(.13, .34, .03), '#f1efe6', 0, .4, .125, -.06); t.add(new THREE.ConeGeometry(.045, .3, 4), '#a3231b', 0, .38, .15, PI - .06, 0, 0, 1, 1, .4); t.ball('#a3231b', .026, 0, .54, .145); for (const s of [-1, 1]) t.box('#2f3541', .07, .36, .02, s * .085, .4, .142, -.06, 0, s * .2); t.tube(sk, .055, .06, .12, 0, .64, .01); t.ball('#c9a227', .011, 0, .16, .143); t.ball('#c9a227', .011, 0, .08, .14); torso.add(t.mesh());
  const arms = [-1, 1].map(s => { const up = j(torso, s * .27, .53, 0); up.add(new Kit().limb(suit, .06, [0, 0, 0], [0, -.25, 0]).mesh()); const lo = j(up, 0, -.29, 0); lo.add(new Kit().limb(suit, .05, [0, 0, 0], [0, -.2, 0]).tube('#f1efe6', .046, .046, .03, 0, -.25, 0).ball(sk, .052, 0, -.31, 0, .8, 1.2, 1).mesh()); return { up, lo }; });
  const head = j(torso, 0, .69, .01), f = new Kit(), hr = '#77706a'; f.ball(sk, .165, 0, .15, 0, .86, 1.16, .95); f.ball(sk, .09, 0, .04, .05, 1, .8, 1); f.limb(sk, .024, [0, .17, .155], [0, .115, .185]); for (const s of [-1, 1]) { f.ball(sk, .036, s * .142, .14, 0, .5, 1.2, .9); f.ball(hr, .07, s * .118, .17, -.045, .7, 1.2, 1.4); f.ball('#fff', .03, s * .058, .172, .133, 1, 1, .5); f.ball('#201511', .015, s * .056, .17, .15); f.add(new THREE.TorusGeometry(.044, .006, 8, 22), '#15120f', s * .058, .172, .158); f.box('#5b544e', .085, .022, .026, s * .06, .24, .15, 0, 0, s * .32); f.limb('#15120f', .004, [s * .1, .175, .155], [s * .14, .17, .01]); f.limb('#6b645d', .021, [s * .01, .09, .17], [s * .068, .068, .15]); }
  f.ball(hr, .1, 0, .15, -.09, 1.25, 1.1, .8); for (let i = 0; i < 5; i++) f.limb(hr, .006, [-.11, .24 + i * .012, -.05 + i * .025], [.1, .315 - i * .006, -.05 + i * .028]); f.box('#6e2f27', .075, .012, .02, 0, .042, .137); head.add(f.mesh());
  const red = new THREE.MeshBasicMaterial({ color: '#ff2a12' }), eyes = new THREE.Group(); for (const s of [-1, 1]) { const m = new THREE.Mesh(new THREE.SphereGeometry(.026, 12, 10), red); m.position.set(s * .058, .172, .14); eyes.add(m); } eyes.visible = false; head.add(eyes);
  const w = new Kit(); w.tube('#22242a', .016, .016, .72, 0, .035, .5, PI / 2); w.tube('#22242a', .016, .016, .72, 0, .002, .5, PI / 2); for (const y of [.035, .002]) w.tube('#000', .0125, .0125, .004, 0, y, .861, PI / 2); w.soft('#6b3d1c', .045, .05, .17, 0, .0, .38, 0, 0, 0, .015); w.box('#2b2e35', .04, .085, .2, 0, .015, .08); w.soft('#6b3d1c', .042, .1, .3, 0, -.045, -.15, .22, 0, 0, .02); w.add(new THREE.TorusGeometry(.028, .005, 6, 14), '#22242a', 0, -.045, .06, 0, PI / 2); const gun = w.mesh(); gun.visible = false; gun.position.set(.12, .4, .2); torso.add(gun);
  const mt = canvasTex(64, 128, (c) => { c.font = '700 120px "PT Sans Narrow"'; c.textAlign = 'center'; c.lineWidth = 10; c.strokeStyle = '#2a0906'; c.fillStyle = '#ffd23a'; c.strokeText('!', 32, 106); c.fillText('!', 32, 106); }), bang = new THREE.Sprite(new THREE.SpriteMaterial({ map: mt, transparent: true, depthTest: false })); bang.scale.set(.2, .4, 1); bang.position.y = 2.25; bang.visible = false; g.add(bang);
  let ph = 0, amt = 0;
  const pose = (dt, b) => {
    const sp = b.moving, run = b.state === 'run', aim = b.state === 'aim' || b.state === 'after', armed = run || aim || (b.state === 'alarm' && b.t < .45); amt += ((sp > 0 ? 1 : 0) - amt) * (1 - Math.exp(-dt * 10)); ph += dt * (run ? 13 : 5.3 * sp / 1.15);
    g.position.set(b.x, 0, b.z); g.rotation.y = b.yaw; head.rotation.y = Math.max(-1.25, Math.min(1.25, b.head)); torso.rotation.y = b.head * .16; const A = (run ? .95 : .44) * amt, s = Math.sin(ph);
    legs.forEach((l, i) => { const q = i ? s : -s, c = i ? Math.cos(ph) : -Math.cos(ph); l.up.rotation.x = -q * A; l.lo.rotation.x = Math.max(0, c) * A * 1.7 + .03; }); hips.position.y = .93 + Math.abs(Math.cos(ph)) * .028 * amt - (run ? .05 : 0); torso.rotation.x = run ? .2 : .03; torso.rotation.z = Math.sin(ph) * .03 * amt;
    const L = arms[0], R = arms[1], set = (a, x, z, e) => { const k = 1 - Math.exp(-dt * 14); a.up.rotation.x += (x - a.up.rotation.x) * k; a.up.rotation.z += (z - a.up.rotation.z) * k; a.lo.rotation.x += (e - a.lo.rotation.x) * k; };
    if (armed) { set(L, -1.15, .42, -.5); set(R, -.75, .12, -1.05); } else if (b.state === 'board') { set(R, -2.05 + Math.sin(b.clock * 9) * .12, .1 + Math.sin(b.clock * 2.3) * .22, -.35); set(L, .35, -.25, -1.2); } else if (b.state === 'sneeze') { set(R, -1.9, -.35, -1.9); set(L, .1, -.05, -.2); } else { set(L, .62, .38, -.62); set(R, .62, -.38, -.62); }
    if (b.state === 'sneeze') head.rotation.x = b.t > .5 ? -.45 : .5; else head.rotation.x += ((b.state === 'freeze' ? -.1 : .06) - head.rotation.x) * .2; gun.visible = armed; gun.position.z += ((aim ? -.12 : .2) - gun.position.z) * .3; if (aim && b.target) { const s = seat(b.target.c, b.target.r); g.updateMatrixWorld(true); gun.lookAt(s.x, 1.26 + (b.state === 'after' && b.t > 1.9 ? .35 : 0), s.z - .1); } else gun.rotation.y = gun.rotation.z = 0; if (!aim) gun.rotation.x = run ? -.5 + Math.sin(ph) * .12 : -torso.rotation.x; eyes.visible = b.busy;
  };
  return Object.assign(g, { pose, bang, gun, headJoint: head });
}
