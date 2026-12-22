import * as THREE from 'three';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import { Teacher, COLS, ROWS, seat, PLAYER, suspicion, FLASH_FOV } from './brain.js';
import { exam, gibberish } from './questions.js';
import { Sound } from './sound.js';
import { Kit, canvasTex, room, student, teacher } from './world.js';

const $ = id => document.getElementById(id), body = document.body, clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x)), smooth = (a, b, x) => { x = clamp((x - a) / (b - a)); return x * x * (3 - 2 * x); }, damp = (a, b, k, dt) => a + (b - a) * (1 - Math.exp(-k * dt));
const SNAP = 2, TOTAL = 5, ME = seat(PLAYER.c, PLAYER.r), EYE = new THREE.Vector3(ME.x, 1.27, ME.z - .1);
const touchy = matchMedia('(pointer: coarse)').matches || /[?&]touch/.test(location.search); body.classList.toggle('touchy', touchy);

/* ---------- scene ---------- */
let renderer;
try { renderer = new THREE.WebGLRenderer({ canvas: $('gl'), antialias: true, powerPreference: 'high-performance' }); } catch (e) { body.classList.add('fail'); throw e; }
renderer.shadowMap.enabled = true; renderer.shadowMap.type = THREE.PCFSoftShadowMap; renderer.toneMapping = THREE.ACESFilmicToneMapping; renderer.toneMappingExposure = 1.05;
const scene = new THREE.Scene(), camera = new THREE.PerspectiveCamera(70, 1, .03, 40); camera.rotation.order = 'YXZ'; scene.add(camera); scene.background = new THREE.Color('#cfe3ea');
const pm = new THREE.PMREMGenerator(renderer); scene.environment = pm.fromScene(new RoomEnvironment(), .04).texture; scene.environmentIntensity = .38;
scene.add(new THREE.HemisphereLight('#fff6e4', '#8b7355', .95));
const sun = new THREE.DirectionalLight('#ffdca0', 3.6); sun.position.set(-9, 6.2, -2.4); sun.target.position.set(0, .4, .8); sun.castShadow = true; sun.shadow.mapSize.set(1536, 1536); Object.assign(sun.shadow.camera, { left: -7, right: 7, top: 6, bottom: -6, near: 1, far: 22 }); sun.shadow.bias = -.0006; sun.shadow.normalBias = .03; scene.add(sun, sun.target);
const spark = new THREE.PointLight('#eaf4ff', 0, 7, 1.5); scene.add(spark);

await Promise.race([Promise.all(['92px Neucha', '40px "PT Serif"', '700 40px "PT Sans Narrow"'].map(f => document.fonts.load(f, 'Экзамен abc'))), new Promise(r => setTimeout(r, 2500))]).catch(() => {});
const { board, clock } = room(scene);
const kids = []; ROWS.forEach((_, r) => COLS.forEach((_, c) => { const me = c === PLAYER.c && r === PLAYER.r, s = student(r * 4 + c, me), p = seat(c, r); s.position.set(p.x, 0, p.z); s.seat = { c, r }; s.me = me; scene.add(s); kids.push(s); }));
const me = kids.find(k => k.me), prof = teacher(); scene.add(prof);

/* exam sheet on my desk */
const PW = .36, PH = .4725, sheet = canvasTex(1024, 1344, () => {});
const paper = new THREE.Mesh(new THREE.PlaneGeometry(PW, PH), new THREE.MeshStandardMaterial({ map: sheet, roughness: .9 })); paper.rotation.set(-Math.PI / 2, 0, .04); paper.position.set(ME.x - .02, .7615, ME.z - .6); paper.receiveShadow = true; scene.add(paper);
const pen = new Kit().tube('#2b4fb0', .0055, .0055, .13, 0, .065, 0).add(new THREE.ConeGeometry(.0055, .02, 10), '#222', 0, -.01, 0, Math.PI).mesh(); scene.add(pen);
const OPT = [720, 890, 1060];

/* phone in my hand */
const rig = new THREE.Group(), screen = canvasTex(360, 720, () => {}); camera.add(rig);
{ const k = new Kit(), sk = '#e7b48e'; k.soft('#17181c', .082, .166, .011, 0, 0, 0, 0, 0, 0, .009); k.soft('#24262c', .03, .034, .006, -.02, .057, -.007, 0, 0, 0, .006); k.soft(sk, .075, .1, .034, .012, -.055, -.03, .1, 0, 0, .017); k.limb(sk, .0115, [.05, -.075, -.018], [.043, -.012, .009]); for (let i = 0; i < 4; i++) k.limb(sk, .0098, [-.03, -.012 - i * .022, -.026], [-.046, -.014 - i * .022, .004]); k.limb('#d9782d', .036, [.03, -.13, -.03], [.11, -.36, .07]); k.limb(sk, .027, [.018, -.09, -.03], [.035, -.15, -.02]);
  const m = k.mesh(undefined, false); rig.add(m); const s = new THREE.Mesh(new THREE.PlaneGeometry(.074, .154), new THREE.MeshBasicMaterial({ map: screen, toneMapped: false })); s.position.z = .0062; rig.add(s); rig.visible = false; }

/* ---------- state ---------- */
const G = window.game = { phase: 'load' };
let brain, Q, at, wrong, marks, hold, holding, blocked, k, known, sus, npcSus, cheat, cheatIn, busyT, time, photos, dead, loose = [], yaw = 0, pitch = -.5, vy = 0, vp = -.5, shake = 0, flash = 0, lockWarn, chalkT = 0, lineT = 0, heartT = 0, lastDraw = 0, deathT = 0, why = '', writeT = 0, penAt = null;
const setPhase = p => { G.phase = body.dataset.phase = p; };
const pos = () => ({ x: brain.x, y: 1.2, z: brain.z });
let sayT; const say = (t, sec = 2.6) => { $('say').textContent = t; $('say').classList.add('on'); clearTimeout(sayT); sayT = setTimeout(() => $('say').classList.remove('on'), sec * 1000); };

function onBrain(e, v) {
  const p = brain && pos();
  if (e === 'step') Sound.step({ x: p.x, y: .1, z: p.z }, v > 3);
  else if (e === 'freeze') Sound.freeze(p); else if (e === 'snap') Sound.snap(p); else if (e === 'sneeze') Sound.sneeze(p);
  else if (e === 'alarm') { Sound.yell(p); } else if (e === 'aim') Sound.pump(p);
  else if (e === 'shot') shoot(v); else if (e === 'calm') { if (G.phase === 'play') say('Экзамен продолжается'); }
}
function reset() {
  brain = new Teacher(onBrain); Q = exam(); at = 0; wrong = 0; marks = []; hold = 0; holding = false; blocked = false; k = 0; known = -1; sus = 0; npcSus = 0; cheat = null; cheatIn = 16; busyT = 0; time = 0; photos = 0; dead = 0; loose = []; shake = 0; deathT = 0; penAt = null;
  kids.forEach(s => { s.add(s.head); s.head.position.copy(s.home); s.head.rotation.set(0, 0, 0); s.head.visible = true; s.spring.visible = false; s.alive = true; s.phone.visible = false; s.body.rotation.x = 0; s.arm.rotation.set(0, 0, 0); s.visible = !s.me; });
  board.reset(); body.classList.remove('grey', 'pass'); drawSheet(); hud();
}
function hud() {
  $('marks').replaceChildren(...Q.map((_, i) => { const li = document.createElement('li'); li.textContent = marks[i] == null ? i + 1 : marks[i] ? '✓' : '✗'; li.className = marks[i] == null ? (i === at ? 'now' : '') : marks[i] ? 'ok' : 'bad'; return li; }));
  $('errors').textContent = wrong ? `Ошибок: ${wrong} из 3` : '';
}
function drawSheet(sel = -1) {
  const q = Q[Math.min(at, 9)];
  sheet.redraw((g, w, h) => {
    g.fillStyle = '#fbf9f0'; g.fillRect(0, 0, w, h); g.strokeStyle = '#c9d8e6'; g.lineWidth = 2; for (let y = 210; y < h; y += 56) { g.beginPath(); g.moveTo(0, y); g.lineTo(w, y); g.stroke(); } g.strokeStyle = '#df9d96'; g.beginPath(); g.moveTo(84, 0); g.lineTo(84, h); g.stroke();
    g.fillStyle = '#20408c'; g.font = '700 58px "PT Sans Narrow"'; g.fillText(`Вопрос ${at + 1} из 10`, 116, 108); g.fillStyle = '#c3271b'; g.font = '46px Neucha'; g.textAlign = 'right'; g.fillText(wrong ? '✗ '.repeat(wrong) : '', w - 50, 106); g.textAlign = 'left';
    let fs = 88, lines; do { g.font = `700 ${fs}px "PT Serif", serif`; lines = []; let l = ''; q.q.split(' ').forEach(t => { const n = l ? l + ' ' + t : t; if (g.measureText(n).width > w - 170 && l) { lines.push(l); l = t; } else l = n; }); lines.push(l); fs -= 6; } while ((lines.length > 4 || lines.some(l => g.measureText(l).width > w - 160)) && fs > 34);
    g.fillStyle = '#16181d'; lines.forEach((l, i) => g.fillText(l, 116, 262 + i * (fs + 6) * 1.18));
    q.a.forEach((a, i) => { const y = OPT[i]; g.fillStyle = 'rgb(32 64 140 / .07)'; g.fillRect(104, y - 78, w - 150, 134); g.strokeStyle = '#20408c'; g.lineWidth = 6; g.strokeRect(126, y - 52, 82, 82); g.font = '700 60px "PT Sans Narrow"'; g.fillStyle = '#20408c'; g.textAlign = 'center'; g.fillText(i + 1, 167, y + 10); g.textAlign = 'left'; g.font = `700 ${Math.min(76, 1100 / Math.max(a.length, 1) * 1.05)}px "PT Serif", serif`; g.fillStyle = '#16181d'; g.fillText(a, 244, y + 14);
      if (i === sel) { g.strokeStyle = sel === q.ok ? '#1c6b3a' : '#c3271b'; g.lineWidth = 13; g.lineCap = 'round'; g.beginPath(); if (sel === q.ok) { g.moveTo(134, y - 12); g.lineTo(162, y + 22); g.lineTo(232, y - 78); } else { g.moveTo(130, y - 50); g.lineTo(206, y + 28); g.moveTo(206, y - 50); g.lineTo(130, y + 28); } g.stroke(); } });
    g.fillStyle = '#8791a3'; g.font = '38px Neucha'; g.fillText(gibberish(3).slice(0, 34), 116, 1270);
  });
}
function drawPhone(now) {
  if (now - lastDraw < .07) return; lastDraw = now; const t = hold, done = known >= 0, left = Math.max(1, Math.ceil(TOTAL - t));
  screen.redraw((g, w, h) => {
    g.fillStyle = '#0c1016'; g.fillRect(0, 0, w, h);
    if (!done) {
      const j = t < SNAP ? 1 : 0; g.save(); g.beginPath(); g.rect(0, 70, w, 470); g.clip(); g.translate(w / 2 + Math.sin(now * 7) * 5 * j, 300 + Math.cos(now * 5) * 5 * j); g.rotate(-.05); g.drawImage(sheet.image, -210, -275, 420, 551); g.restore();
      if (t >= SNAP) { g.fillStyle = 'rgb(8 14 24 / .62)'; g.fillRect(0, 70, w, 470); }
      g.lineWidth = 20; g.strokeStyle = 'rgb(255 255 255 / .28)'; g.fillStyle = 'rgb(10 14 22 / .72)'; g.beginPath(); g.arc(w / 2, 300, 118, 0, 7); g.fill(); g.stroke(); g.strokeStyle = t < SNAP ? '#ffd23a' : '#58d68d'; g.beginPath(); g.arc(w / 2, 300, 118, -Math.PI / 2, -Math.PI / 2 + Math.PI * 2 * clamp(t / TOTAL)); g.stroke();
      g.textAlign = 'center'; g.fillStyle = '#fff'; g.font = '700 190px "PT Sans Narrow"'; g.lineWidth = 12; g.strokeStyle = 'rgb(0 0 0 / .55)'; g.strokeText(left, w / 2, 366); g.fillText(left, w / 2, 366); g.font = '700 50px "PT Sans Narrow"'; g.fillText(t < SNAP ? 'Снимаю' : 'Ищу ответ', w / 2, 630);
    } else { g.fillStyle = '#14713c'; g.fillRect(0, 0, w, h); g.textAlign = 'center'; g.fillStyle = '#fff'; g.font = '700 54px "PT Sans Narrow"'; g.fillText('Ответ', w / 2, 130); g.font = '700 330px "PT Sans Narrow"'; g.fillText(known + 1, w / 2, 430); const a = Q[at].a[known]; let f = 66; do g.font = `700 ${f}px "PT Sans Narrow"`; while (g.measureText(a).width > w - 30 && (f -= 3) > 20); g.fillText(a, w / 2, 560); }
    g.textAlign = 'left'; g.fillStyle = '#fff'; g.font = '30px "PT Sans Narrow"'; g.fillText('9:41', 24, 44); g.fillText('1%', w - 58, 44);
  });
}

/* ---------- actions ---------- */
function press(v) {
  if (G.phase !== 'play') { holding = false; return; }
  if (v && !holding && !blocked) { holding = true; hold = 0; known = -1; Sound.cloth(); }
  if (!v) { if (holding) Sound.cloth(); holding = blocked = false; hold = 0; known = -1; }
}
function answer(i) {
  if (G.phase !== 'play' || busyT > 0 || at > 9 || !(i >= 0 && i < 3)) return;
  const ok = i === Q[at].ok; marks[at] = ok; if (!ok) wrong++; drawSheet(i); penAt = i; busyT = 1; Sound.write(); setTimeout(() => ok ? Sound.right() : Sound.wrong(), 420); hud();
  if (holding) { holding = false; blocked = true; hold = 0; known = -1; }
}
function next() {
  at++; if (wrong >= 3) return caught('Три ошибки. Он умеет считать до трёх.'); if (at >= 10) return finish(); brain.level = Math.floor(at / 3); drawSheet(); hud(); if (at % 3 === 0) say(['', 'Препод что-то заподозрил', 'Он ходит быстрее', 'Последний вопрос. Он очень нервный'][at / 3]);
}
function caught(text) { why = text; setPhase('chase'); holding = false; hold = 0; known = -1; if (cheat) { cheat.s.phone.visible = false; cheat = null; } brain.chase(PLAYER); say('Телефон?!', 1.6); if (text.startsWith('Три')) say('ТРИ ОШИБКИ?!', 1.6); }
function pop(s) {
  s.alive = false; s.phone.visible = false; s.spring.visible = true; scene.attach(s.head); const dx = s.position.x - brain.x, dz = s.position.z - brain.z, l = Math.hypot(dx, dz) || 1;
  loose.push({ m: s.head, v: new THREE.Vector3(dx / l * 2.3, 4.1, dz / l * 2 - .9), w: new THREE.Vector3(-7, 3, dx / l * -8), s, rest: 0 }); s.body.rotation.x = .1; Sound.boing();
}
function shoot(target) {
  Sound.bang(pos()); flash = .85; spark.position.set(brain.x + Math.sin(brain.yaw), 1.5, brain.z + Math.cos(brain.yaw)); spark.intensity = 30; shake = .5; const s = kids.find(q => q.seat.c === target.c && q.seat.r === target.r);
  if (!s.me) { pop(s); dead++; say('Минус один'); return; }
  setPhase('dead'); s.visible = true; pop(s); deathT = 0; rig.visible = false; const side = brain.x > ME.x ? -1 : 1; G.cam = new THREE.Vector3(ME.x + side * 1.25, 1.72, ME.z - 1.75); G.look = new THREE.Vector3(ME.x, 1.05, ME.z); setTimeout(() => body.classList.add('grey'), 700);
}
function results(pass) {
  $('stamp').textContent = pass ? 'Сдал' : 'Не сдал'; body.classList.toggle('pass', pass); $('why').textContent = why; const m = time / 60 | 0, right = marks.filter(Boolean).length;
  $('stats').replaceChildren(...[['Правильных ответов', `${right} из 10`], ['Снимков', photos], ['Потеряно однокурсников', dead], ['Время', `${m}:${String(time % 60 | 0).padStart(2, '0')}`]].map(([a, b]) => { const d = document.createElement('div'), t = document.createElement('dt'), e = document.createElement('dd'); t.textContent = a; e.textContent = b; d.append(t, e); return d; }));
  setPhase('end'); if (document.pointerLockElement) document.exitPointerLock(); $('again').textContent = pass ? 'Сдать ещё раз' : 'Пересдать'; $('again').focus();
}
function finish() { why = ['Оценка: 5. Препод тобой гордится и ничего не понял.', 'Оценка: 4. Списано почти без ошибок.', 'Оценка: 3. Сдал, и ладно.'][wrong]; Sound.win(); holding = false; results(true); }

function npc(dt) {
  if (!cheat && !brain.busy && (cheatIn -= dt) < 0) { const a = kids.filter(s => s.alive && !s.me); cheatIn = 13 + Math.random() * 18; if (a.length > 4) cheat = { s: a[Math.random() * a.length | 0], t: 0, snap: false }; npcSus = 0; }
  if (!cheat) return; const c = cheat, s = c.s; c.t += dt; s.phone.visible = c.t > .25 && c.t < 5.2; const p = { x: s.position.x, z: s.position.z }; npcSus = suspicion(brain, p, dt * .8, npcSus, c.t > .4);
  if (!c.snap && c.t > 2) { c.snap = true; spark.position.set(p.x, 1.1, p.z - .4); spark.intensity = 9; Sound.shutter({ x: p.x, y: 1, z: p.z }, 1.6); if (!brain.busy && brain.look(p.x, p.z).a < FLASH_FOV) npcSus = 1; }
  if (npcSus >= 1 && !brain.busy) { cheat = null; brain.chase(s.seat); say('Спалился! Но не ты', 1.8); return; } if (c.t > 5.4) cheat = null;
}
function heads(dt) {
  for (const h of loose) {
    if (h.rest > .6) continue; h.v.y -= 9.8 * dt; const p = h.m.position, o = p.clone(); p.addScaledVector(h.v, dt); h.m.rotation.x += h.w.x * dt; h.m.rotation.y += h.w.y * dt; h.m.rotation.z += h.w.z * dt;
    let fl = .16; for (const x of COLS) for (const z of ROWS) if (Math.abs(p.x - x) < .6 && Math.abs(p.z - z) < .32 && o.y > .8) fl = .92;
    if (p.y < fl && h.v.y < 0) { p.y = fl; const v = -h.v.y; if (v > .7) Sound.bonk(p, clamp(v / 4)); h.v.y = v * .62; h.v.x *= .82; h.v.z *= .82; h.w.multiplyScalar(.8); if (v < .7) { h.v.y = 0; h.rest += dt * 6; h.v.multiplyScalar(.9); h.w.multiplyScalar(.7); } } if (Math.abs(p.x) > 4.5) { p.x = Math.sign(p.x) * 4.5; h.v.x *= -.6; } if (p.z > 5.6 || p.z < -5) { p.z = clamp(p.z, -5, 5.6); h.v.z *= -.6; }
  }
}

/* ---------- frame ---------- */
const tmp = new THREE.Vector3(), fwd = new THREE.Vector3();
function update(dt) {
  time += G.phase === 'play' ? dt : 0; const T = performance.now() / 1000; clock(Date.now() / 1000 % 43200);
  if (deathT) { brain.t = Math.min(brain.t, 1.5); brain.moving = 0; } else brain.update(dt); prof.pose(dt, brain); if (G.phase !== 'load' && G.phase !== 'menu') heads(dt);
  if (brain.state === 'board') { if ((chalkT -= dt) < 0) { chalkT = .12 + Math.random() * .22; Sound.chalk({ x: brain.x, y: 1.8, z: -5.2 }); } if ((lineT -= dt) < 0) { lineT = 2.4; board.scribble(); } }
  kids.forEach(s => { if (!s.alive) { s.spring.rotation.z = Math.sin(T * 11) * .12; return; } const w = T * (5 + s.i % 3) + s.i * 9, c = cheat && cheat.s === s; s.arm.rotation.x = c ? damp(s.arm.rotation.x, .5, 8, dt) : Math.sin(w) * .035; s.arm.rotation.y = Math.sin(w * .6) * .06; let hy = Math.sin(T * .4 + s.i * 2.1) ** 5 * .5, hx = -.22 + Math.sin(T * .7 + s.i) * .06; if (brain.busy) { hy = clamp(-Math.atan2(brain.x - s.position.x, -(brain.z - s.position.z)), -1.3, 1.3); hx = 0; } s.head.rotation.y = damp(s.head.rotation.y, hy, 7, dt); s.head.rotation.x = damp(s.head.rotation.x, hx, 7, dt); });

  if (G.phase === 'play') {
    npc(dt); if (busyT > 0 && (busyT -= dt) <= 0) { penAt = null; next(); }
    if (holding) {
      const was = hold; hold += dt; if (Math.floor(was) !== Math.floor(hold) && hold < TOTAL) Sound.tick(hold | 0);
      if (was < SNAP && hold >= SNAP) { photos++; Sound.shutter(null, 1.3); flash = .9; spark.position.set(ME.x + .1, 1.1, ME.z - .5); spark.intensity = 16; if (!brain.busy && brain.look(ME.x, ME.z).a < FLASH_FOV) sus = 1; }
      if (was < TOTAL && hold >= TOTAL) { known = Q[at].ok; Sound.found(); }
    }
    sus = Math.max(sus >= 1 ? 1 : 0, suspicion(brain, ME, dt, sus, k > .45)); if (sus > .25 && (heartT -= dt) < 0) { heartT = .42; Sound.heart(); }
    if (sus >= 1 && !brain.busy && G.phase === 'play') caught(hold >= SNAP && hold < SNAP + .1 ? 'Вспышка ударила ему прямо в глаза.' : 'Он увидел телефон.');
    const p = Math.round(clamp(hold / TOTAL) * 100) / 100; $('snap').style.setProperty('--p', p); $('snap').classList.toggle('held', holding); const st = !holding ? 'Сфоткать' : known >= 0 ? known + 1 + '!' : Math.max(1, Math.ceil(TOTAL - hold)); if ($('snapText').textContent !== String(st)) $('snapText').textContent = st;
  }
  body.style.setProperty('--sus', G.phase === 'play' ? sus.toFixed(2) : G.phase === 'chase' ? .8 : 0);
  prof.bang.visible = !deathT && G.phase !== 'menu' && (sus > .05 || npcSus > .05 || brain.state === 'alarm'); prof.bang.material.opacity = brain.busy ? 1 : clamp(Math.max(sus, npcSus) * 1.4); prof.bang.material.color.set(brain.busy || sus > .6 ? '#ff5533' : '#ffffff');

  /* phone rises out of the pocket, dives back much faster */
  k = holding ? Math.min(1, k + dt / .62) : Math.max(0, k - dt / .2); const e = smooth(0, 1, k); rig.visible = k > 0 && G.phase !== 'dead' && G.phase !== 'end'; const tall = camera.aspect < 1;
  if (rig.visible) { drawPhone(T); const w = Math.sin(T * 2.1) * .002, kick = hold > SNAP ? Math.exp(-(hold - SNAP) * 9) * .012 : 0; rig.position.set((tall ? .035 : .1) + (1 - e) * .2, (tall ? -.03 : -.045) + w - (1 - e) * .5 + Math.sin(e * Math.PI) * .03, -.34 + kick + (1 - e) * .12); rig.rotation.set(-.08 - (1 - e) * 1.1, tall ? 0 : -.16, .04 + (1 - e) * .8); }

  /* cameras; at the end the view slides left so the report card does not cover the body */
  const slide = G.phase === 'end' && deathT && camera.aspect > 1.25 ? .17 : 0; if (Math.abs((G.slide || 0) - slide) > .001) { G.slide = damp(G.slide || 0, slide, 5, dt); if (G.slide < .002) { G.slide = 0; camera.clearViewOffset(); } else camera.setViewOffset(innerWidth, innerHeight, innerWidth * G.slide, 0, innerWidth, innerHeight); }
  spark.intensity *= Math.exp(-dt * 14); flash *= Math.exp(-dt * 6.5); $('flash').style.opacity = flash < .01 ? 0 : flash; shake *= Math.exp(-dt * 4);
  if (G.phase === 'menu' || G.phase === 'load') { const a = T * .06; camera.position.set(2.9 + Math.sin(a) * .7, 2.35, 5.2); camera.lookAt(tall ? 0 : -2.2, 1, -1.4); }
  else if (G.phase === 'dead' || (G.phase === 'end' && deathT)) {
    deathT += dt; const h = loose.find(l => l.s === me); camera.position.lerp(tmp.copy(G.cam).add(fwd.set(0, Math.min(deathT, 5) * .05, -Math.min(deathT, 5) * .06)), deathT < dt * 1.5 ? 1 : .1); tmp.set(ME.x, 1.02, ME.z).lerp(h.m.position, .5 * smooth(0, .4, deathT) * (1 - .75 * smooth(1.6, 3.2, deathT))); G.look.lerp(tmp, 1 - Math.exp(-dt * 7)); camera.lookAt(G.look); if (G.phase === 'dead' && deathT > 3.4) results(false);
  } else {
    if (G.phase === 'chase') { const ty = Math.atan2(-(brain.x - EYE.x), -(brain.z - EYE.z)); let d = ty - yaw; d -= Math.PI * 2 * Math.round(d / Math.PI / 2); yaw += d * (1 - Math.exp(-dt * 7)); const L = Math.hypot(brain.x - EYE.x, brain.z - EYE.z); pitch = damp(pitch, Math.atan2(.42, L), 7, dt); shake = Math.max(shake, brain.state === 'run' ? .12 : .04); }
    /* while filming, the gaze sinks to the sheet; looking around still works, just lower */
    const dip = G.phase === 'play' ? e : 0, py = pitch * (1 - dip * .72) - .66 * dip; vy = damp(vy, yaw, 24, dt); vp = damp(vp, py, 14, dt);
    camera.position.set(EYE.x - Math.sin(vy) * .06, EYE.y + Math.sin(T * 1.3) * .004 - dip * .04, EYE.z + (1 - Math.cos(vy)) * .07); camera.rotation.set(vp + (Math.random() - .5) * shake * .12, vy + (Math.random() - .5) * shake * .12, Math.sin(vy) * -.03);
  }
  if (penAt != null) { writeT += dt * 24; const v = OPT[penAt] / 1344; pen.position.set(ME.x - .145 + Math.sin(writeT) * .012, .765, paper.position.z - PH / 2 + v * PH + Math.cos(writeT * 1.3) * .01); pen.rotation.set(.5, 0, -.5); } else { pen.position.set(ME.x + .23, .768, ME.z - .6); pen.rotation.set(Math.PI / 2, 0, .3); }
  camera.getWorldDirection(fwd); Sound.ear(camera.position, fwd);
}
let ratio = Math.min(devicePixelRatio || 1, 1.5), acc = 0, n = 0, tune = true, tried = null;
function size() { const w = innerWidth, h = innerHeight; renderer.setPixelRatio(ratio); renderer.setSize(w, h, false); camera.aspect = w / h; camera.fov = w < h ? 82 : 68; camera.updateProjectionMatrix(); }
addEventListener('resize', size); document.addEventListener('visibilitychange', () => { tune = true; tried = null; acc = n = 0; }); size();
let last = performance.now(), paused = false;
function loop(now) {
  requestAnimationFrame(loop); const ms = now - last; last = now; if (paused || document.hidden || G.manual) return; update(Math.min(ms, 50) / 1000); renderer.render(scene, camera);
  if (ms < 200) { acc += ms; if (++n === 50) { const a = acc / n; acc = n = 0; 
    /* lower the resolution only while it really helps: a throttled tab is slow at any size */
    if (tried && a > tried.a * .93) { ratio = tried.r; tried = null; tune = false; size(); }
    else if (tune && a > 21 && ratio > .6) { tried = { a, r: ratio }; ratio = Math.max(.6, ratio * .8); size(); } else tried = null;
   } }
}

/* ---------- input ---------- */
const look = (dx, dy) => { yaw = clamp(yaw - dx, -2.95, 2.95); pitch = clamp(pitch - dy, -1.15, .75); };
const setPaused = v => { paused = v; body.classList.toggle('paused', v); Sound.mute(v); if (v) press(false); };
let free = false;
async function lock() { if (touchy) return; free = false; try { await $('gl').requestPointerLock(); } catch { free = true; } }
document.addEventListener('pointerlockerror', () => { free = true; });
document.addEventListener('pointerlockchange', () => { if (!document.pointerLockElement && !free && !touchy && (G.phase === 'play')) setPaused(true); });
addEventListener('mousemove', e => { if (touchy || paused || G.phase !== 'play') return; if (document.pointerLockElement) look(e.movementX * .0023, e.movementY * .0023); else if (free) { yaw = -(e.clientX / innerWidth * 2 - 1) * 2.9; pitch = -(e.clientY / innerHeight * 2 - 1) * 1.1 - .1; } });
const ray = new THREE.Raycaster(), ndc = new THREE.Vector2();
function tapPaper(x, y) { ndc.set(x, y); ray.setFromCamera(ndc, camera); const h = ray.intersectObject(paper)[0]; if (!h) return false; const v = (1 - h.uv.y) * 1344, i = OPT.findIndex(o => v > o - 80 && v < o + 60); if (i >= 0) answer(i); return i >= 0; }
$('gl').addEventListener('mousedown', e => { if (touchy || G.phase !== 'play') return; if (free) tapPaper(e.clientX / innerWidth * 2 - 1, 1 - e.clientY / innerHeight * 2); else if (document.pointerLockElement) tapPaper(0, 0); });
addEventListener('keydown', e => { if (e.code === 'Space' && (G.phase === 'play' || G.phase === 'chase')) { e.preventDefault(); if (!e.repeat) press(true); } const d = /^(?:Digit|Numpad)([123])$/.exec(e.code); if (d && !e.repeat && !paused) answer(d[1] - 1); });
addEventListener('keyup', e => { if (e.code === 'Space') { if (G.phase === 'play') e.preventDefault(); press(false); } });
addEventListener('blur', () => { if (G.phase === 'play') setPaused(true); }); document.addEventListener('visibilitychange', () => { if (document.hidden && G.phase === 'play') setPaused(true); });
let drag = null; $('gl').addEventListener('pointerdown', e => { if (e.pointerType === 'mouse') return; drag = { id: e.pointerId, x: e.clientX, y: e.clientY, m: 0 }; });
addEventListener('pointermove', e => { if (!drag || e.pointerId !== drag.id || G.phase !== 'play') return; const s = 3.4 / Math.min(innerWidth, 700); look((e.clientX - drag.x) * -s, (e.clientY - drag.y) * -s); drag.m += Math.abs(e.clientX - drag.x) + Math.abs(e.clientY - drag.y); drag.x = e.clientX; drag.y = e.clientY; });
const lift = e => { if (drag && e.pointerId === drag.id) { if (drag.m < 9 && e.type === 'pointerup') tapPaper(e.clientX / innerWidth * 2 - 1, 1 - e.clientY / innerHeight * 2); drag = null; } }; addEventListener('pointerup', lift); addEventListener('pointercancel', lift);
const sn = $('snap'); sn.addEventListener('pointerdown', e => { e.preventDefault(); try { sn.setPointerCapture(e.pointerId); } catch {} press(true); }); for (const t of ['pointerup', 'pointercancel', 'lostpointercapture']) sn.addEventListener(t, () => press(false)); addEventListener('contextmenu', e => e.preventDefault());
document.querySelectorAll('[data-a]').forEach(b => b.addEventListener('pointerdown', () => answer(+b.dataset.a)));
function begin() { Sound.init(); Sound.mute(false); reset(); yaw = vy = 0; pitch = vp = -.72; setPhase('play'); document.activeElement?.blur(); lock(); say(touchy ? 'Экзамен начался. Осмотрись' : 'Экзамен начался. Осмотрись мышкой', 3.2); }
$('start').onclick = begin; $('again').onclick = begin; $('resume').onclick = () => { setPaused(false); last = performance.now(); lock(); };

reset(); setPhase('menu'); $('start').disabled = false; $('start').textContent = 'Начать экзамен'; requestAnimationFrame(loop);
Object.defineProperties(G, Object.getOwnPropertyDescriptors({ update, run(sec) { for (let i = 0; i < sec * 30; i++) update(1 / 30); renderer.render(scene, camera); }, render: () => renderer.render(scene, camera), press, answer, get brain() { return brain; }, get q() { return Q[at]; }, get at() { return at; }, get k() { return k; }, get sus() { return sus; }, get known() { return known; }, get hold() { return hold; }, get ratio() { return ratio; }, view(y, p) { yaw = y; pitch = p; }, kids, begin, set free(v) { free = v; }, set paused(v) { setPaused(v); }, cheat(s) { cheat = { s, t: 0, snap: false }; npcSus = 0; }, info: renderer.info, renderer, scene, setRatio(r) { ratio = r; size(); } }));
