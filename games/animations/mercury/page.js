(function () {
  const { clamp, smooth, mix, reduced } = GLX;
  const canvas = document.getElementById('gl'), fx = GLX.create(canvas);
  if (!fx) return GLX.fail();
  const scene = Mercury.make(fx), $ = id => document.getElementById(id);
  const q = GLX.quality({ start: 0.85, min: 0.45, max: 1 });
  const ENV = {
    studio: [[1, 0, 0, 0], [.69, .67, .62]], sunset: [[0, 1, 0, 0], [.7, .37, .2]],
    aurora: [[0, 0, 1, 0], [.007, .022, .025]], camera: [[0, 0, 0, 1], [.54, .58, .61]],
  };
  let env = 'studio', modes = [1, 0, 0, 0], ground = ENV.studio[1].slice();
  let W, H, lam = 30, title, tbox, trect, time = 0, melt = 0, spilled = false, puddle = 0, temp = 20, frost = 0, poke = null, vol = 0;

  /* ---------- buttons made of metal ---------- */
  class Blob {
    constructor(el) { this.el = el; this.menu = !!el.closest('.menu'); this.s = 1; this.vs = 0; this.ox = this.oy = this.vx = this.vy = 0; this.t = 0; this.vt = 0; this.hover = this.down = false;
      el.addEventListener('pointerenter', () => { this.hover = true; if (frost < .5) this.vs += .9; });
      el.addEventListener('pointerleave', () => { this.hover = this.down = false; });
      el.addEventListener('pointerdown', () => { this.down = true; poke = [this.x, this.y, -1.5, this.hh || 24]; Sound.plop(1.2, .4); });
      el.addEventListener('pointerup', () => { this.down = false; this.vs += 2; }); }
    measure() { this.el.style.transform = ''; const r = this.el.getBoundingClientRect(); this.cx = r.x + r.width / 2; this.cy = r.y + r.height / 2; this.w = r.width / 2; this.h = r.height / 2; }
    step(dt, i) {
      const fr = 1 - frost, goal = this.down ? .9 : this.hover ? 1.09 : 1;
      this.vs += ((goal - this.s) * 260 - this.vs * 13) * dt; this.s += this.vs * dt * (.15 + .85 * fr);
      let gx = 0, gy = 0;
      if (this.hover && fr > .2) { gx = (ptr.x - this.cx) * .16; gy = (ptr.y - this.cy) * .22; }
      this.vx += ((gx - this.ox) * 190 - this.vx * 12) * dt; this.vy += ((gy - this.oy) * 190 - this.vy * 12) * dt;
      this.ox += this.vx * dt; this.oy += this.vy * dt;
      let x = this.cx + this.ox, y = this.cy + this.oy, sx = this.s, sy = 2 - this.s > 1 ? this.s : 1 + (this.s - 1) * 1.3;
      const st = clamp(Math.hypot(this.vx, this.vy) / 1500, 0, .2); sx += st; sy -= st;
      if (this.menu) {
        /* pours out of the menu button, items further down leave later */
        const goalT = clamp(menuT * 1.9 - i * .32); this.vt += ((goalT - this.t) * 120 - this.vt * 14) * dt; this.t += this.vt * dt;
        const m = blobs[0], t = this.t; x = mix(m.cx, x, clamp(t * 1.3 - .3, -.1, 1.2)); y = mix(m.cy, y, t); sx *= mix(.25, 1, clamp(t * 1.5 - .5, 0, 1.15)); sy *= mix(.55, 1, clamp(t, 0, 1.1));
        this.live = t > .02;
      } else this.live = true;
      this.x = x; this.y = y; this.hw = this.w * sx; this.hh = this.h * sy; this.r = this.hh; this.k = this.menu ? 30 : 26;
      if (!this.menu || menuOpen) this.el.style.transform = `translate(${this.ox}px,${this.oy}px)`;
    }
  }
  const blobs = [...document.querySelectorAll('.blob')].map(e => new Blob(e));
  const menuItems = blobs.filter(b => b.menu);
  let menuOpen = false, menuT = 0;
  function setMenu(v) { menuOpen = v; $('menu').classList.toggle('open', v); $('menu').inert = !v; $('menuBtn').setAttribute('aria-expanded', v); $('menuBtn').firstElementChild.textContent = v ? 'Закрыть' : 'Меню'; requestAnimationFrame(() => blobs[0].measure()); Sound.plop(1.8, .4); }
  $('menuBtn').onclick = () => setMenu(!menuOpen);
  addEventListener('keydown', e => { if (e.key === 'Escape' && menuOpen) { setMenu(false); $('menuBtn').focus(); } });
  Sound.bind($('sound'));

  /* ---------- free droplets ---------- */
  const ptr = { x: -200, y: -200, vx: 0, vy: 0, down: false, seen: false };
  const blobC = { x: -200, y: -200, vx: 0, vy: 0, r: 0 };
  let drops = [];
  const add = (x, y, r, vx = 0, vy = 0) => { if (drops.length < scene.ND - 6) drops.push({ x, y, r, vx, vy, age: 0 }); };
  function splash(x, y, n, power = 1) {
    for (let i = 0; i < n; i++) { const a = Math.random() * 6.283, v = (120 + Math.random() * 420) * power; add(x, y, 4 + Math.random() ** 2 * 15, Math.cos(a) * v, Math.sin(a) * v); }
    poke = [x, y, -2, 30]; Sound.plop(1, .5);
  }
  function stepDrops(dt) {
    const fr = 1 - frost;
    for (const d of drops) {
      d.age += dt;
      if (ptr.down && ptr.free) { const dx = ptr.x - d.x, dy = ptr.y - d.y, l = Math.hypot(dx, dy) + 1; if (l < 420) { d.vx += dx / l * 1500 * dt; d.vy += dy / l * 1500 * dt; } }
      else { const dx = d.x - blobC.x, dy = d.y - blobC.y, l = Math.hypot(dx, dy) + 1; if (l < 60 + d.r) { d.vx += dx / l * 700 * dt; d.vy += dy / l * 700 * dt; } }
      if (d.g) { d.vy += 1500 * dt; if (d.y > d.g) { puddle = Math.min(1, puddle + .035); poke = [d.x, d.g, -2.2, 22]; Sound.plop(d.r / 14, .35); d.dead = true; } }
      const f = Math.exp(-dt * (d.g ? .2 : 2.2 + frost * 30)); d.vx *= f; d.vy *= f;
      d.x += d.vx * dt * (.05 + .95 * fr); d.y += d.vy * dt * (.05 + .95 * fr);
      if (d.x < d.r) { d.x = d.r; d.vx = Math.abs(d.vx) * .6; } if (d.x > W - d.r) { d.x = W - d.r; d.vx = -Math.abs(d.vx) * .6; }
      if (d.y < d.r) { d.y = d.r; d.vy = Math.abs(d.vy) * .6; } if (d.y > H - d.r) { d.y = H - d.r; d.vy = -Math.abs(d.vy) * .6; }
      if (d.home) { d.r += (0 - d.r) * dt * 1.5; if (d.r < 2) d.dead = true; const l = Math.hypot(d.home[0] - d.x, d.home[1] - d.y) + 1; d.vx += (d.home[0] - d.x) / l * 1600 * dt; d.vy += (d.home[1] - d.y) / l * 1600 * dt; }
    }
    if (fr > .3) for (let i = 0; i < drops.length; i++) for (let j = i + 1; j < drops.length; j++) {
      const a = drops[i], b = drops[j]; if (a.dead || b.dead || a.g || b.g) continue;
      const dx = b.x - a.x, dy = b.y - a.y, l = Math.hypot(dx, dy) + .01, R = a.r + b.r;
      if (l < R + 34) { const f = 260 * dt / l; a.vx += dx * f * b.r / R; a.vy += dy * f * b.r / R; b.vx -= dx * f * a.r / R; b.vy -= dy * f * a.r / R; }
      if (l < R * .55 && a.age > .5 && b.age > .5) { const [k, s] = a.r > b.r ? [a, b] : [b, a], A = k.r ** 2, S = s.r ** 2; k.x = (k.x * A + s.x * S) / (A + S); k.y = (k.y * A + s.y * S) / (A + S); k.r = Math.min(46, Math.sqrt(A + S)); s.dead = true; poke = [k.x, k.y, 1.2, k.r]; Sound.plop(k.r / 13, .25); }
    }
    drops = drops.filter(d => !d.dead);
  }
  addEventListener('pointermove', e => { ptr.x = e.clientX; ptr.y = e.clientY; if (!ptr.seen) { ptr.seen = true; blobC.x = ptr.x; blobC.y = ptr.y; } });
  addEventListener('pointerdown', e => {
    ptr.x = e.clientX; ptr.y = e.clientY; ptr.down = true; ptr.seen = true; ptr.free = !e.target.closest('button,a,input,label');
    if (ptr.free) { if (menuOpen) setMenu(false); splash(ptr.x, ptr.y, frost > .5 ? 0 : 7); }
  });
  const up = e => { ptr.down = false; if (e.pointerType !== 'mouse') ptr.seen = false; }; addEventListener('pointerup', up); addEventListener('pointercancel', up);
  document.documentElement.addEventListener('pointerleave', () => { ptr.seen = false; });

  /* ---------- controls ---------- */
  $('spill').onclick = () => {
    if (frost > .5) return say('Она замёрзла. Сначала согрейте её выше −39 °C.');
    spilled = !spilled; $('spill').firstElementChild.textContent = spilled ? 'Собрать' : 'Пролить'; blobs.forEach(b => b.measure());
    if (spilled) { for (let i = 0; i < 20; i++) setTimeout(() => { if (spilled && drops.length < 40) { drops.push({ x: trect.x + Math.random() * trect.w, y: trect.y + trect.h * (.6 + Math.random() * .3), r: 6 + Math.random() * 12, vx: 0, vy: 60, age: 0, g: pud()[1] - 8 + Math.random() * 20 }); } }, 350 + i * 75); }
    else drops.forEach(d => { d.home = [trect.x + Math.random() * trect.w, trect.y + trect.h / 2]; });
  };
  const pud = () => [W / 2, trect.y + trect.h * .82, Math.min(W * .4, 620), clamp(H * .11, 60, 125)];
  $('temp').oninput = e => { temp = +e.target.value; $('deg').textContent = String(temp).replace('-', '−') + ' °C'; };
  let sayT; function say(t) { const s = $('status'); s.textContent = t; s.classList.add('on'); clearTimeout(sayT); sayT = setTimeout(() => s.classList.remove('on'), 4500); }

  let video = null, vtex = null;
  async function setEnv(name) {
    if (name === 'camera' && !video) {
      try {
        const st = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'user', width: 640 } });
        video = document.createElement('video'); video.muted = video.playsInline = true; video.srcObject = st; await video.play();
      } catch { video = null; return say('Камера недоступна. Разрешите доступ, и ртуть отразит вас. Видео никуда не отправляется.'); }
    }
    if (name !== 'camera' && video) { video.srcObject.getTracks().forEach(t => t.stop()); video = null; }
    env = name; document.body.dataset.env = name;
    document.querySelectorAll('[data-set]').forEach(b => b.setAttribute('aria-pressed', b.dataset.set === name));
    poke = [ptr.x, ptr.y, 2.5, 60];
  }
  document.querySelectorAll('[data-set]').forEach(b => b.addEventListener('click', () => setEnv(b.dataset.set)));

  /* ---------- layout ---------- */
  function resize() {
    W = innerWidth; H = innerHeight; const k = Math.min(devicePixelRatio || 1, 1.75);
    canvas.width = Math.round(W * k); canvas.height = Math.round(H * k);
    blobs.forEach(b => b.measure());
    const el = $('title'), r = el.getBoundingClientRect(), cs = getComputedStyle(el);
    trect = { x: r.x, y: r.y, w: r.width, h: r.height };
    if (title) fx.gl.deleteTexture(title.tex);
    title = Mercury.sdfTexture(fx, r.width, r.height, g => {
      g.font = `${cs.fontWeight} ${cs.fontSize} ${cs.fontFamily}`; g.letterSpacing = cs.letterSpacing; g.textBaseline = 'alphabetic';
      const m = g.measureText('РТУТЬ'); const y = r.height / 2 + (m.actualBoundingBoxAscent - m.actualBoundingBoxDescent) / 2;
      g.lineJoin = 'round'; g.lineWidth = parseFloat(cs.fontSize) * .055; g.strokeText('РТУТЬ', parseFloat(cs.paddingLeft), y); g.fillText('РТУТЬ', parseFloat(cs.paddingLeft), y);
    }, clamp(parseFloat(cs.fontSize) / 115, .5, 2));
    lam = clamp(parseFloat(cs.fontSize) * .19, 20, 62);
    tbox = title.box(r.x, r.y);
    const t = $('track').getBoundingClientRect(); track = { x: t.x, y: t.y + t.height / 2, w: t.width };
    $('menu').style.visibility = '';
  }
  let track, thumb = null, thumbV = 0, intro = 0;

  function frame(dt, ms) {
    time += dt * (1 - frost) * (reduced ? .4 : 1);
    intro = Math.min(1, intro + dt / 1.8);
    menuT = menuOpen ? 1 : 0;
    frost += ((temp <= -39 ? 1 : 0) - frost) * (1 - Math.exp(-dt * 2.2));
    const goalMelt = spilled ? 1 : 0; melt += (goalMelt - melt) * (1 - Math.exp(-dt * (spilled ? 1.1 : 2.3))) * (1 - frost);
    if (spilled) puddle = Math.min(1, puddle + dt * .16 * smooth(.4, .9, melt)); else puddle = Math.max(0, puddle - dt * .85 * (1 - frost));
    const mm = intro < 1 ? Math.max(melt, 1 - smooth(0, 1, intro)) : melt;

    const E = ENV[env], k = 1 - Math.exp(-dt * 3); for (let i = 0; i < 4; i++) modes[i] += (E[0][i] - modes[i]) * k; for (let i = 0; i < 3; i++) ground[i] += (E[1][i] - ground[i]) * k;

    /* cursor blob on a loose spring */
    const px = blobC.x, py = blobC.y, fr = .1 + .9 * (1 - frost);
    blobC.vx += ((ptr.x - blobC.x) * 150 - blobC.vx * 17) * dt; blobC.vy += ((ptr.y - blobC.y) * 150 - blobC.vy * 17) * dt;
    blobC.x += blobC.vx * dt * fr; blobC.y += blobC.vy * dt * fr;
    blobC.r += ((ptr.seen ? (ptr.down ? 25 : 17) : 0) - blobC.r) * (1 - Math.exp(-dt * 9));
    const sp = Math.hypot(blobC.x - px, blobC.y - py) / Math.max(dt, .001);
    blobs.forEach(b => b.step(dt, menuItems.indexOf(b))); stepDrops(dt);

    const all = [];
    if (blobC.r > 1) { all.push(blobC); for (let i = 1; i < 4; i++) all.push({ x: blobC.x - blobC.vx * .02 * i, y: blobC.y - blobC.vy * .02 * i, r: blobC.r * (1 - i * .2) }); }
    /* slider: a thread with a bead */
    const tx = track.x + 25 + (temp + 60) / 120 * (track.w - 50); if (thumb == null) thumb = tx; thumbV += ((tx - thumb) * 240 - thumbV * 16) * dt; thumb += thumbV * dt;
    all.push({ x: thumb, y: track.y, r: 21 });
    const boxes = blobs.filter(b => b.live).concat([{ x: track.x + track.w / 2, y: track.y, hw: track.w / 2 - 6, hh: 4.5, r: 4.5, k: 20 }]);
    if (video) { vtex ? vtex.update(video) : vtex = fx.texture(video); }

    scene.render({
      w: W, h: H, lam, boxes, drops: all.concat(drops), title, tbox, melt: mm, puddle, pud: pud(), time, cur: [blobC.x, blobC.y],
      force: -clamp(sp / 2600, 0, .32) * (1 - frost), damp: mix(.993, .7, frost), poke: frost > .6 ? null : poke, frost, heat: clamp((temp - 20) / 25, 0, 2),
      par: [ptr.x / W - .5, .5 - ptr.y / H], modes, ground, video: vtex, camAsp: video ? video.videoWidth / video.videoHeight : 1.6,
    }, canvas.width, canvas.height, q.scale);
    poke = null; q.tick(ms);
  }

  const fonts = Promise.all(['500 16px Unbounded', '800 90px Unbounded', '400 16px Unbounded'].map(f => document.fonts.load(f, 'Ртуть Aa'))).catch(() => {});
  Promise.race([fonts, new Promise(r => setTimeout(r, 2500))]).then(() => {
    try { resize(); } catch (e) { return GLX.fail(e); }
    addEventListener('resize', resize); document.fonts.ready.then(resize);
    GLX.loop(frame);
  });
  window.fx = { q, drops: () => drops, blobs };
})();
