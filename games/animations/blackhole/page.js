(function () {
  const { clamp, smooth, mix, reduced } = GLX;
  const canvas = document.getElementById('gl'), fx = GLX.create(canvas);
  if (!fx) return GLX.fail();
  const scene = BlackHole.make(fx);
  const $ = id => document.getElementById(id);
  const TAN = 0.5, D0 = 14, PLANE = 6;
  const q = GLX.quality({ start: 0.6, min: 0.3, max: 1 });

  /* ---------- page text -> texture ---------- */

  /* Follow one ray in 2D: screen angle in, landing point on the page plane out. */
  function lens(y) {
    let px = 0, pz = D0, vx = y * TAN, vz = -Math.sqrt(1 - 1 / D0);
    const l = Math.hypot(vx, vz); vx /= l; vz /= l;
    const h2 = (pz * vx) ** 2;
    for (let i = 0; i < 400; i++) {
      const r = Math.hypot(px, pz); if (r < 1.01) return null;
      const dt = Math.max(0.03, 0.05 * (r - 0.8)), a = 1.5 * h2 / r ** 5 * dt;
      vx -= a * px; vz -= a * pz;
      const nx = px + vx * dt, nz = pz + vz * dt;
      if (nz <= -PLANE) return (px + (nx - px) * (pz + PLANE) / (pz - nz)) / (TAN * (D0 + PLANE));
      px = nx; pz = nz;
    }
    return null;
  }
  const table = Array.from({ length: 500 }, (_, i) => lens(i / 100));
  const beta = y => { const f = Math.min(498, y * 100), i = f | 0, a = table[i], b = table[i + 1]; return a == null || b == null ? null : mix(a, b, f - i); };

  function drawPage(section) {
    const W = innerWidth, H = innerHeight, k = Math.min(devicePixelRatio || 1, 2);
    const c = document.createElement('canvas'); c.width = W * k; c.height = H * k;
    const g = c.getContext('2d'), m = Math.min(W, H) / 2;
    g.fillStyle = g.strokeStyle = '#fff'; g.textBaseline = 'alphabetic';
    /* Draw fn around (x,y), pre-bent so that the lens puts it where the DOM has it. */
    function place(x, y, fn) {
      const dx = x - W / 2, dy = y - H / 2, r = Math.hypot(dx, dy) / m, b = beta(r), b2 = beta(r + 0.02);
      if (b == null || b < 0.02) return;
      const a = Math.atan2(dy, dx), radial = clamp((b2 - b) / 0.02, 0.4, 2), tang = b / r;
      g.setTransform(k, 0, 0, k, 0, 0);
      g.translate(W / 2 + Math.cos(a) * b * m, H / 2 + Math.sin(a) * b * m);
      g.rotate(a); g.scale(radial, tang); g.rotate(-a);
      fn();
    }
    section.querySelectorAll('[data-fall]').forEach(el => {
      const cs = getComputedStyle(el);
      if (el.hasAttribute('data-box')) {
        const r = el.getBoundingClientRect();
        place(r.x + r.width / 2, r.y + r.height / 2, () => { g.lineWidth = 2; g.strokeRect(-r.width / 2 + 1, -r.height / 2 + 1, r.width - 2, r.height - 2); });
      }
      const walk = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
      for (let n; (n = walk.nextNode());) {
        const big = parseFloat(cs.fontSize) > 60, re = big ? /\S/g : /\S+/g;
        for (let w; (w = re.exec(n.data));) {
          const range = document.createRange(); range.setStart(n, w.index); range.setEnd(n, w.index + w[0].length);
          const r = range.getBoundingClientRect();
          const s = cs.textTransform === 'uppercase' ? w[0].toUpperCase() : w[0];
          g.font = `${cs.fontWeight} ${cs.fontSize} ${cs.fontFamily}`; g.textAlign = 'center';
          const fm = g.measureText(s), base = (fm.fontBoundingBoxAscent - fm.fontBoundingBoxDescent) / 2;
          place(r.x + r.width / 2, r.y + r.height / 2, () => g.fillText(s, 0, base));
        }
      }
    });
    return c;
  }

  /* Wall of the inside: every word from both pages, over and over. */
  function drawLetters() {
    const c = document.createElement('canvas'); c.width = c.height = 1024;
    const g = c.getContext('2d'); g.fillStyle = '#000'; g.fillRect(0, 0, 1024, 1024); g.fillStyle = '#fff';
    const words = document.getElementById('journey').textContent.toUpperCase().split(/\s+/).filter(Boolean);
    let y = 0, i = 0; const rows = [150, 60, 96, 44, 190, 70, 120, 52, 148, 94];
    rows.forEach((h, ri) => {
      g.font = `800 ${h * 1.18}px "Sofia Sans Extra Condensed", Impact, sans-serif`; g.textBaseline = 'middle';
      g.globalAlpha = [1, .45, .7, .35][ri % 4];
      let line = ''; while (g.measureText(line).width < 1024) line += words[i++ % words.length] + ' ';
      const w = g.measureText(line).width; g.save(); g.scale(1024 / w, 1); g.fillText(line, 0, y + h / 2); g.restore();
      y += h;
    });
    return c;
  }

  let texOut, texIn, letters, W = 0, H = 0;
  const outside = $('outside'), beyond = $('beyond');
  function resize() {
    const k = Math.min(devicePixelRatio || 1, 1.5);
    W = canvas.width = Math.round(innerWidth * k); H = canvas.height = Math.round(innerHeight * k);
    const a = drawPage(outside), b = drawPage(beyond);
    texOut ? texOut.update(a) : texOut = fx.texture(a);
    texIn ? texIn.update(b) : texIn = fx.texture(b);
  }

  /* ---------- journey ---------- */
  const lines = [...document.querySelectorAll('.line')].map(el => ({ el, at: +el.dataset.at }));
  const maxScroll = () => document.documentElement.scrollHeight - innerHeight;
  let p = 0, auto = null, time = 0, mine = 0, theirs = 0, mx = 0, my = 0, tx = 0, ty = 0;
  history.scrollRestoration = 'manual';

  function ride(to, sec) { auto = { from: scrollY / maxScroll(), to, t: 0, sec }; }
  const stop = () => { auto = null; };
  addEventListener('wheel', stop, { passive: true }); addEventListener('touchstart', e => { if (!e.target.closest('.go')) stop(); }, { passive: true });
  addEventListener('keydown', e => { if (/Arrow|Page|Home|End/.test(e.key)) stop(); });
  addEventListener('pointermove', e => { mx = e.clientX / innerWidth * 2 - 1; my = e.clientY / innerHeight * 2 - 1; });
  $('fall').onclick = () => ride(1, reduced ? 40 : 26);
  $('again').onclick = () => { scrollTo(0, 0); p = 0; mine = theirs = 0; ride(1, reduced ? 40 : 26); };
  Sound.bind($('sound')); const drone = Sound.drone();

  function fmt(s) {
    const n = (v, d = 0) => v.toLocaleString('ru-RU', { maximumFractionDigits: d });
    if (s < 60) return n(s) + ' с';
    if (s < 3600) return n(s / 60) + ' мин';
    if (s < 86400) return n(s / 3600) + ' ч';
    if (s < 31557600) return n(s / 86400) + ' дн';
    const y = s / 31557600;
    if (y < 1e3) return n(y) + ' ' + ({ one: 'год', few: 'года' }[new Intl.PluralRules('ru').select(Math.floor(y))] || 'лет');
    return y < 1e6 ? n(y / 1e3) + ' тыс. лет' : y < 1e9 ? n(y / 1e6) + ' млн лет' : n(y / 1e9, 1) + ' млрд лет';
  }

  function state() {
    const s = { time, tanH: TAN, textD: D0, P: PLANE, textOn: 1, roll: -0.26 + tx * 0.05, tilt: 0.17 - ty * 0.05, tunnel: 0 };
    const wide = clamp(W / H, 0.6, 1); s.tanH = TAN;
    if (p < 0.47) {
      const f = clamp((p - 0.16) / 0.3) ** 1.25;
      s.pull = Math.pow(p / 0.2, 2.2) * 38 + 0.35 * smooth(0, 6, time) ** 2 * (1 + 0.3 * Math.sin(time * 0.6));
      s.D = 1 + (D0 - 1) * Math.pow(0.00015, f); s.yaw = Math.PI * smooth(0.2, 0.52, f);
      s.boost = smooth(0, 0.2, f) * (1 - smooth(0.25, 0.5, f)); s.tilt += f * 0.32; s.roll += f * 0.5;
      s.text = texOut; s.textOn = 1 - smooth(0.17, 0.24, p);
      s.fade = smooth(0.445, 0.468, p);
    } else if (p < 0.74) {
      const f = (p - 0.47) / 0.27;
      s.tunnel = 1; s.depth = f * f * 1.1 + f * 0.6; s.flash = smooth(0.45, 1, f); s.fade = 1 - smooth(0, 0.09, f); s.letters = letters;
    } else {
      const f = 1 - smooth(0.7, 0.93, p);
      s.invert = 1; s.spin = -1; s.pull = Math.pow(clamp((1 - p) / 0.17), 2.2) * 42; s.D = 1 + (D0 - 1) * Math.pow(0.02, f); s.boost = smooth(0, 0.35, f) * 0.97;
      s.text = texIn; s.textOn = smooth(0.84, 0.88, p); s.roll = -0.26 + tx * 0.05 + f * 0.5; s.tilt = 0.17 - ty * 0.05 + f * 0.3;
      s.fade = 1 - smooth(0.74, 0.78, p);
    }
    return s;
  }

  let wasInv = null, wasEnd = null, warned = 0;
  function frame(dt, ms) {
    time += dt * (reduced ? 0.4 : 1);
    if (auto) {
      auto.t += dt / auto.sec; const e = clamp(auto.t), k = e < .5 ? 2 * e * e : 1 - 2 * (1 - e) ** 2;
      scrollTo(0, mix(auto.from, auto.to, mix(e, k, 0.6)) * maxScroll()); if (e >= 1) auto = null;
    }
    const goal = clamp(scrollY / maxScroll()); p += (goal - p) * (1 - Math.exp(-dt * 7));
    tx += (mx - tx) * dt * 2.5; ty += (my - ty) * dt * 2.5;
    const s = state();
    scene.render(s, W, H, q.scale * Math.min(1, 1500 / Math.max(W, H)));

    /* clocks: real gravitational time dilation, then the horizon runs away with it */
    const inside = p > 0.44 && p < 0.74, D = inside ? 1.0005 : s.D;
    if (p > 0.02) { mine += dt; theirs += dt / Math.sqrt(1 - 1 / D) * (1 + 3e15 * smooth(0.22, 0.46, p) ** 14 * (p < 0.74 ? 1 : 0)); }
    const cl = $('clocks'); cl.style.opacity = smooth(0.2, 0.26, p) * (1 - smooth(0.83, 0.88, p));
    $('mine').textContent = fmt(mine); $('theirs').textContent = fmt(theirs);
    lines.forEach(({ el, at }) => {
      const o = smooth(at - 0.05, at - 0.025, p) * (1 - smooth(at + 0.025, at + 0.05, p)), x = (p - at) / 0.05;
      el.style.opacity = o; el.style.transform = `scaleY(${1 + Math.max(0, x) ** 2 * 1.6})`; el.style.letterSpacing = `${x * 0.02}em`;
    });
    const inv = p > 0.74, end = p > 0.9;
    if (inv !== wasInv) { document.body.classList.toggle('inverted', inv); wasInv = inv; }
    if (end !== wasEnd || outside.inert !== p > 0.06) { beyond.inert = !end; outside.inert = p > 0.06; beyond.style.visibility = end ? '' : 'hidden'; outside.style.visibility = p > 0.06 ? 'hidden' : ''; wasEnd = end; }
    drone(p < 0.47 ? smooth(0.1, 0.47, p) : p < 0.74 ? 1 : 1 - smooth(0.74, 1, p), p < 0.5 ? 1 - p * 0.4 : 0.8 + (p - 0.5));
    q.tick(ms);
  }

  const fonts = Promise.all(['800 90px "Sofia Sans Extra Condensed"', '400 18px "Sofia Sans"', '600 20px "Sofia Sans"'].map(f => document.fonts.load(f, 'Чёрная Aa'))).catch(() => {});
  Promise.race([fonts, new Promise(r => setTimeout(r, 2500))]).then(() => {
    try { resize(); letters = fx.texture(drawLetters(), { wrap: fx.gl.REPEAT }); } catch (e) { return GLX.fail(e); }
    document.documentElement.classList.add('lensed');
    addEventListener('resize', resize);
    document.fonts.ready.then(resize);
    GLX.loop(frame);
  });
  window.fx = { get time() { return time; }, set p(v) { scrollTo(0, v * maxScroll()); p = v; }, get p() { return p; }, frame, q };
})();
