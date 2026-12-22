(function () {
  const { clamp, smooth, mix, reduced } = GLX;
  const canvas = document.getElementById('gl'), fx = GLX.create(canvas);
  if (!fx) return GLX.fail();
  const zoom = Zoom.make(fx), $ = id => document.getElementById(id);
  const q = GLX.quality({ start: 0.6, min: 0.3, max: 1 });
  const WORLDS = [['Галактика', 21], ['Планета', 7], ['Город', 3], ['Окно', 0], ['Глаз', -2], ['Клетка', -5], ['ДНК', -8], ['Атом', -10]];
  const start = parseFloat(new URLSearchParams(location.search).get('u'));
  let u = Number.isFinite(start) ? start : -0.16, v = 0, push = 0, paused = false, fly = null, time = 20, idle = 0, moved = false, W, H;

  $('worlds').append(...WORLDS.map(([n], i) => {
    const b = document.createElement('button'), s = document.createElement('span'); b.type = 'button'; s.textContent = n; b.append(s);
    b.onclick = () => { const lap = Math.floor((u + 0.5) / 8) * 8; let to = lap + i; if (to < u - 0.5) to += 8; fly = { from: u, to, t: 0, sec: clamp(1.4 + (to - u) * 0.75, 1.5, 6) }; hideIntro(); };
    return b;
  }));
  const btns = [...$('worlds').children];
  const hideIntro = () => { if (!moved) { moved = true; $('intro').classList.add('gone'); } };
  function setPaused(p) { paused = p; $('pause').setAttribute('aria-pressed', p); $('pause').textContent = p ? 'Лететь дальше' : 'Остановить'; }
  $('pause').onclick = () => setPaused(!paused);
  Sound.bind($('sound')); const shepard = Sound.shepard();

  addEventListener('wheel', e => { e.preventDefault(); fly = null; push += clamp(e.deltaY * (e.deltaMode ? 30 : 1), -160, 160) * 0.0042; idle = 0; hideIntro(); }, { passive: false });
  let drag = null;
  addEventListener('pointerdown', e => { if (!e.target.closest('button,a')) drag = e.clientY; });
  addEventListener('pointermove', e => { if (drag == null) return; push += (drag - e.clientY) * 0.011; drag = e.clientY; fly = null; idle = 0; hideIntro(); });
  addEventListener('pointerup', () => { drag = null; }); addEventListener('pointercancel', () => { drag = null; });
  addEventListener('keydown', e => {
    if (e.key === ' ' && !e.target.closest('button,a')) { e.preventDefault(); setPaused(!paused); }
    const d = { ArrowDown: 1, ArrowRight: 1, PageDown: 3, ArrowUp: -1, ArrowLeft: -1, PageUp: -3 }[e.key]; if (d) { e.preventDefault(); push += d * 0.55; fly = null; hideIntro(); }
  });

  function resize() { const k = Math.min(devicePixelRatio || 1, 1.5); W = canvas.width = Math.round(innerWidth * k); H = canvas.height = Math.round(innerHeight * k); }
  resize(); addEventListener('resize', resize);

  function exponent() {
    const n = Math.floor(u), f = u - n, k = ((n % 8) + 8) % 8;
    if (k < 7) return mix(WORLDS[k][1], WORLDS[k + 1][1], f);
    return f < 0.62 ? mix(-10, -15, f / 0.62) : mix(-15, 21, smooth(0.62, 0.95, f));   /* the loop closes here */
  }
  let shown = '', cur = -1, lapShown = null;
  function hud() {
    const e = String(Math.round(exponent())).replace('-', '−'); if (e !== shown) { shown = e; $('exp').textContent = e; }
    const n = Math.floor(u + 0.42), k = ((n % 8) + 8) % 8, lap = Math.floor(n / 8);
    if (k !== cur) { cur = k; $('name').textContent = WORLDS[k][0]; btns.forEach((b, i) => i === k ? b.setAttribute('aria-current', 'true') : b.removeAttribute('aria-current')); }
    if (lap !== lapShown) { lapShown = lap; $('lap').textContent = lap > 0 ? `Круг ${lap + 1}. Это уже другая вселенная` : lap < 0 ? 'Вы улетели наружу' : ''; }
  }

  function frame(dt, ms) {
    time += dt; idle += dt; const before = u;
    if (fly) {
      fly.t += dt / fly.sec; const e = clamp(fly.t), k = e < .5 ? 4 * e ** 3 : 1 - (2 - 2 * e) ** 3 / 2; u = mix(fly.from, fly.to, k); if (e >= 1) { fly = null; idle = 0; }
    } else {
      /* drifts by itself and lingers where a world fills the screen */
      const near = Math.abs(u - Math.round(u)), cruise = paused ? 0 : (reduced ? 0.04 : 0.15) * (1 - 0.72 * Math.exp(-((near / 0.13) ** 2))) * smooth(0, 1.5, idle);
      const take = push * (1 - Math.exp(-dt * 5)); push -= take; u += take + cruise * dt;
    }
    if (u > 0.3) hideIntro();
    const inst = (u - before) / Math.max(dt, 1e-3); v += (inst - v) * (1 - Math.exp(-dt * 8));
    zoom.render(u, { time, speed: reduced ? 0 : (Math.abs(v) < 0.25 ? 0 : v - Math.sign(v) * 0.25), roll: reduced ? 0 : 0.16 * Math.sin(u * Math.PI / 2) }, W, H, q.scale * Math.min(1, 1500 / Math.max(W, H)));
    shepard((u - before) * 1.4); hud(); q.tick(ms);
  }
  (function wait(n) {
    if (zoom.ready() < 1 && n < 900) return requestAnimationFrame(() => wait(n + 1));
    GLX.loop(frame); requestAnimationFrame(() => setTimeout(() => $('loading').classList.add('gone'), 150));
  })(0);
  window.fx = { still: (x, t = 20) => zoom.render(x, { time: t, roll: 0.16 * Math.sin(x * Math.PI / 2) }, W, H, 0.8), get u() { return u; }, set u(x) { u = x; push = 0; }, pause: setPaused, q };
})();
