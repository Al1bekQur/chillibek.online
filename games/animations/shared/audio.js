/* Synthesised sound, off until the visitor presses the sound button. */
(function () {
  let ctx = null, master = null, on = false;
  const starters = [];
  function init() {
    if (ctx) return;
    ctx = new (window.AudioContext || window.webkitAudioContext)();
    master = ctx.createGain(); master.gain.value = 0;
    const comp = ctx.createDynamicsCompressor();
    master.connect(comp); comp.connect(ctx.destination);
    starters.forEach(f => f(ctx, master));
  }
  function toggle() {
    init();
    on = !on;
    ctx.resume();
    master.gain.cancelScheduledValues(ctx.currentTime);
    master.gain.setTargetAtTime(on ? 0.5 : 0, ctx.currentTime, 0.25);
    return on;
  }
  function bind(btn) {
    btn.addEventListener('click', () => {
      const v = toggle();
      btn.setAttribute('aria-pressed', v);
      btn.textContent = v ? 'Звук включён' : 'Включить звук';
    });
  }
  const set = (param, v, t = 0.08) => { if (ctx && on) param.setTargetAtTime(v, ctx.currentTime, t); };

  /* Endlessly rising chord: octave-spaced voices that fade in low and out high. */
  function shepard() {
    const V = 7, voices = []; let phase = 0;
    starters.push((c, out) => {
      for (let i = 0; i < V; i++) {
        const o = c.createOscillator(), o2 = c.createOscillator(), g = c.createGain();
        o.type = 'sine'; o2.type = 'triangle'; o2.detune.value = 7; g.gain.value = 0;
        o.connect(g); o2.connect(g); g.connect(out); o.start(); o2.start();
        voices.push({ o, o2, g });
      }
    });
    return dt => {
      phase = (phase + dt + V) % V;
      voices.forEach((v, i) => {
        const x = (i + phase) % V, f = 32 * Math.pow(2, x);
        const a = Math.pow(Math.sin(Math.PI * x / V), 2) * 0.16;
        const jump = x < 0.05 || x > V - 0.05;
        if (!ctx || !on) return;
        const t = ctx.currentTime;
        if (jump) { v.o.frequency.setValueAtTime(f, t); v.o2.frequency.setValueAtTime(f, t); }
        else { v.o.frequency.setTargetAtTime(f, t, 0.04); v.o2.frequency.setTargetAtTime(f * 1.5, t, 0.04); }
        v.g.gain.setTargetAtTime(a, t, 0.06);
      });
    };
  }

  /* Low drone for the black hole; depth 0..1 opens it up. */
  function drone() {
    let oscs = [], lp, noiseGain;
    starters.push((c, out) => {
      lp = c.createBiquadFilter(); lp.type = 'lowpass'; lp.frequency.value = 160; lp.Q.value = 4;
      const g = c.createGain(); g.gain.value = 0.35; lp.connect(g); g.connect(out);
      [41, 41.4, 61.7, 82.3].forEach((f, i) => {
        const o = c.createOscillator(); o.type = i < 2 ? 'sawtooth' : 'triangle';
        o.frequency.value = f; o.connect(lp); o.start(); oscs.push([o, f]);
      });
      const len = c.sampleRate * 2, buf = c.createBuffer(1, len, c.sampleRate), d = buf.getChannelData(0);
      let b = 0; for (let i = 0; i < len; i++) { b = b * 0.98 + (Math.random() * 2 - 1) * 0.06; d[i] = b; }
      const s = c.createBufferSource(); s.buffer = buf; s.loop = true;
      noiseGain = c.createGain(); noiseGain.gain.value = 0.2; s.connect(noiseGain); noiseGain.connect(out); s.start();
    });
    return (depth, pitch = 1) => {
      if (!lp) return;
      set(lp.frequency, 120 + depth * 1500); set(noiseGain.gain, 0.2 + depth * 0.9);
      oscs.forEach(([o, f]) => set(o.frequency, f * pitch));
    };
  }

  /* One liquid droplet. */
  function plop(size = 1, vol = 0.5) {
    if (!ctx || !on) return;
    const t = ctx.currentTime, o = ctx.createOscillator(), g = ctx.createGain();
    const f = 340 / size * (0.85 + Math.random() * 0.4);
    o.frequency.setValueAtTime(f, t); o.frequency.exponentialRampToValueAtTime(f * 2.6, t + 0.09);
    g.gain.setValueAtTime(0, t); g.gain.linearRampToValueAtTime(vol, t + 0.008);
    g.gain.exponentialRampToValueAtTime(0.001, t + 0.22);
    o.connect(g); g.connect(master); o.start(t); o.stop(t + 0.25);
  }
  window.Sound = { bind, shepard, drone, plop, get on() { return on; } };
})();
