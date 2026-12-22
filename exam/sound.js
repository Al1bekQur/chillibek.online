/* Everything is synthesised; footsteps are placed in space, so headphones tell you where he is. */
let c, out, noise, lis;
export const Sound = {
  init() {
    if (c) return c.resume(); c = new (window.AudioContext || window.webkitAudioContext)();
    const comp = c.createDynamicsCompressor(); out = c.createGain(); out.gain.value = .8; out.connect(comp); comp.connect(c.destination); lis = c.listener;
    noise = c.createBuffer(1, c.sampleRate * 2, c.sampleRate); const d = noise.getChannelData(0); for (let i = 0; i < d.length; i++) d[i] = Math.random() * 2 - 1;
    const hum = c.createOscillator(), g = c.createGain(); hum.type = 'triangle'; hum.frequency.value = 100; g.gain.value = .006; hum.connect(g); g.connect(out); hum.start();
  },
  mute(v) { if (c) out.gain.setTargetAtTime(v ? 0 : .8, c.currentTime, .05); },
  ear(p, f) {
    if (!c) return; const t = c.currentTime;
    if (lis.positionX) { lis.positionX.setTargetAtTime(p.x, t, .02); lis.positionY.setTargetAtTime(p.y, t, .02); lis.positionZ.setTargetAtTime(p.z, t, .02); lis.forwardX.setTargetAtTime(f.x, t, .02); lis.forwardY.setTargetAtTime(f.y, t, .02); lis.forwardZ.setTargetAtTime(f.z, t, .02); }
    else { lis.setPosition(p.x, p.y, p.z); lis.setOrientation(f.x, f.y, f.z, 0, 1, 0); }
  },
  at(p) { if (!p) return out; const n = c.createPanner(); n.panningModel = 'HRTF'; n.refDistance = 1.6; n.rolloffFactor = .9; if (n.positionX) { n.positionX.value = p.x; n.positionY.value = p.y || 1; n.positionZ.value = p.z; } else n.setPosition(p.x, 1, p.z); n.connect(out); return n; },
  hiss(p, { type = 'lowpass', f = 800, f2 = f, q = 1, v = .3, a = .004, d = .1, delay = 0 }) {
    if (!c) return; const t = c.currentTime + delay, s = c.createBufferSource(), b = c.createBiquadFilter(), g = c.createGain(); s.buffer = noise; b.type = type; b.Q.value = q;
    b.frequency.setValueAtTime(f, t); b.frequency.exponentialRampToValueAtTime(f2, t + d); g.gain.setValueAtTime(0, t); g.gain.linearRampToValueAtTime(v, t + a); g.gain.exponentialRampToValueAtTime(.0008, t + d);
    s.connect(b); b.connect(g); g.connect(this.at(p)); s.start(t, Math.random()); s.stop(t + d + .05);
  },
  tone(p, { type = 'sine', f = 440, f2 = f, v = .2, a = .004, d = .15, delay = 0 }) {
    if (!c) return; const t = c.currentTime + delay, o = c.createOscillator(), g = c.createGain(); o.type = type; o.frequency.setValueAtTime(f, t); o.frequency.exponentialRampToValueAtTime(f2, t + d);
    g.gain.setValueAtTime(0, t); g.gain.linearRampToValueAtTime(v, t + a); g.gain.exponentialRampToValueAtTime(.0008, t + d); o.connect(g); g.connect(this.at(p)); o.start(t); o.stop(t + d + .05);
  },
  step(p, fast) { this.hiss(p, { f: 1500, f2: 300, v: fast ? .9 : .55, d: .07 }); this.tone(p, { f: 150, f2: 55, v: fast ? .9 : .5, d: .09 }); if (Math.random() < .5) this.tone(p, { type: 'square', f: 3400 + Math.random() * 1500, v: .012, d: .05, delay: .05 }); },
  freeze(p) { this.hiss(p, { type: 'bandpass', f: 700, f2: 2300, q: 2, v: .3, a: .5, d: .8 }); },
  snap(p) { this.hiss(p, { type: 'bandpass', f: 500, f2: 3000, q: 1, v: .6, a: .1, d: .22 }); this.hiss(p, { f: 2600, v: .4, d: .07, delay: .2 }); },
  sneeze(p) { this.hiss(p, { type: 'bandpass', f: 900, f2: 1500, q: 3, v: .25, a: .3, d: .4 }); this.hiss(p, { type: 'bandpass', f: 2600, f2: 700, q: 1.2, v: 1.6, a: .02, d: .32, delay: .42 }); this.tone(p, { type: 'sawtooth', f: 260, f2: 120, v: .25, d: .25, delay: .42 }); },
  chalk(p) { this.hiss(p, { type: 'bandpass', f: 3200 + Math.random() * 1500, q: 5, v: .35, a: .01, d: .08 + Math.random() * .1 }); },
  shutter(p, v = 1) { this.hiss(p, { type: 'highpass', f: 3000, v: .35 * v, d: .03 }); this.hiss(p, { type: 'highpass', f: 2000, v: .3 * v, d: .05, delay: .09 }); },
  cloth() { this.hiss(null, { type: 'bandpass', f: 900, f2: 1800, q: .8, v: .12, a: .06, d: .25 }); },
  tick(n) { this.tone(null, { f: 520 + n * 60, v: .05, d: .06 }); },
  found() { this.tone(null, { f: 880, v: .09, d: .12 }); this.tone(null, { f: 1320, v: .09, d: .2, delay: .1 }); },
  write() { for (let i = 0; i < 5; i++) this.hiss(null, { type: 'bandpass', f: 4000 + Math.random() * 2000, q: 2, v: .08, a: .02, d: .08, delay: i * .09 }); },
  right() { this.tone(null, { type: 'triangle', f: 660, v: .1, d: .15 }); this.tone(null, { type: 'triangle', f: 990, v: .1, d: .25, delay: .1 }); },
  wrong() { this.tone(null, { type: 'sawtooth', f: 180, f2: 110, v: .12, d: .4 }); },
  yell(p) { [0, .16, .3, .46].forEach((t, i) => { this.tone(p, { type: 'sawtooth', f: [190, 260, 320, 230][i], f2: [260, 330, 250, 130][i], v: .8, a: .02, d: .2, delay: t }); this.hiss(p, { type: 'bandpass', f: [700, 1200, 900, 600][i], q: 4, v: 1, d: .18, delay: t }); }); },
  pump(p) { this.hiss(p, { type: 'bandpass', f: 1800, q: 2, v: 1, d: .07 }); this.hiss(p, { type: 'bandpass', f: 1100, q: 2, v: 1.1, d: .09, delay: .16 }); },
  bang(p) { this.hiss(p, { f: 6000, f2: 120, v: 3.2, a: .001, d: .9 }); this.tone(p, { f: 140, f2: 30, v: 2.2, d: .5 }); this.hiss(null, { f: 900, f2: 90, v: .5, a: .02, d: 1.8 }); },
  boing() { this.tone(null, { type: 'triangle', f: 180, f2: 620, v: .25, d: .35 }); this.tone(null, { type: 'triangle', f: 600, f2: 210, v: .18, d: .5, delay: .25 }); },
  bonk(p, v) { this.tone(p, { f: 420, f2: 190, v: .7 * v, d: .13 }); this.hiss(p, { f: 900, v: .4 * v, d: .05 }); },
  heart() { this.tone(null, { f: 62, f2: 40, v: .55, d: .14 }); this.tone(null, { f: 56, f2: 38, v: .4, d: .14, delay: .17 }); },
  win() { [523, 659, 784, 1047].forEach((f, i) => this.tone(null, { type: 'triangle', f, v: .16, d: .4, delay: i * .13 })); },
};
