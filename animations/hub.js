/* Entrance: the three real scenes share one canvas. The one you point at grows, the one you pick fills the screen. */
(function () {
  const { clamp, smooth, mix, reduced } = GLX;
  const canvas = document.getElementById('gl'), fx = GLX.create(canvas);
  if (!fx) return;   /* plain links stay usable */
  const root = document.documentElement, links = [...document.querySelectorAll('.portals a')];
  const hole = BlackHole.make(fx, { mini: true }), metal = Mercury.make(fx), zoom = Zoom.make(fx);
  const q = GLX.quality({ start: 0.5, min: 0.26, max: 0.75 });
  const comp = fx.program(`
uniform vec2 res,cur;uniform sampler2D A,B,C;uniform float b1,b2,vert,slant,bend,hot,dpr;uniform vec3 ctr;out vec4 o;
vec3 pick(int i,vec2 u){float c=i==0?ctr.x:i==1?ctr.y:ctr.z;if(vert<.5)u.x+=.5-c;else u.y-=.5-c;return i==0?texture(A,u).rgb:i==1?texture(B,u).rgb:texture(C,u).rgb;}
void main(){
  vec2 u=gl_FragCoord.xy/res,p=vec2(u.x,1.-u.y);float L=vert<.5?res.x:res.y;
  float a=vert<.5?p.x:p.y,c=vert<.5?p.y:p.x;
  a+=(c-.5)*slant;
  /* borders lean towards the pointer like the skin of a bubble */
  float ca=vert<.5?cur.x:cur.y,cc=vert<.5?cur.y:cur.x;ca+=(cc-.5)*slant;float g=exp(-pow((c-cc)*3.2,2.))*bend;
  float e1=b1+clamp(ca-b1,-.08,.08)*g*exp(-pow((ca-b1)*9.,2.)),e2=b2+clamp(ca-b2,-.08,.08)*g*exp(-pow((ca-b2)*9.,2.));
  float d1=(a-e1)*L/dpr,d2=(a-e2)*L/dpr;int i=d1<0.?0:d2<0.?1:2;
  float d=abs(d1)<abs(d2)?d1:d2,ad=abs(d);
  /* glass edge: refraction with a little colour split */
  float k=exp(-ad/13.);vec2 dir=(vert<.5?vec2(1,0):vec2(0,-1))*sign(d)*k*k*.055;
  vec3 col=vec3(pick(i,u+dir*1.12).r,pick(i,u+dir).g,pick(i,u+dir*.86).b);
  col*=1.-.55*exp(-ad/3.);col+=vec3(.5)*exp(-pow((ad-2.6)/1.1,2.));
  o=vec4(col,1.);
}`, 'portals');

  let W, H, w, h, vert, outs = [], sdf, sbox, lam = 30, time = 6, tick = 0, active = -1, leaving = -1, leave = 0, size = [1, 1, 1], vel = [0, 0, 0], u0 = 0;
  const cur = [0.5, 0.5], cs = [0.5, 0.5]; let bend = 0, over = false, pull = 0;

  function resize() {
    W = canvas.width = Math.round(innerWidth * Math.min(devicePixelRatio || 1, 1.5)); H = canvas.height = Math.round(innerHeight * Math.min(devicePixelRatio || 1, 1.5));
    vert = innerWidth <= innerHeight;
    const k = Math.min(1, 1500 / Math.max(W, H)); w = Math.round(W * k); h = Math.round(H * k);
    outs.forEach(t => t.free()); outs = [0, 1, 2].map(() => fx.target(w, h, { byte: true }));
    const fs = Math.min(innerWidth, innerHeight) * (vert ? .3 : .3);
    const c = document.createElement('canvas').getContext('2d'); c.font = `800 ${fs}px Unbounded, sans-serif`; const tw = c.measureText('Hg').width;
    if (sdf) fx.gl.deleteTexture(sdf.tex);
    sdf = Mercury.sdfTexture(fx, tw, fs * 1.3, g => { g.font = c.font; g.textBaseline = 'alphabetic'; g.lineJoin = 'round'; g.lineWidth = fs * .05; g.strokeText('Hg', 0, fs * .95); g.fillText('Hg', 0, fs * .95); }, clamp(fs / 115, .5, 2));
    sbox = sdf.box(innerWidth / 2 - tw / 2, innerHeight / 2 - fs * .74); lam = clamp(fs * .19, 16, 60);
  }

  links.forEach((a, i) => {
    const on = () => { if (leaving < 0) active = i; };
    a.addEventListener('pointerenter', e => { if (e.pointerType === 'mouse') on(); }); a.addEventListener('focus', () => { if (a.matches(':focus-visible')) on(); });
    a.addEventListener('blur', () => { if (leaving < 0) active = -1; });
    a.addEventListener('click', e => { if (e.metaKey || e.ctrlKey || e.shiftKey || e.button || leaving >= 0) { return; } e.preventDefault(); leaving = active = i; leave = 0; root.classList.add('leaving'); });
  });
  addEventListener('pointermove', e => { cur[0] = e.clientX / innerWidth; cur[1] = e.clientY / innerHeight; over = e.pointerType === 'mouse'; });
  root.addEventListener('pointerleave', () => { over = false; if (leaving < 0) active = -1; });
  addEventListener('pageshow', e => { if (e.persisted) { leaving = active = -1; leave = 0; root.classList.remove('leaving'); } });

  const drops = Array.from({ length: 9 }, (_, i) => ({ x: 0, y: 0, r: 8 + (i * 37 % 20), a: i * 2.4 }));
  function drawScene(i, dt) {
    if (i === 0) hole.render({ time, D: 14, tanH: .5, textD: 14, P: 6, roll: -.26 + (cs[0] - .5) * .1, tilt: .17 + (cs[1] - .5) * .1, tunnel: 0 }, w, h, q.scale, outs[0]);
    else if (i === 1) {
      const m = Math.min(innerWidth, innerHeight), cx = innerWidth / 2, cy = innerHeight / 2;
      drops.forEach((d, j) => { const R = m * (.2 + .09 * Math.sin(time * .5 + j * 1.7)); d.x = cx + Math.cos(time * .22 + d.a) * R * 1.05; d.y = cy + Math.sin(time * .22 + d.a) * R * 1.25; });
      const mx = vert ? cs[0] * innerWidth : (cs[0] - centers[1] + .5) * innerWidth, my = vert ? (cs[1] - centers[1] + .5) * innerHeight : cs[1] * innerHeight, sp = Math.hypot(cur[0] - cs[0], cur[1] - cs[1]);
      const all = active === 1 && over ? drops.concat([{ x: mx, y: my, r: 18 }]) : drops;
      metal.render({ w: innerWidth, h: innerHeight, lam, boxes: [], drops: all, title: sdf, tbox: sbox, melt: .06 + .06 * Math.sin(time * .7), puddle: 0, pud: [0, 0, 1, 1], time, cur: [mx, my], force: active === 1 ? -clamp(sp * 2, 0, .3) : 0, frost: 0, modes: [1, 0, 0, 0], ground: [.69, .67, .62] }, w, h, q.scale * 1.3 > 1 ? 1 : q.scale * 1.3, outs[1]);
    } else zoom.render(u0, { time, roll: .16 * Math.sin(u0 * Math.PI / 2) }, w, h, q.scale, outs[2]);
  }
  let centers = [1 / 6, .5, 5 / 6];

  function frame(dt, ms) {
    time += dt * (reduced ? .3 : 1); tick++; u0 += dt * (reduced ? .03 : .16) * (leaving === 2 ? 0 : 1);
    for (let i = 0; i < 2; i++) cs[i] += (cur[i] - cs[i]) * (1 - Math.exp(-dt * 7));
    bend += ((over ? 1 : 0) - bend) * (1 - Math.exp(-dt * 4));
    if (leaving >= 0) leave = Math.min(1, leave + dt / .85);
    const grow = leaving >= 0 ? 60 * leave ** 4 : 0;
    for (let i = 0; i < 3; i++) { const g = (i === active && !vert ? 1.55 : 1) + (i === leaving ? grow : 0); vel[i] += ((g - size[i]) * 90 - vel[i] * 15) * dt; size[i] += vel[i] * dt; if (i === leaving) size[i] = Math.max(size[i], g * .9); }
    const sum = size[0] + size[1] + size[2], f = size.map(x => x / sum); let b1 = f[0], b2 = f[0] + f[1];
    const e = leaving >= 0 ? smooth(.55, 1, leave) : 0;
    if (leaving === 0) { b1 = mix(b1, 1.2, e); b2 = mix(b2, 1.3, e); } if (leaving === 1) { b1 = mix(b1, -.2, e); b2 = mix(b2, 1.2, e); } if (leaving === 2) { b1 = mix(b1, -.3, e); b2 = mix(b2, -.2, e); }
    centers = [clamp(b1) / 2, (clamp(b1) + clamp(b2)) / 2, (clamp(b2) + 1) / 2];
    links.forEach((a, i) => { const s = [0, b1, b2][i], z = [b1, b2, 1][i] - s; if (vert) { a.style.top = s * 100 + '%'; a.style.height = z * 100 + '%'; } else { const o = i ? .042 * (1 - e) : 0; a.style.left = (s - o) * 100 + '%'; a.style.width = (z + (i === 2 ? o : 0)) * 100 + '%'; } });

    /* the active scene updates every frame, the others take turns */
    if (tick < 4) [0, 1, 2].forEach(i => drawScene(i, dt));
    else if (active >= 0) { drawScene(active, dt); if (leaving < 0) drawScene((active + 1 + tick % 2) % 3, dt); }
    else { drawScene(tick % 3, dt); drawScene((tick + 1) % 3, dt); }
    fx.draw(comp, { res: [W, H], cur: cs, A: outs[0], B: outs[1], C: outs[2], b1, b2, ctr: centers, vert: vert ? 1 : 0, slant: (vert ? -.05 : .1) * (1 - e), bend, hot: 0, dpr: W / innerWidth });
    if (leaving >= 0 && leave >= 1) { const href = links[leaving].href + (leaving === 2 ? '?u=' + (u0 % 8).toFixed(3) : ''); leave = 0; leaving = -2; location.href = href; }
    if (leaving === -2) return;
    if (q.tick(ms)) { /* buffers follow the new scale on their own */ }
  }

  const fonts = Promise.race([document.fonts.load('800 90px Unbounded', 'Hg').catch(() => {}), new Promise(r => setTimeout(r, 2000))]);
  fonts.then(function start() {
    try { resize(); } catch (err) { console.error(err); return; }
    addEventListener('resize', resize);
    (function wait(n) { if (zoom.ready() < 1 && n < 900) return requestAnimationFrame(() => wait(n + 1)); root.classList.add('live'); GLX.loop(frame); })(0);
  });
  window.fx = { q, set active(i) { active = i; } };
})();
