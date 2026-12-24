/* Liquid metal: shapes -> surface-tension height + waves -> mirror shading. */
(function () {
  const NB = 14, ND = 48;
  const FIELD = `
uniform vec2 res,view;uniform vec4 box[${NB}];uniform float rad[${NB}],kk[${NB}];uniform vec4 drop[${ND}];uniform int nb,nd;
uniform sampler2D T;uniform vec4 tbox;uniform float melt,time,puddle;uniform vec4 pud;out vec4 o;
float smin(float a,float b,float k){float h=max(k-abs(a-b),0.)/k;return min(a,b)-h*h*k*.25;}
float n1(float x){float i=floor(x),f=fract(x);f=f*f*(3.-2.*f);return mix(fract(sin(i*127.1)*437.5),fract(sin((i+1.)*127.1)*437.5),f);}
float title(vec2 p){
  /* letters sag and stretch down like drips */
  float s=n1(p.x*.021+3.)*.65+n1(p.x*.06)*.35;
  float top=tbox.y,k=1.+melt*melt*(.35+3.4*s*s);
  p.x+=sin(p.y*.03+time*1.4)*5.*melt;
  vec2 q=vec2(p.x,top+(p.y-top)/k-melt*melt*tbox.w*.09*s);
  vec2 u=(q-tbox.xy)/tbox.zw,c=clamp(u,0.,1.);
  float d=texture(T,vec2(c.x,c.y)).r+length((u-c)*tbox.zw);
  return d*mix(1.,.8,melt)+pow(melt,4.)*tbox.w*.34;
}
void main(){
  vec2 p=vec2(gl_FragCoord.x,res.y-gl_FragCoord.y)/res*view;
  float d=title(p);
  if(puddle>.001){vec2 hs=pud.zw*vec2(sqrt(puddle),pow(puddle,.35));vec2 q=p-pud.xy;
    float r=hs.y*.98;q.y*=1.+.25*sin(p.x*.006+1.);vec2 b=abs(q)-hs+r;
    float w=length(max(b,0.))+min(max(b.x,b.y),0.)-r+11.*sin(p.x*.013+time*.8)*sin(p.x*.0071-time*.5)+6.*sin(p.x*.029-time*1.1+p.y*.02);
    d=smin(d,w,44.);}
  float dT=d;
  for(int i=0;i<nb;i++){vec2 q=abs(p-box[i].xy)-box[i].zw+rad[i];float b=length(max(q,0.))+min(max(q.x,q.y),0.)-rad[i];d=smin(d,b,kk[i]);}
  for(int i=0;i<nd;i++){float r=drop[i].z;d=smin(d,length(p-drop[i].xy)-r,clamp(r*1.7,6.,34.));}
  o=vec4(d,smoothstep(26.,-6.,dT),0,1);
}`;

  /* r: membrane height (1 = flat puddle), g,b: wave now and before */
  const SIM = `
uniform sampler2D S,F;uniform vec2 res,view,cur,vel;uniform float cell,force,damp,lamb;uniform vec4 poke;out vec4 o;
void main(){
  vec2 u=gl_FragCoord.xy/res,px=1./res;vec4 c=texture(S,u),
  l=texture(S,u-vec2(px.x,0)),r=texture(S,u+vec2(px.x,0)),d=texture(S,u-vec2(0,px.y)),t=texture(S,u+vec2(0,px.y));
  vec2 fi=texture(F,u).rg;float sd=fi.x,lm=lamb*mix(.5,1.,fi.y),m=smoothstep(cell*.7,-cell*.7,sd);
  float k=cell*cell/(lm*lm);
  float h=(l.r+r.r+d.r+t.r+k*4.*.5)/(4.+k*4.*.5)*m;
  float lap=l.g+r.g+d.g+t.g-4.*c.g;
  float w=(2.*c.g-c.b+lap*.22)*damp;
  vec2 p=vec2(u.x,1.-u.y)*view,e=p-cur;
  w+=force*exp(-dot(e,e)/190.);
  vec2 e2=p-poke.xy;w+=poke.z*exp(-dot(e2,e2)/(poke.w*poke.w));
  w*=mix(.93,1.,m);
  o=vec4(h,clamp(w,-3.,3.),c.g,1.);
}`;

  const SHADE = `
uniform sampler2D F,S,N,V;uniform vec2 res,view,simRes,par;uniform float time,frost,dpr,heat,lamb;uniform vec4 modes;uniform vec3 ground;uniform float camAsp;out vec4 o;
float bz(vec2 p){return texture(N,p).r;}
/* smooth (B-spline) lookup, otherwise the coarse grid shows up in the mirror */
vec4 cubic(sampler2D t,vec2 u,vec2 r){u=u*r-.5;vec2 f=fract(u);u-=f;
vec2 f2=f*f,f3=f2*f,w0=(1.-f)*(1.-f)*(1.-f)/6.,w1=(4.-6.*f2+3.*f3)/6.,w3=f3/6.,w2=1.-w0-w1-w3;
vec2 a=w0+w1,b=w2+w3,p0=(u-.5+w1/a)/r,p1=(u+1.5+w3/b)/r;
return mix(mix(texture(t,vec2(p1.x,p1.y)),texture(t,vec2(p0.x,p1.y)),a.x),mix(texture(t,vec2(p1.x,p0.y)),texture(t,vec2(p0.x,p0.y)),a.x),a.y);}
float bx(vec2 p,vec2 c,vec2 s,float b){vec2 q=abs(p-c)-s;return smoothstep(b,-b,max(q.x,q.y));}
vec3 studio(vec3 R,float b){
  vec2 p=R.xy/(1.+max(R.z,-.2));
  float e=.018+b*.35;
  vec3 c=mix(vec3(.05,.052,.06),vec3(.58,.59,.61),smoothstep(1.05,.0,length(p)));
  c+=vec3(1.35,1.32,1.26)*bx(p,vec2(-.2,.33),vec2(.36,.15),e);
  c+=vec3(.9,.95,1.05)*bx(p,vec2(.72,.02),vec2(.05,.55),e);
  c+=vec3(1.1,.9,.72)*bx(p,vec2(-.78,-.12),vec2(.035,.42),e);
  c*=1.-.82*bx(p,vec2(.16,-.52),vec2(.6,.1),e*2.);
  c*=1.-.7*bx(p,vec2(.4,.33),vec2(.1,.17),e*1.5);
  return c;
}
float ridge(float a,float s){return texture(N,vec2(a*.16+s,s)).r;}
vec3 sunset(vec3 R,float b){
  vec3 up=normalize(vec3(0,.62,.78));float h=dot(R,up),a=atan(R.x,-R.y+.6*R.z);
  vec3 c=mix(vec3(1.25,.36,.12),vec3(1.05,.55,.42),smoothstep(.0,.28,h));
  c=mix(c,vec3(.95,.74,.68),smoothstep(.2,.6,h));c=mix(c,vec3(.62,.66,.86),smoothstep(.65,1.,h));
  float cl=texture(N,vec2(a*.12+time*.004,h*.9)).r;c=mix(c,vec3(1.35,.62,.42),smoothstep(.52,.75,cl)*smoothstep(.05,.3,h)*.7);
  vec3 sd=normalize(vec3(.42,-.52,.42));float s=dot(R,sd);c+=vec3(4.,2.3,1.)*smoothstep(.992-b*.05,.996,s)+vec3(1.1,.4,.1)*pow(max(s,0.),14.);
  float m=.16*ridge(a,.3)-.02;c=mix(c,vec3(.25,.09,.14),smoothstep(m+.015+b*.2,m-.015-b*.2,h));
  c=mix(c,vec3(.09,.035,.07),smoothstep(.02,-.25,h));
  return c;
}
vec3 aurora(vec3 R,float b){
  vec3 up=normalize(vec3(0,.5,.86));float h=dot(R,up),a=atan(R.x,-R.y+.6*R.z);
  vec3 c=mix(vec3(.02,.07,.09),vec3(.012,.02,.05),smoothstep(0.,.9,h));
  for(int i=0;i<3;i++){float f=float(i);
    float x=a*.35+f*.31+.09*sin(a*2.+time*.25+f*2.);
    float w=texture(N,vec2(x*.5,time*.008+f*.3)).r;
    float rays=texture(N,vec2(a*1.6+f*.4+time*.012,.1+h*.05+f*.2)).b;
    float base=.12+.2*f+.32*(w-.5);
    float y=h-base;float band=smoothstep(-.03-b*.1,.03,y)*exp(-max(y,0.)*(5.-f))*(.25+1.5*rays*rays)*smoothstep(.32,.6,w);
    c+=band*mix(vec3(.12,1.5,.72),vec3(.75,.22,1.25),smoothstep(.0,.5,y))*1.25;}
  float m=.13*ridge(a,.7)-.01;c=mix(c,vec3(.006,.012,.016),smoothstep(m+.012,m-.012,h));
  c+=vec3(.05,.35,.25)*smoothstep(0.,-.5,h)*.35;
  return c;
}
vec3 camera(vec3 R,float b){vec2 p=R.xy/(1.+max(R.z,-.2));p*=.62;p.x/=camAsp;vec3 c=textureLod(V,p+.5,b*6.).rgb;c=c*c;return c*1.5+.03;}
vec3 env(vec3 R,float b){vec3 c=vec3(0);
  if(modes.x>.001)c+=modes.x*studio(R,b);if(modes.y>.001)c+=modes.y*sunset(R,b);
  if(modes.z>.001)c+=modes.z*aurora(R,b);if(modes.w>.001)c+=modes.w*camera(R,b);return c;}
vec2 cell2(vec2 p){vec2 i=floor(p),f=fract(p);float m=9.;vec2 g=vec2(0);for(int y=-1;y<=1;y++)for(int x=-1;x<=1;x++){vec2 e=vec2(x,y);
 vec2 q=fract(sin(vec2(dot(i+e,vec2(127.1,311.7)),dot(i+e,vec2(269.5,183.3))))*43758.5);float d=length(e+q-f);if(d<m){m=d;g=q;}}return g-.5;}
void main(){
  vec2 u=gl_FragCoord.xy/res;vec2 css=view/res;vec2 P=vec2(u.x,1.-u.y)*view;
  float sd=texture(F,u).r;
  /* floor */
  vec3 lum=ground;
  float g=texture(N,P*.0021).r-.5,gr=texture(N,P*.013).g-.5;
  vec3 bg=ground*(1.+g*.1+gr*.05);
  vec2 L=vec2(.45,-.9);
  float sA=texture(F,u+vec2(-9.,16.)/view).r,sB=texture(F,u+vec2(-26.,46.)/view).r;
  float sh=.55*exp(-max(sd,0.)/7.)+.4*smoothstep(16.,-14.,sA)+.25*smoothstep(42.,-30.,sB);
  bg*=1.-clamp(sh,0.,.86);
  float cau=texture(F,u+vec2(16.,-30.)/view).r;bg+=ground*.13*exp(-max(cau,0.)/16.)*smoothstep(0.,30.,sd);
  bg*=1.-.22*dot(u-.5,u-.5)*2.;
  vec3 c=bg;
  float aa=css.x*.8;
  float cov=smoothstep(aa,-aa,sd);
  if(cov>0.){
    vec2 e=1./simRes;vec2 pc=view/simRes;
    float hx1=cubic(S,u+vec2(e.x,0),simRes).r,hx0=cubic(S,u-vec2(e.x,0),simRes).r,hy1=cubic(S,u+vec2(0,e.y),simRes).r,hy0=cubic(S,u-vec2(0,e.y),simRes).r;
    float hs=cubic(S,u,simRes).r;vec2 gs=vec2(hx1-hx0,hy1-hy0)/(2.*pc);
    /* next to the rim the exact capillary profile is known: use it instead of the grid */
    vec2 fx=css*1.5/view;vec2 gd=vec2(texture(F,u+vec2(fx.x,0)).r-texture(F,u-vec2(fx.x,0)).r,texture(F,u+vec2(0,fx.y)).r-texture(F,u-vec2(0,fx.y)).r)/(3.*css);
    float lm=lamb*mix(.5,1.,texture(F,u).g),lam=lm*sqrt(2.);float he=1.-exp(min(sd,0.)/lam);vec2 ge=-gd*(1.-he)/lam;
    float w=smoothstep(1.,9.,-sd);float h=mix(he,hs,w);vec2 gh=mix(ge,gs,w);
    h=clamp(h,.004,.996);
    vec2 slope=gh*(lm*1.05)*(1.-h)/sqrt(h*(2.-h));
    float wx=cubic(S,u+vec2(e.x,0),simRes).g-cubic(S,u-vec2(e.x,0),simRes).g,wy=cubic(S,u+vec2(0,e.y),simRes).g-cubic(S,u-vec2(0,e.y),simRes).g;
    slope+=vec2(wx,wy)/(2.*pc)*2.6*smoothstep(0.,12.,-sd);
    /* a mirror is never perfectly still */
    vec2 q=P*.0032;slope+=(vec2(bz(q+vec2(time*.012,0)),bz(q+vec2(.5,time*.011)))-.5)*.34*(1.-frost)*(1.+heat);
    vec2 cr=cell2(P/11.)+cell2(P/27.+9.)*.8;slope+=cr*frost*.62;
    vec3 n=normalize(vec3(-slope,1.));
    vec3 vd=normalize(vec3((u-.5)*vec2(view.x/view.y,1.)*1.1+par*.12,-1.));
    vec3 R=reflect(vd,n);
    float rough=frost*.5;
    vec3 m=env(R,rough);
    if(R.z<.12)m=mix(m,ground*(.05+.5*smoothstep(-.1,-1.,R.z)),smoothstep(.02,-.6,R.z)*.85);
    m*=vec3(.93,.945,.96);
    m*=mix(.5,1.,smoothstep(0.,.32,h));
    m=mix(m,mix(vec3(dot(m,vec3(.33))),vec3(.62,.7,.78)*(.35+.8*n.z*dot(ground,vec3(.5))+.45*dot(cr,vec2(.6,.8))),.65),frost*.8);
    c=mix(c,m,cov);
  }
  c=c/(1.+max(max(c.r,max(c.g,c.b))-1.,0.)*.55);
  c=pow(max(c,0.),vec3(1./2.2));
  c+=(texelFetch(N,ivec2(gl_FragCoord.xy)&511,0).a-.5)*.018;
  o=vec4(c,1.);
}`;

  /* Signed distance (in css px) of whatever fn draws, via exact euclidean transform. */
  function sdfTexture(fx, w, h, fn, step = 2, pad = 40) {
    const W = Math.ceil((w + pad * 2) / step), H = Math.ceil((h + pad * 2) / step);
    const c = document.createElement('canvas'); c.width = W; c.height = H;
    const g = c.getContext('2d', { willReadFrequently: true }); g.scale(1 / step, 1 / step); g.translate(pad, pad); fn(g);
    const px = g.getImageData(0, 0, W, H).data, INF = 1e10, out = new Float64Array(W * H), inn = new Float64Array(W * H);
    for (let i = 0; i < W * H; i++) {
      const a = px[i * 4 + 3] / 255;
      out[i] = a >= 1 ? 0 : a <= 0 ? INF : Math.max(0, .5 - a) ** 2;
      inn[i] = a >= 1 ? INF : a <= 0 ? 0 : Math.max(0, a - .5) ** 2;
    }
    const N = Math.max(W, H), f = new Float64Array(N), v = new Uint16Array(N), z = new Float64Array(N + 1);
    function line(d, off, stride, n) {
      v[0] = 0; z[0] = -INF; z[1] = INF; f[0] = d[off];
      for (let q = 1, k = 0, s = 0; q < n; q++) {
        f[q] = d[off + q * stride];
        do { const r = v[k]; s = (f[q] - f[r] + q * q - r * r) / (q - r) / 2; } while (s <= z[k] && --k > -1);
        k++; v[k] = q; z[k] = s; z[k + 1] = INF;
      }
      for (let q = 0, k = 0; q < n; q++) { while (z[k + 1] < q) k++; const r = v[k]; d[off + q * stride] = f[r] + (q - r) ** 2; }
    }
    for (const d of [out, inn]) { for (let x = 0; x < W; x++) line(d, x, W, H); for (let y = 0; y < H; y++) line(d, y * W, 1, W); }
    const data = new Float32Array(W * H);
    for (let i = 0; i < data.length; i++) data[i] = (Math.sqrt(out[i]) - Math.sqrt(inn[i])) * step;
    /* soften the field so every corner is as round as surface tension would make it */
    const tmp = new Float32Array(W * H), R = 3;
    for (let pass = 0; pass < 2; pass++) for (const [src, dst, st, n, m, sm] of [[data, tmp, 1, W, H, W], [tmp, data, W, H, W, 1]])
      for (let j = 0; j < m; j++) for (let i = 0; i < n; i++) { let a = 0; for (let k = -R; k <= R; k++) a += src[j * sm + Math.min(n - 1, Math.max(0, i + k)) * st]; dst[j * sm + i * st] = a / (2 * R + 1); }
    const t = fx.texture({ data, w: W, h: H }, { mip: false, flip: false });
    t.pad = pad; t.box = (x, y) => [x - pad, y - pad, W * step, H * step];
    return t;
  }

  function make(fx) {
    const noise = fx.noiseTexture(512);
    const field = fx.program(FIELD, 'field'), sim = fx.program(SIM, 'sim'), shade = fx.program(SHADE, 'shade');
    const blank = document.createElement('canvas'); blank.width = blank.height = 2; const empty = fx.texture(blank);
    let F = null, A = null, B = null, simKey = '';
    const boxes = new Float32Array(NB * 4), rads = new Float32Array(NB), ks = new Float32Array(NB), drops = new Float32Array(ND * 4);
    return {
      NB, ND,
      render(s, W, H, scale, out = null, viewport) {
        const w = Math.round(W * scale), h = Math.round(H * scale), view = [s.w, s.h];
        if (!F || F.w !== w || F.h !== h) { F && F.free(); F = fx.target(w, h); }
        const cell = Math.max(2.5, Math.max(s.w, s.h) / 760), sw = Math.round(s.w / cell), sh = Math.round(s.h / cell);
        let fresh = false;
        if (simKey !== sw + 'x' + sh) { A && (A.free(), B.free()); A = fx.target(sw, sh); B = fx.target(sw, sh); simKey = sw + 'x' + sh; fresh = true; }
        const nb = Math.min(NB, s.boxes.length), nd = Math.min(ND, s.drops.length);
        for (let i = 0; i < nb; i++) { const b = s.boxes[i]; boxes.set([b.x, b.y, Math.max(b.hw, .1), Math.max(b.hh, .1)], i * 4); rads[i] = Math.min(b.r, b.hw, b.hh); ks[i] = b.k || 24; }
        for (let i = 0; i < nd; i++) { const d = s.drops[i]; drops.set([d.x, d.y, d.r, 0], i * 4); }
        fx.draw(field, { res: [w, h], view, box: boxes, rad: rads, kk: ks, drop: drops, nb, nd, T: s.title, tbox: s.tbox, melt: s.melt, puddle: s.puddle, pud: s.pud, time: s.time }, F);
        const it = fresh ? 420 : 12;
        for (let i = 0; i < it; i++) {
          fx.draw(sim, { S: A, F, res: [sw, sh], view, cell, lamb: s.lam, cur: s.cur, force: i < 2 ? s.force : 0, damp: s.damp ?? .992, poke: i === 0 && s.poke ? s.poke : [0, 0, 0, 1] }, B);
          [A, B] = [B, A];
        }
        fx.draw(shade, { res: [W, H], view, lamb: s.lam, simRes: [sw, sh], F, S: A, N: noise, V: s.video || empty, camAsp: s.camAsp || 1.6, time: s.time, frost: s.frost, heat: s.heat || 0, par: s.par || [0, 0], modes: s.modes, ground: s.ground }, out, viewport);
      },
    };
  }
  window.Mercury = { make, sdfTexture };
})();
