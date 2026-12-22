/* Black hole renderer: light rays are integrated through curved space per pixel. */
(function () {
  const TRACE = `
uniform vec2 res;uniform float yaw,boost,D,tanH,time,roll,tilt,P,spin,discOn;uniform vec2 aim;uniform sampler2D N;uniform int steps;
layout(location=0) out vec4 o;layout(location=1) out vec4 hit;
float hash(vec3 p){p=fract(p*vec3(.1031,.1030,.0973));p+=dot(p,p.yxz+33.33);return fract((p.x+p.y)*p.z);}
/* Planck radiation sampled at three wavelengths, T in kilokelvin */
vec3 planck(float T){vec3 l=vec3(.62,.53,.45);vec3 b=pow(l,vec3(-5.))/(exp(14.388/(l*T))-1.);return b/max(b.r,max(b.g,b.b));}
vec3 stars(vec3 d,float fw){
  vec3 a=abs(d);vec2 u;float f;
  if(a.x>a.y&&a.x>a.z){u=d.yz/a.x;f=d.x>0.?1.:2.;}else if(a.y>a.z){u=d.xz/a.y;f=d.y>0.?3.:4.;}else{u=d.xy/a.z;f=d.z>0.?5.:6.;}
  vec3 c=vec3(0);
  for(int k=0;k<2;k++){
    float s=k==0?26.:70.;vec2 g=u*s,i=floor(g);float h=hash(vec3(i,f+float(k)*9.));
    if(h>.72){vec2 q=vec2(hash(vec3(i,f+20.)),hash(vec3(i,f+40.)))*.6+.2;float r=length(g-i-q);
      float m=(pow((h-.72)/.28,7.)*4.+.1)*smoothstep(1.4,.25,fw*s);c+=m*exp(-r*r*(k==0?420.:95.))*planck(mix(3.2,12.,hash(vec3(i,f+60.))));}
  }
  vec2 e=vec2(atan(d.z,d.x)/6.2832,d.y*.5);
  float band=exp(-pow((d.y+.35*d.x+.12)*3.2,2.));
  float n=texture(N,e*vec2(2.,1.6)).r,n2=texture(N,e*vec2(4.,3.)+.3).b;
  c+=band*(vec3(.09,.085,.11)*smoothstep(.35,.8,n)-.05*smoothstep(.5,.85,n2));
  return max(c,0.);
}
vec4 disc(vec3 p,vec3 v,vec3 n){
  float r=length(p);if(r<2.55||r>8.2)return vec4(0);
  vec3 x=normalize(cross(n,vec3(0,0,1))),y=cross(n,x);
  float ph=atan(dot(p,y),dot(p,x));
  float w=1.9*pow(r,-1.5)*spin;
  /* two overlapping time windows, so shear never winds up forever */
  float T=9.,t0=mod(time,T),t1=mod(time+T*.5,T),k=abs(t0/T*2.-1.);
  float a0=(ph-w*t0)/6.2832,a1=(ph-w*t1)/6.2832;
  vec2 lr=vec2(r*.17,r*.42);
  float d0=textureLod(N,vec2(a0*2.+lr.x*.35,lr.y),1.).b*.6+textureLod(N,vec2(a0*3.,lr.y*2.7),0.).r*.55;
  float d1=textureLod(N,vec2(a1*2.+lr.x*.35+.4,lr.y+.37),1.).b*.6+textureLod(N,vec2(a1*3.+.2,lr.y*2.7+.1),0.).r*.55;
  float den=mix(d0,d1,k);
  float ring=textureLod(N,vec2(.5,r*.55),0.).g;
  den=smoothstep(.34,.92,den*(.62+.75*ring));
  float edge=smoothstep(2.6,3.15,r)*(1.-smoothstep(4.6,8.1,r));
  float beta=sqrt(.5/(r-1.));vec3 vel=normalize(cross(n,p))*beta*sign(spin);
  float g=sqrt(1.-1./r)*sqrt(1.-beta*beta)/(1.-dot(vel,-normalize(v)))*1.15;
  float T0=pow(3./r,.75);
  vec3 col=planck(6.2*T0*g);
  float I=2.3*pow(T0,3.)*pow(g,3.2);
  float alpha=clamp(edge*(den*1.25+.12),0.,1.);
  return vec4(col*I*alpha*(.35+den),alpha*.93);
}
void main(){
  vec2 uv=(gl_FragCoord.xy*2.-res)/min(res.x,res.y)+aim;
  vec3 rd=normalize(vec3(uv*tanH,-1.));
  float cy=cos(yaw),sy=sin(yaw);rd.xz=vec2(cy*rd.x-sy*rd.z,sy*rd.x+cy*rd.z);
  /* a falling observer sees the sky crowd forward (aberration) */
  float bt=boost*sqrt(1./D),cz=-rd.z,cs=(cz-bt)/(1.-bt*cz);
  rd=vec3(length(rd.xy)>1e-5?normalize(rd.xy)*sqrt(max(1.-cs*cs,0.)):vec2(0),-cs);
  /* what a hovering observer sees: radial part shrinks near the horizon */
  rd.z*=sqrt(max(1.-1./D,.0004));rd=normalize(rd);
  vec3 n=normalize(vec3(sin(roll)*cos(tilt),cos(roll)*cos(tilt),sin(tilt)));
  vec3 p=vec3(0,0,D),v=rd;float h2=dot(cross(p,v),cross(p,v));
  vec3 acc=vec3(0);float tr=1.;vec2 pl=vec2(0);float got=0.,planeTr=0.;bool cap=false;
  float s0=dot(p,n);
  for(int i=0;i<steps;i++){
    float r2=dot(p,p),r=sqrt(r2);
    if(r<1.01){cap=true;break;}
    if(r>max(20.,D+1.)&&dot(p,v)>0.)break;
    float dt=clamp(.16*(r-.85),.035,2.2);
    v-=1.5*h2*p/(r2*r2*r)*dt;
    vec3 q=p+v*dt;float s1=dot(q,n);
    if(s0*s1<0.&&discOn>0.&&tr>.02){vec4 c=disc(mix(p,q,s0/(s0-s1)),v,n)*vec4(vec3(discOn),discOn);acc+=tr*c.rgb;tr*=1.-c.a;}
    if(got<.5&&p.z>-P&&q.z<=-P){pl=mix(p.xy,q.xy,(p.z+P)/(p.z-q.z));got=1.;planeTr=tr;}
    p=q;s0=s1;
  }
  vec3 dir=normalize(v);float fw=length(fwidth(dir));
  if(!cap)acc+=tr*stars(dir,fw)*min(4.,inversesqrt(1.-1./D));
  o=vec4(acc,1.);hit=vec4(pl,cap&&got<.5?0.:got,planeTr);
}`;

  const TUNNEL = `
uniform vec2 res;uniform float time,depth,flash;uniform sampler2D N,L;layout(location=0) out vec4 o;
layout(location=1) out vec4 hit;
void main(){
  vec2 uv=(gl_FragCoord.xy*2.-res)/min(res.x,res.y);
  uv+=.12*vec2(sin(time*.31+depth*3.),cos(time*.23+depth*2.));
  float r=length(uv)+1e-4,a=atan(uv.y,uv.x);vec3 c=vec3(0);
  for(int k=0;k<3;k++){
    float fk=float(k);
    float z=(.55+fk*.38)/r;
    float an=a+.35*sin(z*.22+fk*1.7+time*.1)+z*.045*(mod(fk,2.)*2.-1.)+time*.03*(fk-1.5);
    float zz=z*.2+depth*(2.6+fk*.6)+fk*.31+time*.035;
    vec2 tuv=vec2(an/6.28318*(2.+fk),zz);
    float seam=6.28318;
    vec2 gx=vec2(1./(6.28318*r)*(2.+fk),z/r*.2)*2./min(res.x,res.y);
    float t=textureGrad(L,tuv,vec2(gx.x,0),vec2(0,gx.y)).r;
    float wisps=textureGrad(N,vec2(an/6.28318*4.,zz*.35+fk*.2),vec2(gx.x,0),vec2(0,gx.y*.35)).b;
    float fog=exp(-z*.16)*smoothstep(.0,.35,r);
    float heat=clamp(1.05-z*.2+.3*sin(zz*2.),0.,1.);
    vec3 hue=mix(vec3(1.4,.16,.05),vec3(.45,.62,1.5),smoothstep(.15,.95,heat));
    c+=hue*(t*(.62-.17*fk)+pow(wisps,9.)*.35)*fog*smoothstep(2.6,.5,r);
  }
  float g=flash;
  c+=vec3(1.,.96,.92)*(g*g*26.*exp(-r*mix(26.,.9,g))+smoothstep(.55,1.,g)*4.);
  o=vec4(c,1.);hit=vec4(0);
}`;

  const FINAL = `
uniform vec2 res;uniform sampler2D C,H,B,TX,N;uniform float time,pull,swirl,invert,fade,textOn,bloomAmt;uniform vec2 plane;uniform float halfMin;out vec4 o;
vec3 aces(vec3 x){return clamp((x*(2.51*x+.03))/(x*(2.43*x+.59)+.14),0.,1.);}
void main(){
  vec2 u=gl_FragCoord.xy/res;
  vec3 c=texture(C,u).rgb;
  vec4 h=texture(H,u);
  vec4 t=vec4(0);
  /* free fall runs backwards: which spot of the page has arrived here by now? */
  float r=length(h.xy)+1e-4,ph=atan(h.y,h.x);
  float fing=1.+.42*sin(ph*3.+1.3)*sin(ph*5.+.4)+.12*sin(ph*17.);
  float r0=pow(pow(r,1.5)+pull*fing,.66667);
  float a0=ph+swirl*log(r0/r);
  vec2 src=vec2(cos(a0),sin(a0))*r0;
  vec2 tu=src/plane*.5+.5;
  vec4 s=texture(TX,tu);
  if(h.z>.98&&textOn>0.&&all(greaterThan(tu,vec2(0)))&&all(lessThan(tu,vec2(1))))t=s*h.w*textOn*smoothstep(.1,.9,r);
  float squeeze=clamp(r0/r-1.,0.,3.);
  c+=texture(B,u).rgb*bloomAmt;
  c=aces(c*1.05);
  c=pow(c,vec3(1./1.12));
  vec3 ink=mix(vec3(.95,.94,.92),vec3(1.,.5,.2),smoothstep(.15,1.6,squeeze));
  c=mix(c,ink,t.a);
  vec3 inv=vec3(.965,.96,.95)-c*vec3(.95,.955,.96);
  c=mix(c,inv,invert);
  vec2 q=u-.5;c*=1.-dot(q,q)*.5*(1.-invert);
  c+=(texelFetch(N,ivec2(gl_FragCoord.xy)&511,0).a-.5)*.022;
  o=vec4(mix(c,vec3(invert),fade),1.);
}`;

  function make(fx, { mini = false } = {}) {
    const noise = fx.noiseTexture(512);
    const trace = fx.program(TRACE, 'trace'), tunnel = fx.program(TUNNEL, 'tunnel'), final = fx.program(FINAL, 'final');
    const bloom = fx.bloom();
    let buf = null;
    const blank = document.createElement('canvas'); blank.width = blank.height = 2;
    const empty = fx.texture(blank);
    return {
      noise,
      /* s: see page.js for the fields */
      render(s, W, H, scale, out = null, viewport) {
        const w = Math.round(W * scale), h = Math.round(H * scale);
        if (!buf || buf.w !== w || buf.h !== h) { buf && buf.free(); buf = fx.target(w, h, { count: 2 }); }
        const inTunnel = s.tunnel > 0;
        if (inTunnel) fx.draw(tunnel, { res: [w, h], time: s.time, depth: s.depth, flash: s.flash, N: noise, L: s.letters || empty }, buf);
        else fx.draw(trace, {
          res: [w, h], D: s.D, boost: s.boost || 0, yaw: s.yaw || 0, tanH: s.tanH, time: s.time, roll: s.roll, tilt: s.tilt, P: s.P, spin: s.spin ?? 1,
          discOn: s.disc ?? 1, aim: s.aim || [0, 0], N: noise, steps: mini ? 64 : 100,
        }, buf);
        const b = bloom.run(buf.texs[0], w, h, 0.55);
        const m = Math.min(W, H), half = s.tanH * (s.textD + s.P);
        fx.draw(final, {
          res: [W, H], C: buf.texs[0], H: buf.texs[1], B: b, TX: s.text || empty, N: noise, time: s.time,
          pull: s.pull || 0, swirl: s.swirl ?? 0.8, invert: s.invert || 0, fade: s.fade || 0,
          textOn: inTunnel ? 0 : (s.textOn ?? 0), bloomAmt: 0.16, plane: [half * W / m, half * H / m],
        }, out, viewport);
      },
    };
  }
  window.BlackHole = { make };
})();
