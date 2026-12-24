/* Eight worlds, each nested inside the previous one. Scene k+1 sits in the very centre of scene k,
   S[k] times smaller, so zooming is one continuous motion and world 7 contains world 0 again. */
(function () {
  const HEAD = `
uniform vec2 res;uniform float s,time,F,seed,roll;uniform sampler2D N;out vec4 o;
#define PI 3.14159265
float h1(float n){return fract(sin(n*127.1)*43758.5453);}
float h2(vec2 p){vec3 q=fract(vec3(p.xyx)*.1031);q+=dot(q,q.yzx+33.33);return fract((q.x+q.y)*q.z);}
vec2 h22(vec2 p){vec3 q=fract(vec3(p.xyx)*vec3(.1031,.1030,.0973));q+=dot(q,q.yzx+33.33);return fract((q.xx+q.yz)*q.zy);}
mat2 rot(float a){float c=cos(a),d=sin(a);return mat2(c,d,-d,c);}
float ns(vec2 p){return texture(N,p).r;}float rg(vec2 p){return texture(N,p).b;}
float px;
/* stars that keep streaming outwards at any zoom depth */
vec3 warpStars(vec2 u,float L){vec3 c=vec3(0);
  for(int i=0;i<6;i++){float x=L*.42+float(i)/6.,k=fract(x),id=floor(x)*6.+float(i);
    vec2 g=u*exp2(mix(4.6,.4,k))+id*7.3,c0=floor(g);float h=h2(c0+id);
    if(h>.72){vec2 q=.2+.6*h22(c0+id);float d=length(g-c0-q)*exp2(-mix(4.6,.4,k))*min(res.x,res.y)*.5;
      c+=exp(-d*d/(.5+1.6*k))*sin(PI*k)*pow((h-.72)/.28,2.5)*3.*mix(vec3(1.,.8,.6),vec3(.65,.8,1.),h1(h*91.));}}
  return c;}
vec4 scene(vec2 p);
void main(){vec2 uv=(gl_FragCoord.xy*2.-res)/min(res.x,res.y);uv=rot(roll)*uv;px=2.*s/min(res.x,res.y);o=scene(uv*s);}
`;

  const GALAXY = `
vec4 scene(vec2 p){
  float near=1.-smoothstep(.12,1.5,s);
  vec2 g0=rot(.5)*p+rot(.5)*vec2(.42,.16)*near;
  vec2 g=vec2(g0.x,g0.y/.5);
  float r=length(g),a=atan(g.y,g.x);
  vec2 w=rot(time*.012)*g;
  float n1=ns(w*.55+seed*.13),n2=ns(w*1.6+.3),n3=rg(w*1.1+.6),n4=ns(w*5.);
  float sp=a*2.+log(r+.03)*5.2-time*.024;
  float arm=pow(.5+.5*cos(sp+(n1-.5)*2.6),3.2),arm2=pow(.5+.5*cos(sp*1.+2.2+(n2-.5)*3.),4.);
  float disk=exp(-r*2.5)*smoothstep(1.75,.7,r);
  vec3 blue=mix(vec3(.32,.5,1.25),vec3(.55,.36,1.2),h1(seed+3.)),gold=vec3(1.35,.86,.46);
  vec3 c=disk*(mix(gold,blue,smoothstep(.06,.55,r))*(.05+3.3*arm*(.3+n2*1.2)*(.45+n4)));
  c+=disk*arm2*.55*blue;
  c+=vec3(1.7,.35,.55)*disk*arm*smoothstep(.62,.8,n4)*smoothstep(.12,.35,r)*2.4*smoothstep(.05,.6,s);
  float dust=smoothstep(.42,.8,n3)*pow(.5+.5*cos(sp+1.1+(n1-.5)*3.),2.)*smoothstep(.04,.2,r);
  c*=1.-.85*dust;
  float b=length(g0*vec2(1.,1.55));c+=gold*(exp(-b*17.)*2.6+exp(-b*6.)*.3);
  /* single stars inside the disc */
  for(int i=0;i<2;i++){float k=i==0?46.:110.;vec2 q=w*k,ci=floor(q);float h=h2(ci+seed);vec2 j=h22(ci+3.);
    float d=length((q-ci-.15-.7*j)/k*vec2(1.,.5))/(max(px,.0011*smoothstep(0.,.5,s))+1e-6);
    c+=step(.62,h)*exp(-d*d*.7)*(disk*1.7*(.15+1.6*arm)+.03)*smoothstep(.02,.5,s)*mix(vec3(1.,.8,.6),vec3(.7,.85,1.2),j.x)*1.2;}
  float deep=smoothstep(.02,.32,s);
  c*=mix(.1,1.,deep);
  c+=warpStars(p/s,-log(s))*mix(1.,.55,deep)+vec3(.006,.008,.018);
  float m=smoothstep(2.62,2.25,length(p))*smoothstep(.06,.3,F);
  return vec4(c*m,m);
}`;

  const PLANET = `
float hgt(vec2 q){float h=ns(q*.16+vec2(.21,.37)+seed*.17)*.62+ns(q*.55+.2)*.27+ns(q*2.1)*.12+(ns(q*8.)-.5)*.07+(ns(q*33.)-.5)*.03;return h+.2*exp(-dot(q,q)*5.);}
vec4 scene(vec2 p){
  float R=.82,r=length(p),bgA=smoothstep(.3,.85,F);
  vec3 L=normalize(vec3(-.8,.5,-.06));
  float m=smoothstep(R+px,R-px,r);
  vec3 bg=warpStars(p/s,-log(s)+3.)*.8;
  float side=dot(p/max(r,.001),L.xy);
  float gl=exp(-max(r-R,0.)*13.)*smoothstep(-.35,.95,side);
  bg+=vec3(.16,.42,1.1)*gl*1.5+vec3(.5,.75,1.2)*exp(-max(r-R,0.)*60.)*smoothstep(-.1,.8,side);
  float sun=length(p-vec2(-1.62,1.02));bg+=vec3(1.3,1.1,.9)*(.028/(sun*sun+.004))*smoothstep(R-.02,R+.12,r);
  vec3 c=vec3(0);
  if(m>0.){
    float rr=min(r/R,.9999);vec3 n=vec3(p/R,sqrt(1.-rr*rr));float ndl=dot(n,L);
    float lens=rr>.001?asin(rr)/rr:1.;
    vec2 q0=p/R*lens,q=q0+vec2(.55,.12)*smoothstep(.45,3.,s)*2.;
    float h=hgt(q),e=.012+px*2.,hx=hgt(q+vec2(e,0)),hy=hgt(q+vec2(0,e));
    float land=smoothstep(.5,.506,h);
    float bump=dot(vec2(hx-h,hy-h)/e,normalize(L.xy));
    vec3 sea=mix(vec3(.006,.03,.085),vec3(.02,.12,.17),smoothstep(.4,.5,h));
    vec3 ld=mix(vec3(.055,.085,.035),vec3(.27,.2,.125),smoothstep(.52,.72,h+.25*(ns(q*1.3+.7)-.5)));
    ld=mix(ld,vec3(.75),smoothstep(.72,.82,h+.35*abs(q.y)));
    float day=smoothstep(-.09,.42,ndl);
    c=mix(sea,ld*(1.-clamp(bump*1.1*land,-.6,.7)),land)*day*2.1;
    vec3 hv=normalize(L+vec3(0,0,1));c+=(1.-land)*vec3(1.2,.95,.7)*pow(max(dot(n,hv),0.),60.)*day*1.2;
    /* night lights */
    float night=smoothstep(.06,-.12,ndl);
    float town=smoothstep(.55,.8,ns(q*1.1+.45));
    float web=pow(rg(q*2.6+.1),9.)*2.4+pow(rg(q*9.+.3),10.)*2.;
    float li=land*town*web*.9+land*pow(ns(q*21.),7.)*town*7.;
    float cd=length(q0);
    float star=pow(abs(cos(atan(q0.y,q0.x)*4.+ns(q0*3.)*3.)),40.)*exp(-cd*13.);
    li+=exp(-cd*cd*420.)*1.7+exp(-cd*15.)*(pow(rg(q0*7.+.2),7.)*5.+star*1.1);
    li+=exp(-cd*24.)*pow(rg(q0*31.),6.)*4.;
    c+=vec3(1.5,.82,.34)*li*night;
    c+=vec3(.012,.02,.05)*night;
    /* clouds thin out as we descend through them */
    vec2 cq=q*.42+vec2(time*.0016,0);float cl=ns(cq+.12*ns(cq*2.))*.7+ns(cq*4.)*.36;
    cl=smoothstep(.52,.78,cl)*smoothstep(.05,.5,s)*(1.-.75*exp(-cd*cd*30.));
    float csh=smoothstep(.52,.78,ns(cq+.004)*.7+ns(cq*4.+.012)*.36);
    c=mix(c,vec3(1.,.98,.95)*(day*1.75*(1.-.35*(csh-cl))+.012),cl*.92);
    float term=exp(-pow((ndl-.03)*7.,2.));c+=vec3(.55,.16,.05)*term*(.12+cl*.5);
    float fr=pow(1.-n.z,2.6);c+=vec3(.2,.5,1.25)*fr*smoothstep(-.25,.7,ndl)*1.4;
  }
  c=mix(bg,c,m);
  float al=max(m,bgA);
  if(F<1.)c=c*al+ (1.-al)*vec3(.16,.42,1.1)*gl*F;
  return vec4(c,al);
}`;

  const CITY = `
const float C=.17,G=-.72;
float river(vec2 q){return abs(q.y-1.25-.55*sin(q.x*.75+.4)-.16*sin(q.x*2.1))-.2;}
float top(vec2 id){if(id==vec2(0))return 0.;if(river(id*C)<.09)return G+.001;float h=h2(id+17.+seed);float d=length(id);
  if(h2(id+5.)<.1)return G+.001;
  float v=mix(-.62,-.22,h)+(h>.86?.42*h1(h*77.):0.);v+=.12*exp(-d*.12);return max(abs(id.x)<=1.&&abs(id.y)<=1.?min(v,-.1):v,G+.05);}
vec2 half_(vec2 id){return id==vec2(0)?vec2(.066):vec2(.045)+.02*h22(id+2.);}
vec3 ground(vec2 q){
  float rv=river(q);
  if(rv<.02){float w=texture(N,q*vec2(3.,9.)+vec2(time*.004,0)).r;vec3 k=vec3(.006,.011,.022)+vec3(.9,.45,.16)*exp(rv*26.)*smoothstep(.45,.8,w)*.5;
    float br=min(abs(mod(q.x+.6,1.7)-.85),9.);k=mix(k,vec3(.1,.07,.05)+vec3(1.4,.75,.3)*exp(-pow((abs(br)-.02)*220.,2.))*step(.6,fract(q.y*22.)),smoothstep(.026,.022,br));
    return k+vec3(1.,.6,.25)*exp(-pow((rv-.005)*140.,2.))*step(.55,fract(q.x*16.))*.8;}
  vec2 id=floor(q/C+.5),f=q-id*C;vec2 a=abs(f);vec3 c=vec3(.014,.015,.022);
  bool park=top(id)<G+.01;float edge=C*.5;
  float road=max(a.x,a.y);
  if(road<.066){c=park?mix(vec3(.01,.035,.018),vec3(.03,.075,.03),ns(q*9.)):vec3(.03,.028,.03);
    if(park){vec2 g=q*46.,i=floor(g);float d=length(g-i-.3-.4*h22(i));c+=vec3(.03,.075,.03)*smoothstep(.42,.1,d);c+=vec3(1.3,.8,.35)*exp(-dot(f,f)*2600.)*1.6;}}
  else{
    vec2 u=edge-a;                               /* distance to the middle of each street */
    c+=vec3(.05)*step(abs(u.x),.0012)*step(.5,fract(q.y*55.))*step(.066,a.x)+vec3(.05)*step(abs(u.y),.0012)*step(.5,fract(q.x*55.));
    /* cars: white one way, red the other */
    for(int ax=0;ax<2;ax++){vec2 w=ax==0?q:q.yx;float ln=floor(w.y/C);float off=w.y-(ln+.5)*C;if(abs(off)>.018)continue;
      float dir=off>0.?1.:-1.;float row=ln*2.+(dir>0.?1.:0.)+float(ax)*91.;
      float x=w.x*dir*9.-time*(.35+.35*h1(row))+h1(row*3.)*40.,i=floor(x);
      if(h1(i*1.7+row)>.42){float d=(fract(x)-.5)/9.;float y=abs(abs(off)-.0085);
        c+=(dir>0.?vec3(1.7,1.5,1.2):vec3(1.7,.12,.06))*exp(-(d*d*40000.+y*y*90000.))*2.2+(dir>0.?vec3(.4,.35,.25):vec3(.3,.03,.02))*exp(-(d*d*3500.+y*y*9000.));}}
    vec2 l=vec2(mod(q.x+C*.25,C*.5)-C*.25,mod(q.y+C*.25,C*.5)-C*.25);
    vec2 cr=vec2(a.x-.071,l.y),cr2=vec2(l.x,a.y-.071);
    c+=vec3(1.5,.72,.26)*(exp(-dot(cr,cr)*9000.)*1.1+exp(-dot(cr2,cr2)*9000.)*1.1+exp(-dot(cr,cr)*700.)*.24+exp(-dot(cr2,cr2)*700.)*.24);
  }
  return c;
}
vec4 scene(vec2 p){
  float Z=s*1.25;vec3 ro=vec3(0,0,Z),rd=normalize(vec3(p,-Z));
  float t=Z>.42?(Z-.42)/-rd.z:0.,tg=(Z-G)/-rd.z;
  vec3 c=vec3(0);bool hit=false;
  vec2 q=ro.xy+rd.xy*t;vec2 id=floor(q/C+.5),st=sign(rd.xy)+step(abs(rd.xy),vec2(1e-6));
  vec2 inv=1./max(abs(rd.xy),1e-6);vec2 tm=t+(C*.5-(q-id*C)*st)*inv;
  for(int i=0;i<30;i++){
    float tp=top(id);vec2 hs=half_(id);vec3 b0=vec3(id*C-hs,G),b1=vec3(id*C+hs,tp);
    vec3 iv=1./(rd+vec3(1e-7));vec3 ta=(b0-ro)*iv,tb=(b1-ro)*iv,mn=min(ta,tb),mx=max(ta,tb);
    float n=max(mn.x,max(mn.y,mn.z)),f=min(mx.x,min(mx.y,mx.z));
    if(tp>G+.01&&n<f&&n>0.){
      vec3 h=ro+rd*n;hit=true;t=n;vec2 l=h.xy-id*C;float r=h2(id+9.);
      if(n==mn.z){ /* roof */
        vec2 e=hs-abs(l);float ed=min(e.x,e.y);
        c=mix(vec3(.03,.034,.05),vec3(.055,.05,.055),r)*(1.+.5*(ns(h.xy*7.)-.5));
        c+=vec3(.05,.055,.07)*smoothstep(.0045,.003,ed);
        if(id!=vec2(0)){
          vec2 g=l*62.,gi=floor(g);if(h2(gi+id*3.)>.78&&ed>.012){vec2 k=abs(fract(g)-.5);c+=vec3(.06,.065,.08)*step(max(k.x,k.y),.34);}
          if(r>.93)c+=vec3(.05,.9,1.)*.75*smoothstep(.002,-.002,length(max(abs(l)-vec2(.02,.012),0.))-.003);
          if(tp>.02)c+=vec3(2.,.12,.08)*exp(-dot(l,l)*16000.)*(.5+.5*sin(time*3.+r*20.))*2.;
          if(r<.12){float rr=length(l);c+=vec3(.5,.42,.2)*(smoothstep(.0016,.0,abs(rr-.024)));}
        }
        c+=vec3(.35,.16,.05)*exp(-(tp-G)*9.)*.35;
      }else{ /* facade */
        bool sx=n==mn.x;float u=sx?l.y:l.x;vec2 g=vec2(u*150.,(h.z-tp)*95.),gi=floor(g),k=abs(fract(g)-.5);
        float w=h2(gi+id*13.+(sx?5.:0.));float win=step(k.x,.33)*step(k.y,.3);
        float aa=clamp(1.6-px*150.*1.4,0.,1.);
        vec3 wc=mix(vec3(1.5,.82,.36),vec3(.75,.95,1.3),step(.82,h2(gi+3.)));
        c=vec3(.018,.02,.03);c+=mix(vec3(.2,.12,.06)*.8,wc*win*step(.52+.3*r,w)*(.35+1.1*h1(w*33.)),aa);
        c+=vec3(.55,.25,.08)*exp(-(h.z-G)*9.)*.55;
      }
      break;
    }
    float nt=min(tm.x,tm.y);if(nt>tg)break;
    if(tm.x<tm.y){tm.x+=C*inv.x;id.x+=st.x;}else{tm.y+=C*inv.y;id.y+=st.y;}
  }
  if(!hit){vec3 h=ro+rd*tg;c=ground(h.xy);t=tg;}
  float dep=ro.z+rd.z*t;
  vec2 hq=(ro+rd*t).xy;c*=mix(1.,.22+1.7*smoothstep(.3,.72,ns(hq*.085+seed*.2)),smoothstep(1.,5.,length(hq))*.85);
  c+=vec3(.12,.055,.03)*smoothstep(0.,-.72,dep)*.3;
  float d=length(p);
  c+=vec3(1.1,.5,.18)*.045*smoothstep(1.2,8.,s);          /* seen from orbit the streets blur into a glow */
  float m=smoothstep(7.,2.7,d)*smoothstep(.22,.62,F);
  return vec4(c*m,m);
}`;

  /* The eye is shared: world 4 draws it close up, world 3 uses it for the second eye. */
  const EYE = `
const vec3 SKIN=vec3(.62,.34,.23);
float yUp(float x,float op){return .74*op*(1.-pow(min(abs(x+.05)/1.32,1.),2.3))-.12*(1.-op);}
float yLo(float x){return -.56*(1.-pow(min(abs(x-.04)/1.3,1.),2.1));}
vec4 eyeball(vec2 e,float op,float pup,float q){
  float in_=smoothstep(q,-q,e.y-yUp(e.x,op))*smoothstep(-q,q,e.y-yLo(e.x))*step(abs(e.x),1.27);
  if(in_<=0.)return vec4(0);
  float r=length(e),a=atan(e.y,e.x);
  vec3 c=vec3(.66,.6,.57)*(1.-.3*smoothstep(.55,1.3,abs(e.x)));
  float v=rg(e*.42+.3);c=mix(c,vec3(.55,.1,.08),smoothstep(.8,.97,v)*smoothstep(.62,1.1,abs(e.x))*.7);
  c=mix(c,vec3(.6,.22,.2),smoothstep(.98,1.2,-e.x));
  float I=.6;
  if(r<I+.05){
    float x=r/I;vec3 k1=.5+.5*cos(6.28*(h1(seed+1.)*.35+.32+vec3(0,.12,.28)));vec3 outer=mix(vec3(.08,.3,.34),k1*.42,step(.5,seed)),inner=vec3(.72,.38,.08);
    float lod=log2(max(px*512.*.6,1.));
    float f1=textureLod(N,vec2(a/6.2832*5.,r*.22),lod).b,f2=textureLod(N,vec2(a/6.2832*11.,r*.5+.3),lod).r,f3=textureLod(N,vec2(a/6.2832*23.,r*.9),lod).b;
    float fib=pow(f1,1.7)*.95+f2*.5+pow(f3,3.)*.55;
    float col=smoothstep(.36,.6,x+(f2-.5)*.34);
    vec3 ir=mix(inner,outer,col)*(.18+1.75*fib*fib);
    ir+=inner*.55*exp(-pow((x-.5-(f1-.5)*.2)*11.,2.));
    ir*=1.-.7*smoothstep(.62,.85,textureLod(N,vec2(a/6.2832*3.,r*.7+.6),lod).g)*smoothstep(.5,.7,x);
    ir*=1.+.9*smoothstep(.0,-1.,(e.x*.5+e.y)/I)*x;
    ir*=smoothstep(1.02,.8,x);
    ir*=smoothstep(pup-.012,pup+.05,r+(f1-.5)*.03);
    c=mix(c,ir*1.25,smoothstep(I+.03,I-.03,r));
  }
  float up=yUp(e.x,op)-e.y,lo=e.y-yLo(e.x);
  c*=.22+.78*smoothstep(0.,.36,up);c*=.6+.4*smoothstep(0.,.12,lo);
  /* the skylight and its cross bar mirrored on the cornea */
  vec2 g=rot(.13)*(e-vec2(-.21,.25));g/=vec2(.17,.14);g+=g*dot(g,g)*.08;
  float w=smoothstep(1.06,.94,max(abs(g.x),abs(g.y)))*smoothstep(.05,.1,abs(g.x))*smoothstep(.05,.1,abs(g.y));
  c+=vec3(.75,.95,1.4)*w*1.15*step(r,.75);
  c+=vec3(1.5,1.,.6)*exp(-dot(e-vec2(.27,-.2),e-vec2(.27,-.2))*900.)*1.1;
  c+=vec3(.8,.7,.65)*exp(-lo*lo*3000.)*.35*step(abs(e.x),1.1);
  return vec4(c,in_);
}
float lashes(vec2 e,float op){
  float m=0.;
  for(int i=0;i<26;i++){float t=float(i)/25.,j=h1(t*31.+2.),x0=mix(-1.08,1.2,t),y0=yUp(x0,op);
    float len=(.3+.2*j)*mix(.65,1.15,t);vec2 d=e-vec2(x0,y0);float k=d.y/len;
    if(k<0.||k>1.)continue;float cx=(x0*.36+(j-.5)*.16)*k*k*1.1+x0*.05*k;
    m=max(m,smoothstep(.0035+px*.7,-px*.7,abs(d.x-cx)-.017*(1.-k)));}
  for(int i=0;i<18;i++){float t=float(i)/17.,j=h1(t*17.+5.),x0=mix(-.8,1.12,t),y0=yLo(x0);
    float len=.13+.09*j;vec2 d=e-vec2(x0,y0);float k=-d.y/len;
    if(k<0.||k>1.)continue;float cx=(x0*.13+(j-.5)*.08)*k*k;
    m=max(m,smoothstep(.002+px*.7,-px*.7,abs(d.x-cx)-.009*(1.-k))*.8);}
  return m;
}`;

  const WINDOW = EYE + `
float face(vec2 f){
  float d=dot(f/vec2(.8,1.06),f/vec2(.8,1.06));float h=.62*sqrt(max(1.-d,0.));
  float ny=smoothstep(.22,-.26,f.y);
  h+=.17*ny*smoothstep(-.37,-.28,f.y)*exp(-pow(f.x/(.055+.045*ny),2.));
  h+=.07*exp(-dot(f-vec2(0,-.25),f-vec2(0,-.25))*180.);
  for(float k=-1.;k<2.;k+=2.){h+=.035*exp(-dot(f-vec2(.085*k,-.28),f-vec2(.085*k,-.28))*500.);
    vec2 e=(f-vec2(.3*k,.05))/vec2(.2,.12);h-=.085*exp(-dot(e,e));
    vec2 c=(f-vec2(.4*k,-.2))/vec2(.22,.2);h+=.05*exp(-dot(c,c));
    vec2 b=(f-vec2(.31*k,.23))/vec2(.24,.055);h+=.03*exp(-dot(b,b));}
  float lx=f.x/.2;h+=.05*exp(-pow((f.y+.475-.018*cos(lx*4.))/.035,2.)-lx*lx*lx*lx*.8)+.06*exp(-pow((f.y+.56)/.045,2.)-pow(f.x/.16,4.));
  h-=.05*exp(-pow((f.y+.513)/.009,2.)-pow(f.x/.2,4.));
  h+=.05*exp(-dot(f-vec2(0,-.8),f-vec2(0,-.8))*40.);
  return h;
}
float box(vec2 p,vec2 b,float r){vec2 q=abs(p)-b+r;return length(max(q,0.))+min(max(q.x,q.y),0.)-r;}
vec4 scene(vec2 p){
  float Z=s*1.25,hw=.95;vec3 lamp=vec3(1.25,.68,.32),moon=vec3(.2,.32,.6);
  float kw=(Z-hw)/Z;vec2 pw=p*kw;float wq=px*abs(kw);
  const float WS=.235;
  float win=kw>0.?box(pw,vec2(WS),.012):-1.;
  vec3 c=vec3(0);
  if(win<.01){
    /* room: floor below, then bed, then the person on the plane of zoom */
    vec2 q=p*(Z+.4)/Z;
    float pl=floor(q.x*9.);vec3 fl=mix(vec3(.16,.075,.035),vec3(.25,.125,.06),h1(pl+3.))*(.65+.7*texture(N,vec2(q.x*2.,q.y*.22+h1(pl))).r);
    fl*=smoothstep(0.,.03,abs(fract(q.x*9.)-.5)*-1.+.5);
    float rug=length((q-vec2(.95,-.35))*vec2(1.,.9));if(rug<.52){float b=fract(rug*9.);fl=mix(vec3(.3,.05,.06),vec3(.5,.32,.16),step(.55,b)*step(.18,rug));fl*=.8+.4*ns(q*8.);}
    vec2 bk=rot(.4)*(q-vec2(-.92,-.12));if(box(bk,vec2(.13,.18),.01)<0.)fl=vec3(.06,.16,.22)*(1.+step(abs(bk.y-.08),.012)*3.);
    vec2 cp=q-vec2(-.88,.42);float cr=length(cp);if(cr<.1)fl=mix(vec3(.55,.5,.44),vec3(.12,.05,.02),step(cr,.075));
    c=fl;
    vec2 b=p*(Z+.12)/Z-vec2(.06,-.55);float bd=box(b,vec2(.62,1.05),.06);
    c*=.35+.65*smoothstep(-.02,.16,bd);
    if(bd<0.){
      vec2 u=b;float wr=ns(u*.7)+.5*rg(u*.5+.2);vec3 sh=vec3(.5,.47,.45)*(.55+.42*wr);
      c=sh*smoothstep(0.,-.05,bd);
      float pil=box(rot(-.04)*(p-vec2(.07,.02)),vec2(.4,.27),.13);
      if(pil<0.){float ph=smoothstep(0.,-.16,pil);c=vec3(.68,.64,.62)*(.42+.5*ph+.24*(ns(p*1.7+.3)-.5)+.2*(rg(p*.9)-.5))*(1.-.45*exp(-dot(p-vec2(.07,-.02),p-vec2(.07,-.02))*22.));}
      else c*=.62+.38*smoothstep(0.,.1,pil);
    }
    /* hair spread over the pillow */
    vec2 f=(p-vec2(.06,-.01))/.2;
    vec2 hp=f-vec2(0,.2);float ha=atan(hp.x,hp.y),hr=length(hp*vec2(1.,.92));float hw_=ha;ha+=(.1*sin(hr*5.+ha*2.)+.05*sin(hr*11.-ha*3.))*smoothstep(.5,1.2,hr);
    float strand=textureLod(N,vec2(ha*.95,hr*.05),max(log2(px*512./.2*.95),0.)).b;
    float hair=1.2+.07*sin(hw_*2.+.7)+.05*sin(hw_*5.+1.)+.03*sin(hw_*11.)+.42*smoothstep(1.3,2.7,abs(hw_));
    vec3 hc=mix(vec3(.03,.014,.01),vec3(.24,.1,.045),pow(strand,2.2))*(1.+.9*exp(-pow((hr-1.02)*5.,2.)));
    if(f.y>-1.9){float hm=smoothstep(hair+.03,hair-.2,hr+.16*(strand-.4))*smoothstep(-1.85,-1.2,f.y+.3*(strand-.5));c=mix(c,hc*1.15,hm);}
    /* blanket over the shoulders */
    vec2 bl=p-vec2(.06,-.36);float bt=bl.y-.03*sin(bl.x*9.)-.05*exp(-bl.x*bl.x*30.)+.05*bl.x*bl.x;
    float neck=box(f-vec2(0,-1.15),vec2(.33,.45),.2);
    if(neck<0.){float nz=sqrt(max(1.-pow(f.x/.36,2.),0.));c=SKIN*(lamp*.3*(.3+nz)+moon*.35)*(.45+.55*smoothstep(-.85,-1.4,f.y));}
    if(bt<0.&&abs(bl.x)<.62){
      vec2 w=bl;float bod=exp(-pow(bl.x/.24,2.));float fo=ns(w*.9+.1)+.5*rg(w*.6);
      vec2 st=fract(rot(.785)*w*8.)-.5;float pat=smoothstep(.03,.0,abs(max(abs(st.x),abs(st.y))-.3));
      vec3 bc=mix(vec3(.05,.1,.19),vec3(.6,.42,.2),pat*.8);
      c=bc*(.35+.62*fo)*(.5+.75*bod)*(.5+.5*smoothstep(0.,-.03,bt))+bc*.5*smoothstep(-.03,-.01,bt);
    }
    float ed=dot(f/vec2(.8,1.06),f/vec2(.8,1.06));
    if(ed<1.){
      float e=.012,h=face(f);vec3 n=normalize(vec3(h-face(f+vec2(e,0)),h-face(f+vec2(0,e)),e*.95));
      vec3 sk=SKIN*(1.+.16*(ns(f*.7)-.5));
      float blush=exp(-dot(abs(f)-vec2(.42,-.2),abs(f)-vec2(.42,-.2))*16.);sk=mix(sk,vec3(.66,.24,.19),blush*.45+.35*exp(-dot(f-vec2(0,-.27),f-vec2(0,-.27))*60.));
      float lip=smoothstep(1.05,.85,length(vec2(f.x/.215,(f.y+.515)/(.085-.02*cos(f.x*14.)*step(-.515,f.y)))));sk=mix(sk,vec3(.5,.13,.13),lip*.8);
      float kl=max(dot(n,normalize(vec3(.62,-.1,.62))),0.),mo=max(dot(n,normalize(vec3(-.35,.45,.8))),0.);
      vec3 fc=sk*(lamp*kl*1.5+moon*mo*1.35+vec3(.13,.1,.11));
      fc+=lamp*pow(max(dot(n,normalize(vec3(.35,-.05,1.))),0.),40.)*.09;
      /* brows */
      vec2 af=vec2(abs(f.x),f.y);float bx=(af.x-.31)/.21;float by=af.y-.235-.035*(1.-bx*bx)+.015*bx;
      float br=smoothstep(.034*(1.-.55*bx*bx*bx),.008,abs(by))*smoothstep(1.,.75,abs(bx))*(.65+.5*rg(vec2(af.x*3.+af.y*2.,af.y*.6)));
      fc=mix(fc,vec3(.035,.018,.012),clamp(br,0.,1.)*.88);
      /* second eye, same drawing as world 4, mirrored */
      vec2 e2=vec2(-(f.x-.3),f.y-.05)*.2*34.;
      if(abs(e2.x)<1.9&&abs(e2.y)<1.6){float P=px;px*=34.;vec4 y=eyeball(e2,1.,.24,.02+px);fc*=1.-.35*exp(-pow((e2.y-yUp(e2.x,1.)-.16)*9.,2.))*smoothstep(1.3,.9,abs(e2.x));fc=mix(fc,y.rgb*vec3(.74,1.18,1.8),y.a);fc=mix(fc,vec3(.012,.008,.008),lashes(e2,1.));px=P;}
      float hl=.71-1.02*pow(abs(f.x+.04),1.75)+.1*(strand-.5);fc*=1.-.42*smoothstep(-.2,0.,f.y-hl);
      fc=mix(fc,hc*1.15,smoothstep(-.025,.025,f.y-hl));
      c=mix(c,fc,smoothstep(1.,.965,ed));
    }
    /* moonlight falling through the frame */
    vec2 ml=p-vec2(-.12,-.3);float mp=smoothstep(.02,-.02,box(rot(.2)*ml,vec2(.3,.3),.01))*smoothstep(.008,.018,abs((rot(.2)*ml).x))*smoothstep(.008,.018,abs((rot(.2)*ml).y));
    c+=c*vec3(.5,.8,1.5)*mp*.55;
    c*=mix(vec3(.42,.45,.62),lamp*1.45,exp(-dot(p-vec2(.75,.1),p-vec2(.75,.1))*1.1));
    c+=lamp*.02;
    if(kw>0.){vec2 g=pw/WS;float ref=smoothstep(.62,.6,abs(g.x+g.y*.6+.55)*3.)*.04+smoothstep(.62,.6,abs(g.x+g.y*.6-.1)*5.)*.03;c+=vec3(.4,.6,1.)*ref*smoothstep(0.,.5,kw);}
  }
  float al=1.;
  if(kw>0.){
    float bar=min(abs(pw.x),abs(pw.y));
    vec3 wood=vec3(.17,.085,.045)*(.7+.6*texture(N,pw*vec2(1.2,7.)).r);
    float fr=max(smoothstep(wq,-wq,bar-.0075)*step(win,0.),smoothstep(-wq,wq,win)*smoothstep(wq,-wq,win-.032));
    vec3 fc=wood*(1.+3.2*smoothstep(.02,0.,abs(win))*vec3(1.4,.8,.4));
    /* slate roof with a dusting of snow */
    vec2 t=pw*vec2(13.,17.);float row=floor(t.y);t.x+=mod(row,2.)*.5;vec2 ti=vec2(floor(t.x),row),tf=fract(t);
    vec3 ro=mix(vec3(.035,.045,.065),vec3(.075,.085,.11),h2(ti))*(.55+.75*tf.y);ro*=smoothstep(0.,.06,tf.x)*smoothstep(1.,.95,tf.x);
    float snow=smoothstep(.5,.62,ns(pw*.37+.2)+.3*ns(pw*2.3)-.14+.12*smoothstep(.12,0.,abs(win-.04)));
    ro=mix(ro,vec3(.33,.4,.56)*(.75+.5*ns(pw*9.)),snow);
    ro+=vec3(1.1,.5,.18)*exp(-max(win-.03,0.)*17.)*.34;
    c=mix(c,fc,fr);c=mix(c,ro,smoothstep(-wq,wq,win-.032));
    float d=max(abs(pw.x),abs(pw.y));al=smoothstep(1.76,1.7,d)*max(smoothstep(.1,.5,F),smoothstep(wq,-wq,win-.03));
  }
  return vec4(c*al,al);
}`;

  const EYEW = EYE + `
vec4 scene(vec2 p){
  float bt=mod(time,7.3);float blink=(s>.75&&s<2.4)?smoothstep(.16,0.,abs(bt-.5)):0.;float op=1.-blink*.98;
  float pup=mix(.2,.3,smoothstep(1.6,.35,s))+.008*sin(time*1.7);
  float q=.012+px;vec4 y=eyeball(p,op,pup,q);
  float u=yUp(p.x,op),l=yLo(p.x);
  /* skin: folds, pores, warm key light from the right and moonlight from above */
  float n=ns(p*.55),po=texture(N,p*2.1).g,wr=rg(p*vec2(.5,1.3)+vec2(0,.2));
  float ab=p.y-u,be=l-p.y;
  float crease=exp(-pow((ab-.2-.05*cos(p.x*1.5))*13.,2.))*smoothstep(1.55,1.,abs(p.x));
  float bag=exp(-pow((be-.24+.08*p.x*p.x)*9.,2.))*smoothstep(1.4,.6,abs(p.x));
  vec3 sk=SKIN*(1.+.3*(n-.5))*(1.-.1*smoothstep(.55,.85,po)-.12*smoothstep(.7,.95,wr));
  vec3 lt=vec3(1.25,.68,.32)*(.55+.22*clamp(p.x,-1.5,1.6)-.1*clamp(p.y,-1.5,1.5))+vec3(.2,.32,.6)*(.42+.16*clamp(p.y,-1.5,1.5));
  lt*=1.-.5*crease;lt*=1.-.24*bag;lt+=vec3(.2,.12,.07)*exp(-pow((ab-.08)*16.,2.))*smoothstep(1.4,.9,abs(p.x));
  float inner=length((p-vec2(-1.27,-.02))*vec2(1.,1.5));sk=mix(sk,vec3(.55,.19,.16),exp(-inner*inner*20.)*.8);
  vec3 c=sk*(lt*1.12+vec3(.15,.12,.13));c*=1.-.55*exp(-max(ab,0.)*20.)*step(0.,ab)*smoothstep(1.36,1.05,abs(p.x));
  float brow=(p.y-1.62-.18*(1.-p.x*p.x*.5))/.24;c=mix(c,vec3(.035,.018,.012),smoothstep(1.,.3,abs(brow))*smoothstep(1.9,1.2,abs(p.x-.1))*(.4+.7*rg(vec2(p.x*.9+p.y*.8,p.y*.16)))*.85);
  c=mix(c,y.rgb,y.a);
  float la=lashes(p,op);c=mix(c,vec3(.01,.006,.006),la);
  float m=max(max(y.a,la),smoothstep(3.7,2.5,length(p*vec2(.92,1.)))*smoothstep(.3,.7,F));
  return vec4(c*m,m);
}`;

  const CELL = `
vec4 scene(vec2 p){
  vec2 w=p+(.045*vec2(sin(p.y*2.3+time*.5),cos(p.x*2.1+time*.43))+.16*(vec2(ns(p*.21),ns(p*.21+.5))-.5))*smoothstep(.1,.8,length(p));
  const float K=1.95;vec2 g=w/K+.5,i=floor(g),f=fract(g);
  vec2 mr=vec2(0),mg=vec2(0);float md=9.;
  for(int y=-1;y<=1;y++)for(int x=-1;x<=1;x++){vec2 e=vec2(x,y),c=i+e;vec2 j=c==vec2(0)?vec2(.5):.5+.3*sin(6.28*h22(c+seed)+time*.12);vec2 r=e+j-f;float d=dot(r,r);if(d<md){md=d;mr=r;mg=e;}}
  float bd=9.;
  for(int y=-2;y<=2;y++)for(int x=-2;x<=2;x++){vec2 e=mg+vec2(x,y),c=i+e;vec2 j=c==vec2(0)?vec2(.5):.5+.3*sin(6.28*h22(c+seed)+time*.12);vec2 r=e+j-f;if(dot(mr-r,mr-r)>1e-5){float b=dot(.5*(mr+r),normalize(r-mr));bd=min(bd,b)+0.*b;}}
  vec2 id=i+mg,q=-mr*K;float d=bd*K,hs=h2(id+4.);
  bool me=id==vec2(0);
  vec3 A=me?vec3(.95,.24,.42):mix(vec3(.55,.16,.62),vec3(.95,.3,.34),hs),B=vec3(.13,.1,.42);
  vec3 c=vec3(.012,.006,.03);
  float in_=smoothstep(.035,.075,d),dome=smoothstep(0.,.62,d);
  float cy=ns(w*.7+hs),er=rg(w*.55+vec2(time*.004,hs));
  vec3 cyt=mix(A*.34,B*.8,dome)*(.35+.9*cy)+A*pow(er,6.)*.6*smoothstep(.1,.3,d);
  c=mix(c,cyt,in_);
  c+=A*exp(-pow((d-.07)*52.,2.))*1.5+A*exp(-d*9.)*in_*.75;
  /* receptors along the membrane */
  float an=atan(q.y,q.x);float rc=smoothstep(.32,.1,abs(fract(an*17.)-.5))*exp(-pow((d-.03)*60.,2.));c+=vec3(1.,.72,.4)*rc*.3;
  /* mitochondria */
  float R=length(q);
  for(int k=0;k<9;k++){float fk=float(k)+hs*40.;vec2 o=vec2(cos(fk*2.4),sin(fk*2.4))*(.5+.14*h1(fk));o+=.03*vec2(sin(time*.4+fk),cos(time*.33+fk));
    vec2 l=rot(fk*1.7+.2*sin(time*.3+fk))*(q-o);l.y+=.03*sin(l.x*14.+fk);l.x=max(abs(l.x)-.07,0.)*sign(l.x+1e-5)+0.;float md2=length(l)-.034;
    if(md2<.05){float t=smoothstep(.006,-.006,md2)*smoothstep(.09,.13,d);vec2 l2=rot(fk*1.7+.2*sin(time*.3+fk))*(q-o);
      vec3 mc=vec3(.12,.85,.62)*(.35+.65*smoothstep(-.4,.5,sin(l2.x*150.+sin(l2.y*70.)*1.4)));mc+=vec3(.4,1.,.8)*exp(-pow(md2*150.,2.))*.9;c=mix(c,mc,t*.86);c+=vec3(.08,.6,.42)*exp(-max(md2,0.)*50.)*.16;}}
  /* vesicles drifting */
  vec2 vg=w*8.+vec2(0,time*.12),vi=floor(vg);float vh=h2(vi+7.);if(vh>.62){float r=length(vg-vi-.3-.4*h22(vi));c+=vec3(1.,.62,.3)*(smoothstep(.16,.1,r)*.28+exp(-pow((r-.15)*26.,2.))*.4)*in_*smoothstep(.36,.42,R);}
  /* nucleus */
  float nr=length(q*vec2(1.,1.06))-.335;
  if(nr<.12){
    float t=smoothstep(.006,-.006,nr);float z=sqrt(max(1.-pow((nr+.335)/.335,2.),0.));
    vec2 cw=q+.02*vec2(sin(time*.3),cos(time*.27));
    float ch=pow(rg(cw*1.3+hs),5.)*1.1+pow(rg(rot(2.1)*cw*5.+.3),6.)*1.2*smoothstep(1.2,.3,s)+pow(rg(rot(.7)*cw*17.),6.)*1.4*smoothstep(.35,.08,s);
    vec3 nc=mix(vec3(.12,.07,.42),vec3(.3,.2,.95),z)*(.4+.35*ns(cw*2.))+vec3(.5,.55,1.7)*ch*.75;
    float nu=length(q-vec2(.12,.09)*(me?1.:h1(hs)));nc+=vec3(.95,.45,1.2)*smoothstep(.1,.04,nu)*.45;
    c=mix(c,nc,t);c+=vec3(.6,.6,1.7)*exp(-pow(nr*85.,2.))*(.55+.45*step(.3,abs(fract(atan(q.y,q.x)*9.)-.5)*2.));
  }
  vec2 lg=normalize(vec2(-.5,.7));c*=.78+.4*dot(q,lg)*in_;
  float m=smoothstep(5.2,mix(.2,2.7,smoothstep(.3,.95,F)),length(p))*smoothstep(.12,.6,F);
  return vec4(max(c,0.)*m,m);
}`;

  const DNA = `
struct H{float z;vec3 n,c;float g;};
void ball(vec2 p,vec3 o,float r,vec3 c,inout H h){vec2 d=p-o.xy;float q=r*r-dot(d,d);if(q>0.){float z=o.z+sqrt(q);if(z>h.z){h.z=z;h.n=vec3(d,sqrt(q))/r;h.c=c;h.g=0.;}}}
void stick(vec2 p,vec3 a,vec3 b,float r,vec3 c,inout H h){vec2 e=b.xy-a.xy;float L=dot(e,e);float t=clamp(dot(p-a.xy,e)/max(L,1e-5),0.,1.);vec2 d=p-mix(a.xy,b.xy,t);float q=r*r-dot(d,d);if(q>0.){float z=mix(a.z,b.z,t)+sqrt(q);if(z>h.z){h.z=z;h.n=vec3(d,sqrt(q))/r;h.c=c;h.g=0.;}}}
vec3 pal(float k){return k<1.?vec3(1.,.42,.2):k<2.?vec3(.2,.72,.95):k<3.?vec3(.95,.75,.25):vec3(.45,.85,.45);}
H helix(vec2 p,float ph,float det){
  H h;h.z=-9.;h.c=vec3(0);h.n=vec3(0,0,1);h.g=0.;
  const float DX=.235,TW=.6,R=.62;float i0=floor(p.x/DX+.5);
  for(float k=-2.;k<=2.;k++){float i=i0+k,a=i*TW+ph,x=i*DX;vec3 A=vec3(x,cos(a)*R,sin(a)*R),B=vec3(x,-A.y,-A.z);
    float a2=(i+1.)*TW+ph;vec3 A2=vec3(x+DX,cos(a2)*R,sin(a2)*R),B2=vec3(x+DX,-A2.y,-A2.z);
    float ty=floor(h1(i+7.)*3.999);
    ball(p,A,.105,vec3(.95,.5,.2),h);ball(p,B,.105,vec3(.95,.5,.2),h);
    stick(p,A,A2,.042,vec3(.62,.6,.72),h);stick(p,B,B2,.042,vec3(.62,.6,.72),h);
    ball(p,mix(A,A2,.5)*vec3(1,1.05,1.05),.06,vec3(.9,.16,.14),h);ball(p,mix(B,B2,.5)*vec3(1,1.05,1.05),.06,vec3(.9,.16,.14),h);
    stick(p,A,B,.026,vec3(.55,.56,.66),h);
    vec3 c1=pal(ty),c2=pal(mod(ty+2.,4.));
    ball(p,A*vec3(1,.68,.68),.078,c1,h);ball(p,A*vec3(1,.42,.42)+vec3(.045,0,0),.07,c1*.8,h);ball(p,A*vec3(1,.4,.4)-vec3(.05,0,0),.06,vec3(.3,.45,1.),h);
    ball(p,B*vec3(1,.68,.68),.078,c2,h);ball(p,B*vec3(1,.42,.42)-vec3(.045,0,0),.07,c2*.8,h);ball(p,B*vec3(1,.4,.4)+vec3(.05,0,0),.06,vec3(.3,.45,1.),h);
    ball(p,vec3(x,A.y*.16,A.z*.16),.045,vec3(.9,.92,.96),h);
    if(i==0.)ball(p,vec3(0),.078,vec3(.35,.85,1.),h);
  }
  return h;
}
vec3 lit(H h,float fog){vec3 l=normalize(vec3(-.45,.65,.62));float d=max(dot(h.n,l),0.),r=pow(1.-h.n.z,3.),sp=pow(max(dot(h.n,normalize(l+vec3(0,0,1))),0.),50.);
  vec3 c=h.c*(vec3(.12,.1,.24)+vec3(1.05,.98,.9)*d)+h.c*vec3(.3,.45,1.)*r*.9+sp*.7;return mix(c,vec3(.045,.03,.14),clamp((.75-h.z)*fog,0.,.88));}
vec4 scene(vec2 p){
  vec2 a=rot(-.52)*p;
  vec3 bg=mix(vec3(.05,.03,.15),vec3(.012,.008,.045),smoothstep(0.,2.5,length(p)))+vec3(.05,.05,.22)*pow(rg(p*.22+time*.002),4.);
  /* two more strands far behind */
  for(int i=0;i<2;i++){vec2 b=(rot(i==0?.75:-1.15)*p+vec2(i==0?time*.03:3.,i==0?1.75:-2.1))*1.9;if(abs(b.y)<.8){H h=helix(b,time*.12+float(i)*2.,0.);if(h.z>-5.)bg=mix(bg,lit(h,.3),.17);}}
  vec2 g=p*5.+vec2(time*.05,0),gi=floor(g);float gh=h2(gi);float gr=length(g-gi-.25-.5*h22(gi+2.));bg+=vec3(.3,.4,1.)*exp(-gr*gr*90.)*step(.7,gh)*.6;
  vec3 c=bg;float body=0.;
  if(abs(a.y)<.76){H h=helix(a,.42*sin(time*.24)+.15,1.);if(h.z>-5.){c=lit(h,.42);body=1.;}}
  float t=length(p);c+=vec3(.2,.65,1.)*exp(-t*t*160.)*.35*smoothstep(.02,.4,s);
  float m=smoothstep(5.5,2.8,length(p))*max(smoothstep(.25,.75,F),body*smoothstep(.12,.5,F)*smoothstep(4.,2.,length(p)));
  return vec4(c*m,m);
}`;

  const ATOM = `
void ball(vec2 p,vec3 o,float r,vec3 c,inout float z,inout vec3 col){vec2 d=p-o.xy;float q=r*r-dot(d,d);if(q>0.){float zz=o.z+sqrt(q);if(zz>z){z=zz;vec3 n=vec3(d,sqrt(q))/r;
  float l=max(dot(n,normalize(vec3(-.4,.6,.7))),0.);col=c*(.16+.95*l)+c*pow(1.-n.z,2.)*.9+pow(max(dot(n,normalize(vec3(-.25,.4,1.))),0.),60.)*.6;}}}
vec4 scene(vec2 p){
  float r0=length(p);vec3 c=vec3(0);float open=1.-smoothstep(.035,.3,s);
  float ta=time*.17;mat2 R1=rot(ta),R2=rot(.6+.3*sin(time*.11));
  /* electron cloud: |psi|^2 of a d-orbital plus a tight inner shell, summed along the ray */
  if(r0<1.75){
    float jt=h2(gl_FragCoord.xy+fract(time)*61.);
    for(int i=0;i<18;i++){float z=(float(i)+jt)/18.*3.-1.5;vec3 q=vec3(p,z);q.xz=R1*q.xz;q.yz=R2*q.yz;float r=length(q)+1e-3;float ct=q.y/r;
      float ang=3.*ct*ct-1.;float d=pow(r,4.)*exp(-r*5.4)*ang*ang*5.;
      float sh=exp(-pow((r-.36)*13.,2.))*.05*(.6+.4*sin(atan(q.z,q.x)*6.+r*20.));
      vec3 cc=ang>0.?vec3(.16,.72,1.25):vec3(.95,.25,.95);
      vec3 gq=floor(q*70.+time*3.*vec3(.2,.5,.1));float sp=step(.982,h2(gq.xy+gq.z*17.3));
      c+=cc*d*(.42+7.5*sp)*.75+vec3(1.1,.65,.3)*sh*(1.+5.*sp);}
  }
  /* electrons as brief flashes on their shells */
  for(int k=0;k<6;k++){float fk=float(k);float a=time*(1.1+.22*fk)+fk*2.1,rad=k<2?.36:1.02+.05*fk;vec3 e=vec3(cos(a),sin(a)*.35,sin(a))*rad;e.xy=rot(fk*1.05)*e.xy;
    vec2 d=p-e.xy;c+=vec3(.7,.95,1.4)*(exp(-dot(d,d)*9000.)*2.4+exp(-dot(d,d)*420.)*.3);
    for(int j=1;j<7;j++){float b=a-float(j)*.055;vec3 q=vec3(cos(b),sin(b)*.35,sin(b))*rad;q.xy=rot(fk*1.05)*q.xy;d=p-q.xy;c+=vec3(.3,.7,1.2)*exp(-dot(d,d)*5200.)*(1.-float(j)/7.)*.8;}}
  c*=1.-.8*open;c+=vec3(1.3,.6,.25)*(exp(-r0*r0*130.)*.55+exp(-r0*9.)*.1)*mix(1.,.05,open);
  /* nucleus opens like a flower to let us into the middle particle */
float z=-9.;vec3 nc=vec3(0);mat2 S1=rot(time*.35),S2=rot(time*.23);
  for(int k=0;k<14;k++){float fk=float(k)+.5;float ph=acos(1.-2.*fk/14.),th=PI*(1.+sqrt(5.))*fk;vec3 q=vec3(cos(th)*sin(ph),sin(th)*sin(ph),cos(ph))*.064;q.xz=S1*q.xz;q.yz=S2*q.yz;
    q.xy+=normalize(q.xy+1e-4)*open*open*.16;q+=.0025*sin(time*vec3(9.,11.,8.)+fk*5.);ball(p,q,.037,k%2==0?vec3(.95,.13,.07):vec3(.13,.24,.62),z,nc);}
  float zc=-9.;vec3 cc=vec3(0);ball(p,vec3(0,0,open*.2),.037,vec3(.95,.3,.08),z,nc);
  if(z>-5.)c=nc*1.05;
  /* the middle one turns to glass: a whole galaxy is inside */
  float gl=open*smoothstep(.0375,.0365,r0);
  if(gl>0.){float x=r0/.037;c=mix(c,vec3(.004,.006,.014)+vec3(.45,.75,1.3)*pow(x,9.)*.9+vec3(1.)*exp(-dot(p-vec2(-.015,.02),p-vec2(-.015,.02))*60000.)*.8,gl);}
  vec3 bg=vec3(.006,.008,.02)+vec3(.02,.05,.11)*exp(-r0*1.1);
  float ball_=smoothstep(1.5,1.3,r0);
  float m=max(smoothstep(.35,.85,F),ball_*smoothstep(.05,.4,F));
  return vec4((c+bg)*m,m);
}`;

  const POST = `
uniform vec2 res;uniform sampler2D C,B,N;uniform float speed,time,mir;uniform vec2 off;out vec4 o;
vec3 aces(vec3 x){return clamp((x*(2.51*x+.03))/(x*(2.43*x+.59)+.14),0.,1.);}
void main(){
  vec2 u=(gl_FragCoord.xy-off)/res,d=u-.5;vec3 c=vec3(0);
  float j=texelFetch(N,ivec2(gl_FragCoord.xy)&511,0).a,k=clamp(speed*.1,-.14,.14);
  if(abs(k)>.002){float w=0.;for(int i=0;i<9;i++){float t=(float(i)+j)/9.;vec2 q=.5+d*(1.-k*t);vec3 x=texture(C,q).rgb;x.r=texture(C,.5+d*(1.-k*t-k*.06)).r;c+=x;w++;}c/=w;}
  else c=texture(C,u).rgb;
  c+=texture(B,u).rgb*.13;
  c=aces(c*1.18);c=pow(c,vec3(1./1.48));
  c*=1.-dot(d,d)*.62;c+=(j-.5)*.024;
  o=vec4(c,1.);
}`;

  const S = [50, 34, 28, 34, 46, 40, 19, 72];
  const SRC = [GALAXY, PLANET, CITY, WINDOW, EYEW, CELL, DNA, ATOM];
  /* how far from the centre each world can draw when it is the inner one */
  const REACH = [2.7, 60, 7.2, 2.6, 4.2, 5.3, 5.6, 60];

  function make(fx) {
    const gl = fx.gl, noise = fx.noiseTexture(512), bloom = fx.bloom();
    const progs = SRC.map((src, i) => fx.program(HEAD + src, 'world' + i)), post = fx.program(POST, 'zoompost');
    let buf = null;
    return {
      S, ready: () => progs.filter(p => p.ready()).length / progs.length,
      /* u: position, whole part = world, fraction = how deep towards the next one */
      render(u, st, W, H, scale, out = null, viewport) {
        const w = Math.round(W * scale), h = Math.round(H * scale);
        if (!buf || buf.w !== w || buf.h !== h) { buf && buf.free(); buf = fx.target(w, h); }
        const n = Math.floor(u), f = u - n, k = ((n % 8) + 8) % 8, lap = Math.floor(n / 8), k2 = (k + 1) % 8, lap2 = Math.floor((n + 1) / 8);
        const common = { res: [w, h], time: st.time, roll: st.roll || 0, N: noise };
        const seed = l => ((l % 7) + 7) % 7;
        fx.draw(progs[k], { ...common, s: Math.pow(S[k], -f), F: 1, seed: seed(lap) }, buf);
        if (f > 0.02) {
          const s = Math.pow(S[k], 1 - f), r = Math.min(3, REACH[k2] / s) * Math.min(w, h) / 2;
          gl.enable(gl.BLEND); gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
          gl.enable(gl.SCISSOR_TEST); gl.scissor(Math.floor(w / 2 - r), Math.floor(h / 2 - r), Math.ceil(r * 2), Math.ceil(r * 2));
          fx.draw(progs[k2], { ...common, s, F: f, seed: seed(lap2) }, buf);
          gl.disable(gl.SCISSOR_TEST); gl.disable(gl.BLEND);
        }
        const b = bloom.run(buf.tex, w, h, 0.7);
        const vp = viewport || [0, 0, W, H];
        fx.draw(post, { res: [vp[2], vp[3]], off: [vp[0], vp[1]], C: buf.tex, B: b, N: noise, speed: st.speed || 0, time: st.time }, out, viewport);
      },
    };
  }
  window.Zoom = { make, S };
})();
