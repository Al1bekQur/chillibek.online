/* Tiny WebGL2 helper shared by every page. No dependencies, works from file:// too. */
(function () {
  const VS = `#version 300 es
void main(){vec2 p=vec2((gl_VertexID<<1)&2,gl_VertexID&2);gl_Position=vec4(p*2.-1.,0.,1.);}`;
  const HEAD = `#version 300 es
precision highp float;precision highp int;precision highp sampler2D;
`;

  function create(canvas, opts = {}) {
    const gl = canvas.getContext('webgl2', {
      alpha: false, antialias: false, depth: false, stencil: false,
      powerPreference: 'high-performance', ...opts,
    });
    if (!gl) return null;
    const floatOK = !!gl.getExtension('EXT_color_buffer_float') || !!gl.getExtension('EXT_color_buffer_half_float');
    gl.getExtension('OES_texture_float_linear');
    const aniso = gl.getExtension('EXT_texture_filter_anisotropic');
    const parallel = gl.getExtension('KHR_parallel_shader_compile');
    const vao = gl.createVertexArray();
    gl.bindVertexArray(vao);

    function shader(type, src, name) {
      const s = gl.createShader(type);
      gl.shaderSource(s, src);
      gl.compileShader(s);
      s._name = name;
      return s;
    }

    /* Compiles lazily: errors are only checked on first use, so several programs build in parallel. */
    function program(fs, name = 'fx') {
      const p = gl.createProgram();
      const v = shader(gl.VERTEX_SHADER, VS, name), f = shader(gl.FRAGMENT_SHADER, HEAD + fs, name);
      gl.attachShader(p, v); gl.attachShader(p, f);
      gl.linkProgram(p);
      let uniforms = null;
      return {
        name,
        ready() { return !parallel || gl.getProgramParameter(p, parallel.COMPLETION_STATUS_KHR); },
        use() {
          if (!uniforms) {
            if (!gl.getProgramParameter(p, gl.LINK_STATUS)) {
              const log = gl.getShaderInfoLog(f) || gl.getProgramInfoLog(p);
              console.error('[shader ' + name + '] ' + log);
              throw new Error('shader ' + name + ': ' + log);
            }
            uniforms = {};
            const n = gl.getProgramParameter(p, gl.ACTIVE_UNIFORMS);
            for (let i = 0; i < n; i++) {
              const u = gl.getActiveUniform(p, i);
              uniforms[u.name.replace(/\[0\]$/, '')] = { loc: gl.getUniformLocation(p, u.name), type: u.type };
            }
          }
          gl.useProgram(p);
          return uniforms;
        },
      };
    }

    function setUniforms(us, values) {
      let unit = 0;
      for (const k in values) {
        const u = us[k];
        if (!u) continue;
        const v = values[k];
        switch (u.type) {
          case gl.FLOAT: typeof v === 'number' ? gl.uniform1f(u.loc, v) : gl.uniform1fv(u.loc, v); break;
          case gl.INT: case gl.BOOL: gl.uniform1i(u.loc, v); break;
          case gl.FLOAT_VEC2: gl.uniform2fv(u.loc, v); break;
          case gl.FLOAT_VEC3: gl.uniform3fv(u.loc, v); break;
          case gl.FLOAT_VEC4: gl.uniform4fv(u.loc, v); break;
          case gl.SAMPLER_2D:
            gl.activeTexture(gl.TEXTURE0 + unit);
            gl.bindTexture(gl.TEXTURE_2D, v.tex || v);
            gl.uniform1i(u.loc, unit++);
            break;
        }
      }
    }

    /* Draw a fullscreen pass. target = null means the canvas. */
    function draw(prog, values, target, viewport) {
      const us = prog.use();
      gl.bindFramebuffer(gl.FRAMEBUFFER, target ? target.fbo : null);
      if (viewport) gl.viewport(...viewport);
      else gl.viewport(0, 0, target ? target.w : canvas.width, target ? target.h : canvas.height);
      setUniforms(us, values);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
    }

    /* Render target with one or more half-float attachments. */
    function target(w, h, { count = 1, filter = gl.LINEAR, wrap = gl.CLAMP_TO_EDGE, full = false, byte = false } = {}) {
      w = Math.max(1, w | 0); h = Math.max(1, h | 0);
      const fbo = gl.createFramebuffer(), texs = [];
      gl.bindFramebuffer(gl.FRAMEBUFFER, fbo);
      for (let i = 0; i < count; i++) {
        const t = gl.createTexture();
        gl.bindTexture(gl.TEXTURE_2D, t);
        const f = byte || !floatOK ? [gl.RGBA8, gl.UNSIGNED_BYTE] : full ? [gl.RGBA32F, gl.FLOAT] : [gl.RGBA16F, gl.HALF_FLOAT];
        gl.texImage2D(gl.TEXTURE_2D, 0, f[0], w, h, 0, gl.RGBA, f[1], null);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, filter);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, filter);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, wrap);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, wrap);
        gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0 + i, gl.TEXTURE_2D, t, 0);
        texs.push(t);
      }
      gl.drawBuffers(texs.map((_, i) => gl.COLOR_ATTACHMENT0 + i));
      gl.clearColor(0, 0, 0, 0); gl.clear(gl.COLOR_BUFFER_BIT);
      return {
        fbo, texs, tex: texs[0], w, h,
        free() { gl.deleteFramebuffer(fbo); texs.forEach(t => gl.deleteTexture(t)); },
      };
    }

    /* Texture from a canvas, video, or typed array. */
    function texture(src, { mip = true, wrap = gl.CLAMP_TO_EDGE, flip = true } = {}) {
      const tex = gl.createTexture();
      const o = {
        tex,
        update(s) {
          gl.bindTexture(gl.TEXTURE_2D, tex);
          gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL, flip);
          if (s.data) gl.texImage2D(gl.TEXTURE_2D, 0, gl.R16F, s.w, s.h, 0, gl.RED, gl.FLOAT, s.data);
          else gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, s);
          gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL, false);
          if (mip) gl.generateMipmap(gl.TEXTURE_2D);
        },
      };
      o.update(src);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, mip ? gl.LINEAR_MIPMAP_LINEAR : gl.LINEAR);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, wrap);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, wrap);
      if (mip && aniso) gl.texParameterf(gl.TEXTURE_2D, aniso.TEXTURE_MAX_ANISOTROPY_EXT, 8);
      return o;
    }

    /* Tileable noise baked once: r,g = smooth fbm (two seeds), b = ridged fbm, a = white noise. */
    function noiseTexture(size = 512) {
      const t = target(size, size, { byte: true, wrap: gl.REPEAT });
      const p = program(`uniform float S;out vec4 o;
float h(vec2 p,float s){p=fract(p*vec2(.1031,.1030)+s*.137);p+=dot(p,p.yx+33.33);return fract((p.x+p.y)*p.x*7.13);}
float n(vec2 p,float per,float s){vec2 i=floor(p),f=fract(p);f=f*f*f*(f*(f*6.-15.)+10.);
return mix(mix(h(mod(i,per),s),h(mod(i+vec2(1,0),per),s),f.x),mix(h(mod(i+vec2(0,1),per),s),h(mod(i+1.,per),s),f.x),f.y);}
float fb(vec2 u,float per,float s){float a=.5,v=0.;for(int i=0;i<6;i++){v+=a*n(u*per,per,s+float(i));per*=2.;a*=.5;}return v/.985;}
float rd(vec2 u,float per,float s){float a=.5,v=0.;for(int i=0;i<6;i++){v+=a*(1.-abs(2.*n(u*per,per,s+float(i))-1.));per*=2.;a*=.5;}return v/.985;}
void main(){vec2 u=gl_FragCoord.xy/S;o=vec4(fb(u,6.,1.),fb(u,8.,21.),rd(u,6.,41.),h(gl_FragCoord.xy,3.));}`, 'noise');
      draw(p, { S: size }, t);
      gl.bindTexture(gl.TEXTURE_2D, t.tex);
      gl.generateMipmap(gl.TEXTURE_2D);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR);
      return t;
    }

    /* Bloom: a small chain of downsample blurs, returned as one texture. */
    function bloom() {
      const down = program(`uniform sampler2D T;uniform vec2 px;uniform float th;out vec4 o;
vec3 s(vec2 u){vec3 c=min(texture(T,u).rgb,vec3(12.));float l=max(c.r,max(c.g,c.b));return c*smoothstep(th,th+.8,l+.0001);}
void main(){vec2 u=gl_FragCoord.xy*px;vec2 d=px*.5;
o=vec4((s(u)*4.+s(u+d)+s(u-d)+s(u+vec2(d.x,-d.y))+s(u-vec2(d.x,-d.y)))/8.,1.);}`, 'down');
      const up = program(`uniform sampler2D T,B;uniform vec2 px;out vec4 o;
void main(){vec2 u=gl_FragCoord.xy*px;vec2 d=px;vec3 c=vec3(0);
c+=texture(T,u+vec2(-d.x,0)*2.).rgb+texture(T,u+vec2(d.x,0)*2.).rgb+texture(T,u+vec2(0,d.y)*2.).rgb+texture(T,u-vec2(0,d.y)*2.).rgb;
c+=2.*(texture(T,u+d).rgb+texture(T,u-d).rgb+texture(T,u+vec2(d.x,-d.y)).rgb+texture(T,u-vec2(d.x,-d.y)).rgb);
o=vec4(texture(B,u).rgb+c/12.*.9,1.);}`, 'up');
      const LEVELS = 5;
      let d = [], u = [], w = 0, h = 0;
      return {
        run(tex, W, H, threshold = 0.8) {
          if (W !== w || H !== h) {
            [...d, ...u].forEach(t => t.free());
            d = []; u = []; w = W; h = H;
            for (let i = 0; i < LEVELS; i++) d.push(target(W >> (i + 1), H >> (i + 1)));
            for (let i = 0; i < LEVELS - 1; i++) u.push(target(W >> (i + 1), H >> (i + 1)));
          }
          let src = tex;
          for (let i = 0; i < LEVELS; i++) {
            draw(down, { T: src, px: [1 / d[i].w, 1 / d[i].h], th: i ? -1 : threshold }, d[i]);
            src = d[i].tex;
          }
          for (let i = LEVELS - 2; i >= 0; i--) {
            draw(up, { T: src, B: d[i].tex, px: [1 / u[i].w, 1 / u[i].h] }, u[i]);
            src = u[i].tex;
          }
          return src;
        },
      };
    }

    return { gl, canvas, program, draw, target, texture, noiseTexture, bloom, floatOK };
  }

  /* Watches frame time and moves the render scale so weak GPUs stay smooth. */
  function quality({ start = 0.7, min = 0.35, max = 1 } = {}) {
    let scale = start, acc = 0, n = 0, cap = max, good = 0;
    const forced = parseFloat(new URLSearchParams(location.search).get('q'));
    if (forced) return { get scale() { return forced; }, tick() { return false; } };
    return {
      get scale() { return scale; },
      /* returns true when the scale changed and buffers must be rebuilt */
      tick(ms) {
        if (document.hidden || ms > 200) { acc = n = 0; return false; }
        acc += ms; n++;
        if (n < 40) return false;
        const avg = acc / n; acc = n = 0;
        if (avg > 21 && scale > min) {
          cap = Math.min(cap, scale * 0.97);
          scale = Math.max(min, scale * (avg > 34 ? 0.72 : 0.86)); good = 0; return true;
        }
        if (avg < 17.6 && ++good > 5 && scale * 1.12 <= cap) { scale *= 1.12; good = 0; return true; }
        return false;
      },
    };
  }

  /* rAF loop with a clamped dt; stops while the tab is hidden. */
  function loop(fn) {
    let last = performance.now(), stopped = false;
    function frame(now) {
      if (stopped) return;
      const ms = now - last; last = now;
      try { fn(Math.min(ms, 50) / 1000, ms); } catch (e) { stopped = true; fail(e); return; }
      requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
    return () => { stopped = true; };
  }

  function fail(e) {
    if (e) console.error(e);
    document.documentElement.classList.add('no-gl');
  }

  const clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x));
  const smooth = (a, b, x) => { x = clamp((x - a) / (b - a)); return x * x * (3 - 2 * x); };
  const mix = (a, b, t) => a + (b - a) * t;
  const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;

  window.GLX = { create, quality, loop, fail, clamp, smooth, mix, reduced };
})();
