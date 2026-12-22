/* The examiner's mind, free of graphics so it can be simulated. yaw 0 looks at the class (+z), PI at the board. */
export const COLS = [-3, -1, 1, 3], ROWS = [-2, -0.2, 1.6, 3.4], AISLES = [-4, -2, 0, 2, 4], FRONT = -3.35, BACK = 5;
export const seat = (c, r) => ({ x: COLS[c], z: ROWS[r] + 0.62 });
export const PLAYER = { c: 1, r: 2 };
const TAU = Math.PI * 2;
export const wrap = a => a - TAU * Math.round(a / TAU);
const near = (a, b) => Math.abs(a - b) < 0.06;

export class Teacher {
  constructor(on = () => {}, rnd = Math.random) {
    this.on = on; this.rnd = rnd; this.x = 0; this.z = FRONT; this.yaw = 0; this.head = 0; this.level = 0;
    this.state = 'look'; this.t = 2.5; this.path = []; this.cool = 5; this.dist = 0; this.moving = 0; this.clock = 0; this.target = null;
  }
  r(a, b) { return a + this.rnd() * (b - a); }

  /* Walkable space is a comb: five aisles joined by a lane in front and one at the back. */
  route(tx, tz, wander) {
    const p = []; let x = this.x, z = this.z;
    if (z < FRONT - 0.06) { p.push([x, FRONT]); z = FRONT; }
    const board = tz < FRONT, gz = board ? FRONT : tz;
    if (board && !AISLES.some(a => near(a, x)) && !near(z, FRONT)) { x = AISLES.reduce((b, a) => Math.abs(a - x) < Math.abs(b - x) ? a : b); p.push([x, z]); }
    if (!near(x, tx) || (!AISLES.some(a => near(a, x)) && !near(z, gz))) {
      const inAisle = AISLES.some(a => near(a, x));
      const cost = l => Math.abs(z - l) + Math.abs(gz - l) + (wander ? this.r(0, 4) : 0);
      const lane = board ? FRONT : !inAisle ? (Math.abs(z - FRONT) < Math.abs(z - BACK) ? FRONT : BACK) : cost(FRONT) < cost(BACK) ? FRONT : BACK;
      if (!near(z, lane)) p.push([x, lane]);
      p.push([tx, lane]); z = lane;
    }
    if (!near(z, gz) || !p.length) p.push([tx, gz]);
    if (board) p.push([tx, tz]);
    return p;
  }
  roam() {
    if (this.rnd() < 0.24) { this.goal = 'board'; this.path = this.route(this.r(-1.7, 1.2), -4.55, true); }
    else { this.goal = 'look'; this.path = this.route(AISLES[Math.floor(this.rnd() * 5)], this.rnd() < 0.25 ? BACK : this.r(FRONT, BACK), true); }
    this.state = 'walk'; this.warned = false;
  }
  freeze(real) { this.state = 'freeze'; this.t = 2; this.real = real; this.moving = 0; this.on('freeze'); }

  chase(target) {
    this.target = target; const s = seat(target.c, target.r);
    const side = [-1, 1].map(d => { const p = this.route(s.x + d, s.z, false); let x = this.x, z = this.z, L = 0; p.forEach(q => { L += Math.abs(q[0] - x) + Math.abs(q[1] - z); [x, z] = q; }); return { p, L }; });
    this.path = side[0].L < side[1].L ? side[0].p : side[1].p; this.state = 'alarm'; this.t = 0.85; this.moving = 0; this.on('alarm');
  }

  face(yaw, rate, dt) { const d = wrap(yaw - this.yaw), m = rate * dt; this.yaw = Math.abs(d) <= m ? yaw : this.yaw + Math.sign(d) * m; return Math.abs(d); }

  update(dt) {
    this.t -= dt; this.cool -= dt; this.clock += dt;
    const lv = this.level, ease = (v, k = 6) => { this.head += (v - this.head) * (1 - Math.exp(-dt * k)); };
    switch (this.state) {
      case 'look': ease(Math.sin(this.clock * 1.5) * 1.05, 4); if (this.t <= 0) this.roam(); break;
      case 'walk': {
        const run = false; ease(Math.sin(this.clock * 0.7) * 0.38 + Math.sin(this.clock * 1.9) * 0.12, 4);
        if (!this.go(dt, 1.15 + lv * 0.14, 4)) break;
        if (this.path.length === 0) {
          if (this.goal === 'board') { this.state = 'board'; this.t = this.r(7, 10.5) - lv * 0.7; }
          else { this.state = 'look'; this.t = this.r(1.6, 3.2); }
        } else if (this.cool < 0 && this.rnd() < dt * (0.075 + lv * 0.03)) { this.cool = 6; this.freeze(this.rnd() < 0.68); }
        break;
      }
      case 'freeze': ease(0, 12); if (this.t <= 0) {
        if (this.real) { this.state = 'snap'; this.to = wrap(this.yaw + Math.PI); this.on('snap'); } else { this.state = 'sneeze'; this.t = 0.9; this.on('sneeze'); }
      } break;
      case 'snap': if (this.face(this.to, 15, dt) < 0.01) { this.state = 'stare'; this.t = this.r(0.9, 2); this.warned = true; } break;
      case 'stare': ease(Math.sin(this.clock * 2.4) * 0.45, 5); if (this.t <= 0) { if (this.rnd() < 0.55) this.roam(); else this.state = 'walk'; } break;
      case 'sneeze': ease(0); if (this.t <= 0) this.state = 'walk'; break;
      case 'board': ease(0); this.face(Math.PI, 4, dt); if (this.t <= 0) this.roam(); break;
      case 'alarm': { const s = seat(this.target.c, this.target.r); ease(0, 14); this.face(Math.atan2(s.x - this.x, s.z - this.z), 12, dt); if (this.t <= 0) this.state = 'run'; break; }
      case 'run': ease(0, 14); if (this.go(dt, 5, 14) && !this.path.length) { this.state = 'aim'; this.t = 0.75; this.on('aim'); } break;
      case 'aim': { const s = seat(this.target.c, this.target.r); this.face(Math.atan2(s.x - this.x, s.z - this.z), 14, dt); this.moving = 0; if (this.t <= 0) { this.state = 'after'; this.t = 2.2; this.on('shot', this.target); } break; }
      case 'after': this.moving = 0; if (this.t <= 0) { this.on('calm'); this.target = null; this.roam(); this.warned = true; } break;
    }
    return this;
  }
  /* returns true while on the move, including the step that finishes the path */
  go(dt, speed, turn) {
    const p = this.path[0]; if (!p) { this.moving = 0; return true; }
    const dx = p[0] - this.x, dz = p[1] - this.z, d = Math.hypot(dx, dz);
    if (d < 0.03) { this.x = p[0]; this.z = p[1]; this.path.shift(); return true; }
    const want = Math.atan2(dx, dz), diff = Math.abs(wrap(want - this.yaw));
    /* a full about-turn is always announced by the two-second freeze */
    if (this.state === 'walk' && diff > 2.4 && !this.warned) { this.freeze(true); return false; }
    this.face(want, turn, dt);
    if (diff > 0.7) { this.moving = 0; return this.state !== 'walk'; }
    this.warned = false;
    const m = Math.min(d, speed * dt); this.x += dx / d * m; this.z += dz / d * m; this.moving = speed; this.dist += m;
    if (this.dist > (speed > 3 ? 1.05 : 0.68)) { this.dist = 0; this.on('step', speed); }
    return true;
  }
  /* angle between his gaze and a point, and how far it is */
  look(tx, tz) { const dx = tx - this.x, dz = tz - this.z; return { a: Math.abs(wrap(Math.atan2(dx, dz) - this.yaw - this.head)), d: Math.hypot(dx, dz) }; }
  get busy() { return ['alarm', 'run', 'aim', 'after'].includes(this.state); }
}

/* Seconds of staring at a phone before he reacts; a flash that lands in his eyes is noticed at once. */
export const PHONE_FOV = 0.92, FLASH_FOV = 0.9;
export function suspicion(t, s, dt, cur, out) {
  const l = t.look(s.x, s.z), seen = out && !t.busy && l.a < PHONE_FOV;
  return Math.max(0, Math.min(1, cur + (seen ? dt / (0.5 + l.d * 0.05) : -dt * 1.6)));
}
