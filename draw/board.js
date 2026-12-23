// Лист: рисунок хранится списком действий, поэтому его можно отменять, повторять и досылать опоздавшим.
(() => {
  const W = 1200, H = 900;
  const hex = c => [1, 3, 5].map(i => parseInt(c.slice(i, i + 2), 16));
  const isColor = c => typeof c === 'string' && /^#[0-9a-f]{6}$/i.test(c);
  const num = (v, max) => Math.min(max, Math.max(0, Math.round(Number(v) || 0)));

  class Board {
    constructor(canvas) {
      canvas.width = W; canvas.height = H;
      this.cv = canvas;
      this.cx = canvas.getContext('2d', { willReadFrequently: true });
      this.items = []; this.playing = 0;
      this.wipe();
    }
    wipe() { this.cx.fillStyle = '#ffffff'; this.cx.fillRect(0, 0, W, H); }
    reset(items = []) { this.stop(); this.items = []; this.wipe(); for (const i of items) this.add(i); }
    stop() { cancelAnimationFrame(this.playing); this.playing = 0; }

    // k: s линия, p продолжение линии, f заливка, x чистый лист, u отмена
    add(op) {
      if (!op || typeof op !== 'object') return;
      if (op.k === 's' && isColor(op.c)) {
        const it = { k: 's', c: op.c, w: num(op.w, 120) || 1, p: this.points(op.p) };
        if (it.p.length < 2) return;
        this.items.push(it); this.line(it, 0);
      } else if (op.k === 'p') {
        const it = this.items.at(-1);
        if (!it || it.k !== 's') return;
        const from = it.p.length;
        it.p.push(...this.points(op.p)); this.line(it, from);
      } else if (op.k === 'f' && isColor(op.c)) {
        const it = { k: 'f', c: op.c, x: num(op.x, W - 1), y: num(op.y, H - 1) };
        this.items.push(it); this.fill(it);
      } else if (op.k === 'x') {
        if (this.items.length && this.items.at(-1).k !== 'x') { this.items.push({ k: 'x' }); this.wipe(); }
      } else if (op.k === 'u') {
        if (this.items.pop()) this.redraw();
      }
    }
    points(p) {
      if (!Array.isArray(p)) return [];
      const n = Math.min(p.length, 4000) & ~1, out = [];
      for (let i = 0; i < n; i += 2) out.push(num(p[i], W), num(p[i + 1], H));
      return out;
    }
    redraw() { this.wipe(); for (const it of this.items) this.paint(it); }
    paint(it) { it.k === 's' ? this.line(it, 0) : it.k === 'f' ? this.fill(it) : this.wipe(); }

    // Сглаживаем через середины отрезков, последняя точка в линии повторяется дважды. from: с какого числа в массиве дорисовать.
    line(it, from, to = it.p.length) {
      const { cx } = this, p = it.p;
      cx.strokeStyle = cx.fillStyle = it.c; cx.lineWidth = it.w; cx.lineCap = cx.lineJoin = 'round';
      if (from === 0) { cx.beginPath(); cx.arc(p[0], p[1], it.w / 2, 0, 7); cx.fill(); from = 2; }
      const mid = i => i <= 0 ? [p[0], p[1]] : [(p[i - 2] + p[i]) / 2, (p[i - 1] + p[i + 1]) / 2];
      for (let i = from; i < to; i += 2) {
        const a = mid(i - 2), b = mid(i);
        cx.beginPath(); cx.moveTo(a[0], a[1]); cx.quadraticCurveTo(p[i - 2], p[i - 1], b[0], b[1]);
        cx.stroke();
      }
    }
    fill({ c, x, y }) {
      const img = this.cx.getImageData(0, 0, W, H), d = new Uint32Array(img.data.buffer);
      const [r, g, b] = hex(c), paint = (255 << 24 | b << 16 | g << 8 | r) >>> 0, base = d[y * W + x];
      if (base === paint) return;
      const br = base & 255, bg = base >> 8 & 255, bb = base >> 16 & 255;
      const seen = new Uint8Array(W * H), stack = [y * W + x];
      const same = i => { const v = d[i]; return !seen[i] && Math.abs((v & 255) - br) + Math.abs((v >> 8 & 255) - bg) + Math.abs((v >> 16 & 255) - bb) < 150; };
      while (stack.length) {
        let i = stack.pop();
        if (!same(i)) continue;
        const row = i - i % W, end = row + W;
        while (i > row && same(i - 1)) i--;
        let up = false, down = false;
        for (; i < end && same(i); i++) {
          seen[i] = 1; d[i] = paint;
          if (i >= W) { const s = same(i - W); if (s && !up) stack.push(i - W); up = s; }
          if (i < W * (H - 1)) { const s = same(i + W); if (s && !down) stack.push(i + W); down = s; }
        }
      }
      this.cx.putImageData(img, 0, 0);
    }

    // Повтор рисунка целиком за несколько секунд
    replay(done) {
      this.stop(); this.wipe();
      const cost = it => it.k === 's' ? it.p.length / 2 : 12;
      const total = this.items.reduce((n, it) => n + cost(it), 0);
      const time = Math.min(7000, Math.max(1500, total * 14)), t0 = performance.now();
      let i = 0, at = 0, spent = 0;
      const step = now => {
        const goal = Math.min(1, (now - t0) / time) * total;
        while (i < this.items.length) {
          const it = this.items[i], c = cost(it);
          if (it.k === 's') {
            const to = Math.min(c, Math.floor(goal - spent)) * 2;
            if (to > at) { this.line(it, at, to); at = to; }
            if (at < it.p.length) break;
          } else { if (goal - spent < c) break; this.paint(it); }
          spent += c; i++; at = 0;
        }
        if (i < this.items.length) this.playing = requestAnimationFrame(step);
        else { this.playing = 0; this.redraw(); done && done(); }
      };
      this.playing = requestAnimationFrame(step);
    }
  }
  window.Board = Board; Board.W = W; Board.H = H;
})();
