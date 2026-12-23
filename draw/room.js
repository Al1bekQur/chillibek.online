// Правила игры. Работает только у хозяина комнаты, остальные присылают сюда свои действия.
(() => {
  const COLORS = ['#d6244a', '#2747d9', '#0b7a53', '#7c3aed', '#c2410c', '#0e7490', '#a21caf', '#4d6b00', '#8a5a00', '#be185d', '#1d6fd1', '#5b4636'];
  const LIMIT = COLORS.length, GRACE = 15000;
  const TIMES = [60, 90, 150];

  class Room {
    // send(link, msg), drop(link), items() отдаёт текущий рисунок
    constructor(code, { send, drop, items }) {
      Object.assign(this, { code, send, drop, items });
      this.players = []; this.links = new Map(); this.used = new Set(); this.flood = new Map();
      this.phase = 'lobby'; this.round = 0; this.host = this.drawer = null; this.result = null;
      this.time = 90; this.packs = ['easy', 'fun'];
      this.clock = setInterval(() => this.tick(), 500);
    }
    stop() { clearInterval(this.clock); }
    by(id) { return this.players.find(p => p.id === id); }
    get here() { return this.players.filter(p => p.link); }

    handle(link, m) {
      if (!m || typeof m !== 'object') return;
      this.tick();
      if (m.t === 'hi') return this.enter(link, m);
      const p = this.by(this.links.get(link));
      if (!p) return;
      const boss = p.id === this.host, draws = p.id === this.drawer && this.phase === 'draw';
      if (m.t === 'ink' && draws && Array.isArray(m.ops)) this.toAll({ t: 'ink', ops: m.ops.slice(0, 300) }, p);
      else if (m.t === 'say') this.say(p, m.text);
      else if (m.t === 'swap' && draws && this.swap) { this.swap = false; this.deal(); this.toAll({ t: 'ink', ops: [{ k: 'x' }] }); this.share(); }
      else if (m.t === 'leave') this.remove(p);
      else if (boss && m.t === 'start' && this.phase !== 'draw') this.start();
      else if (boss && m.t === 'set' && this.phase !== 'draw') {
        if (TIMES.includes(m.time)) this.time = m.time;
        const ids = Words.packs.map(x => x.id).filter(id => Array.isArray(m.packs) && m.packs.includes(id));
        if (ids.length) this.packs = ids;
        this.share();
      } else if (boss && m.t === 'close') this.close();
    }

    enter(link, m) {
      const name = String(m.name || '').replace(/\s+/g, ' ').trim().slice(0, 14) || 'Гость';
      let face = Math.abs(Math.trunc(Number(m.face))) % 10000 || 0;
      let id = typeof m.pid === 'string' ? m.pid.slice(0, 40) : '', p = this.by(id);
      // Копия вкладки приносит чужой номер: заводим нового игрока, если прежний на месте.
      if (p && p.link && p.link !== link && !m.again) { p = null; id = Net.uid(); }
      if (p) {
        if (p.link && p.link !== link) { this.links.delete(p.link); this.drop(p.link); }
        Object.assign(p, { link, name, face, lost: 0 });
      } else {
        if (this.players.length >= LIMIT) { this.send(link, { t: 'full' }); return this.drop(link); }
        // Одинаковых лиц в комнате не бывает
        while (this.players.some(x => x.face % 108 === face % 108)) face++;
        const color = COLORS.find(c => !this.players.some(x => x.color === c));
        p = { id: id || Net.uid(), link, name, face, color, score: 0, lost: 0 };
        this.players.push(p);
        this.host ||= p.id;
        if (this.players.length > 1) this.note(`Новый игрок: ${name}`);
      }
      this.links.set(link, p.id);
      this.share();
      if (this.phase !== 'lobby') this.send(link, { t: 'sheet', items: this.items() });
    }

    lost(link) {
      const p = this.by(this.links.get(link));
      this.links.delete(link);
      if (p && p.link === link) { p.link = null; p.lost = Date.now(); this.share(); }
    }
    remove(p) {
      this.players = this.players.filter(x => x !== p);
      if (p.link) { this.links.delete(p.link); this.drop(p.link); }
      this.note(`Комнату покидает ${p.name}`);
      if (this.phase === 'draw' && (p.id === this.drawer || this.here.length < 2)) this.finish('left');
      else this.share();
    }

    start() {
      const all = this.here;
      if (all.length < 2) return;
      // Рандом, но без одного и того же художника два раунда подряд
      const pool = all.filter(p => p.id !== this.drawer);
      this.drawer = Words.any(pool.length ? pool : all).id;
      this.phase = 'draw'; this.round++; this.result = null; this.swap = true;
      this.end = Date.now() + this.time * 1000;
      this.deal();
      this.share();
      this.note(`Раунд ${this.round}. Рисует ${this.by(this.drawer).name}`);
    }
    deal() {
      Object.assign(this, Words.pick(this.packs, this.used));
      this.open = new Set(); this.hints = 0;
    }
    get mask() { return [...this.word].map((c, i) => c === ' ' || this.open.has(i) ? c : '_').join(''); }

    tick() {
      const now = Date.now();
      for (const p of this.players) if (p.lost && now - p.lost > GRACE) { this.remove(p); break; }
      if (this.phase !== 'draw') return;
      if (now >= this.end) return this.finish('time');
      const gone = 1 - (this.end - now) / (this.time * 1000), due = gone > .75 ? 2 : gone > .5 ? 1 : 0;
      if (this.hints < due) {
        this.hints++;
        const shut = [...this.word].map((c, i) => c !== ' ' && !this.open.has(i) ? i : -1).filter(i => i >= 0);
        for (let n = Math.floor(shut.length / 5); n > 0; n--) this.open.add(shut.splice(shut.indexOf(Words.any(shut)), 1)[0]);
        this.share();
      }
    }

    say(p, raw) {
      const text = String(raw || '').replace(/\s+/g, ' ').trim().slice(0, 80), now = Date.now();
      const recent = (this.flood.get(p.id) || []).filter(t => now - t < 4000);
      if (!text || recent.length >= 7) return;
      this.flood.set(p.id, [...recent, now]);
      if (this.phase === 'draw') {
        if (p.id === this.drawer) return;
        const guess = Words.norm(text), word = Words.norm(this.word);
        if (guess === word) {
          this.toAll({ t: 'chat', who: p.id, name: p.name, color: p.color, text, kind: 'hit' });
          return this.finish('guess', p);
        }
        this.toAll({ t: 'chat', who: p.id, name: p.name, color: p.color, text });
        if (Words.near(guess, word)) this.send(p.link, { t: 'chat', kind: 'near', text: 'Почти! Проверь буквы' });
      } else this.toAll({ t: 'chat', who: p.id, name: p.name, color: p.color, text });
    }

    finish(why, winner) {
      const left = Math.max(0, this.end - Date.now()), artist = this.by(this.drawer);
      this.phase = 'end';
      this.result = { why };
      if (winner) {
        const pts = 50 + Math.round(50 * left / (this.time * 1000));
        winner.score += pts;
        if (artist) artist.score += 40;
        this.result = { why, id: winner.id, name: winner.name, pts, secs: Math.max(1, Math.round(this.time - left / 1000)) };
      }
      this.share();
    }

    close() {
      this.stop();
      // Хозяин последним: после его выхода связь обрывается
      const all = this.here.sort((a, b) => (a.id === this.host) - (b.id === this.host));
      for (const p of all) { this.send(p.link, { t: 'closed' }); this.drop(p.link); }
    }

    toAll(m, except) { for (const p of this.here) if (p !== except) this.send(p.link, m); }
    note(text) { this.toAll({ t: 'chat', kind: 'note', text }); }
    share() {
      const players = this.players.map(({ id, name, face, color, score, link }) => ({ id, name, face, color, score, on: !!link }));
      for (const p of this.here) {
        const knows = this.phase === 'end' || (this.phase === 'draw' && p.id === this.drawer);
        this.send(p.link, {
          t: 'state', me: p.id, code: this.code, phase: this.phase, round: this.round, players, host: this.host, drawer: this.drawer,
          topic: this.topic, mask: this.phase === 'draw' ? this.mask : '', word: knows ? this.word : null, swap: !!this.swap,
          left: this.phase === 'draw' ? this.end - Date.now() : 0, time: this.time, packs: this.packs, result: this.result
        });
      }
    }
  }
  Room.TIMES = TIMES;
  window.Room = Room;
})();
