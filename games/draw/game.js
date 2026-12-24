// Экран игрока: ввод, рисование, чат. У хозяина рядом живёт ещё и Room с правилами.
(() => {
  const $ = id => document.getElementById(id), body = document.body;
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const mem = (box, key, val) => { try { if (val === undefined) return box.getItem('kalyaka-' + key); val === null ? box.removeItem('kalyaka-' + key) : box.setItem('kalyaka-' + key, val); } catch { return null; } };
  const LETTERS = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
  const LOOKALIKE = { А: 'A', В: 'B', Е: 'E', К: 'K', М: 'M', Н: 'H', Р: 'P', С: 'C', Т: 'T', У: 'Y', Х: 'X' };
  const toCode = s => [...String(s || '').toUpperCase()].map(c => LOOKALIKE[c] || c).filter(c => LETTERS.includes(c)).join('').slice(0, 4);

  const board = new Board($('board'));
  let link = null, room = null, S = null, endAt = 0, lastSec = -1, retry = 0, code = '', busy = false, epoch = 0;

  /* Лица */
  const EYES = [
    '<circle cx="34" cy="44" r="6"/><circle cx="64" cy="42" r="6"/>',
    '<g fill="#fff"><circle cx="34" cy="44" r="12"/><circle cx="65" cy="43" r="9"/></g><circle cx="37" cy="46" r="5"/><circle cx="63" cy="45" r="4"/>',
    '<path d="M25 46q9-13 18 0M56 45q9-13 18 0"/>',
    '<circle cx="50" cy="42" r="15" fill="#fff"/><circle cx="54" cy="45" r="7"/>',
    '<path d="M27 37l14 12M41 37L27 49M58 36l14 12M72 36L58 48"/>',
    '<path d="M22 40h56"/><path d="M24 40q10 24 22 0zM54 40q12 24 22 0z" fill="#22183a"/>'
  ];
  const MOUTHS = [
    '<path d="M34 66q16 15 32-1"/>', '<path d="M34 64q16 24 32 0z" fill="#22183a"/>', '<circle cx="50" cy="70" r="7" fill="#22183a"/>',
    '<path d="M34 70q8-9 16 0t16-1"/>', '<path d="M34 66h32v10H34zM45 66v10M55 66v10" fill="#fff"/>', '<path d="M36 65q14 11 28 0"/><path d="M46 70v10q5 6 10 0V69z" fill="#ff8fa6"/>'
  ];
  const BLOBS = ['M50 6c30 0 44 18 43 44S78 95 49 94 6 77 7 48 22 6 50 6z', 'M18 14c18-10 50-10 66 2s12 50 4 68-62 12-74 2S2 24 18 14z', 'M50 5c14 0 20 10 30 22s18 34 6 52-56 18-72 4-8-40 4-56S36 5 50 5z'];
  const paintFace = (node, n, color) => {
    n = Math.abs(n | 0);
    node.innerHTML = `<svg viewBox="0 0 100 100" aria-hidden="true"><path d="${BLOBS[(n / 36 | 0) % 3]}"/><g fill="#22183a" stroke="#22183a" stroke-width="5" stroke-linecap="round" stroke-linejoin="round">${EYES[n % 6].replace(/<path d="([^"]+)"\/>/g, '<path fill="none" d="$1"/>')}${MOUTHS[(n / 6 | 0) % 6].replace(/<path d="([^"]+)"\/>/g, '<path fill="none" d="$1"/>')}</g></svg>`;
    // На лице своя, более светлая версия цвета игрока, иначе не видно глаз
    node.querySelector('path').style.fill = `color-mix(in oklab, ${color} 62%, white)`;
    return node;
  };
  const face = p => paintFace(el('span', 'face'), p.face, p.color);

  /* Звук */
  let audio, muted = mem(localStorage, 'mute') === '1';
  const beep = (...notes) => {
    if (muted) return;
    try {
      audio ||= new AudioContext();
      notes.forEach((f, i) => {
        const t = audio.currentTime + i * .09, o = audio.createOscillator(), g = audio.createGain();
        o.type = 'triangle'; o.frequency.value = f;
        g.gain.setValueAtTime(.0001, t); g.gain.exponentialRampToValueAtTime(.16, t + .01); g.gain.exponentialRampToValueAtTime(.0001, t + .22);
        o.connect(g).connect(audio.destination); o.start(t); o.stop(t + .25);
      });
    } catch { /* без звука тоже можно играть */ }
  };
  const showMute = () => { body.classList.toggle('muted', muted); $('mute').setAttribute('aria-pressed', muted); };
  $('mute').onclick = () => { muted = !muted; mem(localStorage, 'mute', muted ? '1' : '0'); showMute(); beep(520); };
  showMute();

  let toastTimer;
  const toast = (text, keep) => { $('toast').textContent = text; $('toast').classList.add('on'); clearTimeout(toastTimer); if (!keep) toastTimer = setTimeout(hush, 3500); };
  const hush = () => $('toast').classList.remove('on');

  /* Главный экран */
  let myFace = Number(mem(localStorage, 'face')) || 1 + Math.floor(Math.random() * 107);
  const drawMine = () => paintFace($('myFace'), myFace, '#2747d9');
  $('myFace').onclick = () => { myFace = 1 + Math.floor(Math.random() * 107); mem(localStorage, 'face', String(myFace)); drawMine(); };
  drawMine();
  $('name').value = mem(localStorage, 'name') || '';
  $('code').oninput = e => { const c = toCode(e.target.value); if (c !== e.target.value) e.target.value = c; };
  $('code').value = toCode(new URLSearchParams(location.search).get('room'));

  const setBusy = (on, text) => { busy = on; $('create').disabled = $('join').disabled = on; $('oops').textContent = text || ''; };
  const nameOk = () => {
    const n = $('name').value.trim();
    if (!n) { $('oops').textContent = 'Сначала впиши имя'; $('name').focus(); return false; }
    mem(localStorage, 'name', n); mem(localStorage, 'face', String(myFace));
    return true;
  };
  const setUrl = c => { const u = new URL(location.href); c ? u.searchParams.set('room', c) : u.searchParams.delete('room'); try { history.replaceState(null, '', u); } catch { /* открыто файлом */ } };
  const hello = again => ({ t: 'hi', name: $('name').value.trim(), face: myFace, pid: mem(sessionStorage, 'pid'), again });
  const WHY = { missing: 'Такой комнаты нет. Проверь код.', network: 'Не получилось соединиться. Проверь интернет и попробуй ещё раз.', taken: 'Не получилось создать комнату. Попробуй ещё раз.' };

  function goHome(text) {
    epoch++;
    if (room) room.stop();
    if (link) link.close();
    link = room = S = null; retry = 0; endAt = 0;
    mem(sessionStorage, 'room', null); setUrl(null);
    $('log').textContent = ''; $('code').value = ''; board.reset(); pending = []; pen = null;
    if ($('ask').open) $('ask').close('no');
    body.className = muted ? 'muted' : ''; body.dataset.screen = 'home';
    setBusy(false); hush();
    if (text) toast(text);
  }

  $('create').onclick = () => { if (!busy && nameOk()) host(3); };
  function host(tries) {
    const c = Array.from({ length: 4 }, () => Words.any([...LETTERS])).join(''), turn = ++epoch;
    setBusy(true, 'Создаю комнату');
    const net = Net.host(c, {
      open() {
        if (turn !== epoch) return;
        code = c; link = net;
        room = new Room(c, {
          send: (to, m) => to === 'me' ? receive(structuredClone(m)) : net.send(to, m),
          drop: to => { if (to !== 'me') net.drop(to); },
          items: () => { flush(); return board.items; }
        });
        setBusy(false);
        mem(sessionStorage, 'pid', null);
        act(hello());
      },
      message: (from, m) => { if (room && turn === epoch) room.handle(from, m); },
      leave: from => { if (room && turn === epoch) room.lost(from); },
      error: why => { if (turn !== epoch) return; why === 'taken' && tries ? host(tries - 1) : setBusy(false, WHY[why]); }
    });
  }

  $('enter').onsubmit = e => {
    e.preventDefault();
    if (busy) return;
    const c = toCode($('code').value);
    if (document.activeElement === $('name') && !c) return $('name').blur();
    if (!nameOk()) return;
    if (c.length < 4) { $('oops').textContent = 'В коде должно быть 4 знака'; $('code').focus(); return; }
    join(c);
  };
  function join(c, again) {
    const turn = ++epoch;
    if (!again) setBusy(true, 'Захожу в комнату');
    const net = Net.join(c, {
      open() { if (turn === epoch) net.send(hello(again)); },
      message(m) { if (turn !== epoch) return; if (retry) { retry = 0; hush(); } receive(m); },
      leave() { if (turn === epoch) reconnect(); },
      error(why) {
        if (turn !== epoch) return;
        if (again) return reconnect();
        setBusy(false, WHY[why]); mem(sessionStorage, 'room', null);
      }
    });
    code = c; link = net;
  }
  function reconnect() {
    if (++retry > 4) return goHome('Комнаты больше нет: пропала связь с её хозяином');
    toast('Связь пропала, возвращаю в игру', true);
    const turn = epoch;
    setTimeout(() => { if (turn === epoch) join(code, true); }, retry === 1 ? 300 : 2000);
  }
  // Действие игрока: у хозяина сразу в правила, у остальных по сети
  function act(m) { room ? room.handle('me', m) : link && link.send(m); }

  function receive(m) {
    if (!m || typeof m !== 'object') return;
    if (m.t === 'state') update(m);
    else if (m.t === 'ink') { if (Array.isArray(m.ops)) m.ops.forEach(o => board.add(o)); blank(); }
    else if (m.t === 'sheet') { board.reset(Array.isArray(m.items) ? m.items : []); blank(); }
    else if (m.t === 'chat') chat(m);
    else if (m.t === 'closed') goHome('Комната закрыта');
    else if (m.t === 'full') goHome('В комнате уже 12 игроков, мест нет');
  }

  /* Состояние комнаты */
  const isHost = () => S && S.me === S.host, draws = () => S && S.phase === 'draw' && S.me === S.drawer;
  const by = id => S.players.find(p => p.id === id), nameOf = id => (by(id) || { name: 'игрок' }).name;

  function update(s) {
    const was = S, fresh = !was || was.round !== s.round;
    S = s; code = s.code;
    if (!was) {
      setBusy(false); mem(sessionStorage, 'pid', s.me);
      if (!room) { mem(sessionStorage, 'room', s.code); setUrl(s.code); }
    }
    if (was && s.players.length > was.players.length) beep(440, 660);
    endAt = s.phase === 'draw' ? performance.now() + s.left : 0;
    body.dataset.screen = s.phase === 'lobby' ? 'lobby' : 'play';
    body.classList.toggle('draws', draws());
    if (fresh && s.phase === 'draw') { board.reset(); pending = []; pen = null; lastSec = -1; $('guess').value = ''; if (matchMedia('(pointer: fine)').matches && !draws()) $('guess').focus(); if (was) beep(520, 660, 780); }
    if (s.phase !== 'draw') pen = null;
    s.phase === 'lobby' ? lobby() : play();
    if (was && was.phase === 'draw' && s.phase === 'end') {
      if (s.result.why === 'guess') { beep(523, 659, 784, 1047); confetti(); } else beep(330, 262);
      if (document.activeElement === $('guess') && matchMedia('(pointer: coarse)').matches) $('guess').blur();
    }
    $('log').scrollTop = $('log').scrollHeight;
    clock();
  }

  const chips = (box, all, on, click) => {
    box.querySelectorAll('button').forEach(b => b.remove());
    for (const [val, name] of all) { const b = el('button', '', name); b.type = 'button'; b.setAttribute('aria-pressed', on.includes(val)); b.onclick = () => click(val); box.append(b); }
  };
  const met = new Set();
  function lobby() {
    document.querySelectorAll('[data-code]').forEach(n => n.textContent = S.code);
    $('netNote').textContent = location.protocol === 'file:' ? 'Игра открыта файлом: ссылка сработает только на этом компьютере, а код подойдёт всем, у кого есть игра.' : Net.online ? 'Отправь друзьям ссылку или продиктуй код.' : 'Локальный режим: ссылка открывается в другой вкладке этого же браузера.';
    $('people').replaceChildren(...S.players.map(p => {
      const li = el('li', (p.on ? '' : 'off ') + (met.has(p.id) ? '' : 'new')); met.add(p.id); li.append(face(p), p.name);
      if (p.id === S.host) li.append(el('small', '', 'хозяин'));
      return li;
    }));
    $('setup').disabled = !isHost();
    chips($('packs'), Words.packs.map(p => [p.id, p.name]), S.packs, id => act({ t: 'set', packs: S.packs.includes(id) ? S.packs.filter(x => x !== id) : [...S.packs, id] }));
    chips($('times'), Room.TIMES.map(t => [t, `${t} с`]), [S.time], time => act({ t: 'set', time }));
    const alone = S.players.filter(p => p.on).length < 2;
    $('start').hidden = !isHost(); $('start').disabled = alone;
    $('lobbyWait').textContent = isHost() ? (alone ? 'Нужен хотя бы ещё один игрок' : '') : `Игру начнёт ${nameOf(S.host)}`;
  }

  function play() {
    const end = S.phase === 'end', mine = draws(), text = S.word || S.mask;
    $('hintline').textContent = end ? 'Это было' : mine ? 'Твоё слово' : `${S.topic}, букв: ${[...S.mask].filter(c => c !== ' ').length}`;
    $('word').replaceChildren(...text.split(' ').map(w => {
      const b = el('b');
      if (S.word) b.textContent = w; else b.append(...[...w].map(c => el('i', '', c === '_' ? '' : c)));
      return b;
    }));
    $('swap').hidden = !mine || !S.swap;
    $('tools').hidden = !mine; $('result').hidden = !end;
    $('score').replaceChildren(...[...S.players].sort((a, b) => b.score - a.score).map(p => {
      const li = el('li', (p.on ? '' : 'off ') + (p.id === S.drawer && !end ? 'art' : '')), t = el('span', '', p.name);
      t.append(el('small', '', p.id === S.drawer && !end ? 'рисует' : String(p.score))); li.append(face(p), t); return li;
    }));
    $('guess').disabled = mine;
    $('guess').placeholder = mine ? 'Сейчас рисуешь ты' : end ? 'Написать в чат' : 'Что это?';
    $('say').querySelector('button').disabled = mine;
    if (end) {
      const r = S.result, alone = S.players.filter(p => p.on).length < 2;
      $('verdict').textContent = r.why === 'guess' ? 'Слово угадано!' : r.why === 'time' ? 'Время вышло' : 'Раунд прерван';
      $('credit').textContent = r.why === 'guess' ? `${r.name}: верный ответ за ${r.secs} с, +${r.pts}` : r.why === 'time' ? 'Никто не назвал слово' : 'Игроков не хватает, чтобы доиграть';
      for (const id of ['again', 'shut']) $(id).hidden = !isHost();
      $('again').disabled = alone;
      $('endWait').textContent = isHost() ? (alone ? 'Для нового раунда нужен ещё игрок' : '') : `Что дальше, решает ${nameOf(S.host)}`;
    }
    blank();
  }
  function blank() {
    $('blank').textContent = S && S.phase === 'draw' && !board.items.length ? (draws() ? 'Рисуй здесь' : `${nameOf(S.drawer)} думает, с чего начать`) : '';
  }

  function chat(m) {
    const log = $('log'), stick = log.scrollHeight - log.scrollTop - log.clientHeight < 60;
    const li = el('li', ['hit', 'near', 'note'].includes(m.kind) ? m.kind : '');
    if (m.name) { const b = el('b', '', m.name); if (/^#[0-9a-f]{6}$/i.test(m.color)) b.style.color = m.color; li.append(b); }
    if (S && m.who === S.me) li.classList.add('mine');
    li.append(String(m.text)); log.append(li);
    while (log.children.length > 150) log.firstChild.remove();
    if (stick || li.classList.contains('mine')) log.scrollTop = log.scrollHeight;
    if (m.kind === 'near') beep(600, 500);
  }
  $('say').onsubmit = e => { e.preventDefault(); const t = $('guess').value.trim(); if (t) act({ t: 'say', text: t }); $('guess').value = ''; };

  function clock() {
    const on = !!endAt, left = Math.max(0, endAt - performance.now()), sec = Math.ceil(left / 1000);
    $('clock').textContent = on ? sec : ''; $('fuse').style.transform = `scaleX(${on ? left / (S.time * 1000) : 0})`;
    body.classList.toggle('hurry', on && sec <= 10);
    if (on && sec !== lastSec) { if (sec <= 5 && sec > 0 && lastSec > 0) beep(880); lastSec = sec; if (!sec) act({ t: 'ping' }); }
  }
  setInterval(() => { if (S) clock(); }, 200);
  // Сигналы гостей не дают часам хозяина уснуть, когда его вкладка свёрнута
  setInterval(() => { if (S && !room) act({ t: 'ping' }); }, 3000);

  /* Рисование */
  const COLORS = [['#22183a', 'Чёрный'], ['#8b8798', 'Серый'], ['#e0243f', 'Красный'], ['#ff7a1a', 'Оранжевый'], ['#ffc52e', 'Жёлтый'], ['#2fa84f', 'Зелёный'], ['#12b5b0', 'Бирюзовый'], ['#3aa0ff', 'Голубой'], ['#2747d9', 'Синий'], ['#8a3ffc', 'Фиолетовый'], ['#ff6fa3', 'Розовый'], ['#8a5230', 'Коричневый']];
  const SIZES = [[6, 'Тонкая'], [14, 'Средняя'], [30, 'Толстая'], [64, 'Огромная']];
  let color = COLORS[0][0], size = 14, tool = 'pen', pen = null, pending = [];
  const pick = () => {
    [...$('pens').children].forEach((b, i) => b.setAttribute('aria-pressed', tool !== 'rub' && COLORS[i][0] === color));
    [...$('sizes').children].forEach((b, i) => b.setAttribute('aria-pressed', SIZES[i][0] === size));
    document.querySelectorAll('[data-tool]').forEach(b => b.setAttribute('aria-pressed', b.dataset.tool === tool));
  };
  for (const [c, name] of COLORS) { const b = el('button'); b.type = 'button'; b.style.setProperty('--c', c); b.setAttribute('aria-label', name); b.title = name; b.onclick = () => { color = c; if (tool === 'rub') tool = 'pen'; pick(); }; $('pens').append(b); }
  SIZES.forEach(([w, name], i) => { const b = el('button'), dot = el('i'); b.type = 'button'; b.setAttribute('aria-label', name); b.title = name; dot.style.width = dot.style.height = `${6 + i * 6}px`; b.append(dot); b.onclick = () => { size = w; pick(); }; $('sizes').append(b); });
  document.querySelectorAll('[data-tool]').forEach(b => b.onclick = () => { tool = tool === b.dataset.tool ? 'pen' : b.dataset.tool; pick(); });
  pick();

  const put = op => { board.add(op); pending.push(op); blank(); };
  const flush = () => { if (!pending.length) return; const ops = pending; pending = []; if (draws()) act({ t: 'ink', ops }); };
  setInterval(flush, 50);
  const spot = e => { const r = $('board').getBoundingClientRect(); return [Math.round((e.clientX - r.left) / r.width * Board.W), Math.round((e.clientY - r.top) / r.height * Board.H)]; };
  $('board').onpointerdown = e => {
    if (!draws() || e.button || pen) return;
    e.preventDefault();
    const [x, y] = spot(e);
    if (tool === 'fill') return put({ k: 'f', c: color, x, y });
    try { $('board').setPointerCapture(e.pointerId); } catch { /* указатель уже отпущен */ }
    pen = { id: e.pointerId, x, y };
    put({ k: 's', c: tool === 'rub' ? '#ffffff' : color, w: tool === 'rub' ? size * 1.6 : size, p: [x, y] });
  };
  $('board').onpointermove = e => {
    if (!pen || e.pointerId !== pen.id) return;
    const p = [], raw = e.getCoalescedEvents ? e.getCoalescedEvents() : [];
    for (const one of raw.length ? raw : [e]) { const [x, y] = spot(one); if (Math.hypot(x - pen.x, y - pen.y) >= 4) { p.push(x, y); pen.x = x; pen.y = y; } }
    if (p.length) put({ k: 'p', p });
  };
  $('board').onpointerup = $('board').onpointercancel = e => { if (!pen || e.pointerId !== pen.id) return; put({ k: 'p', p: [pen.x, pen.y] }); pen = null; };
  $('undo').onclick = () => { if (draws() && !pen) put({ k: 'u' }); };
  $('wipe').onclick = () => { if (draws() && !pen) put({ k: 'x' }); };
  addEventListener('keydown', e => { if ((e.ctrlKey || e.metaKey) && e.code === 'KeyZ' && draws()) { e.preventDefault(); $('undo').click(); } });

  /* Кнопки комнаты */
  $('start').onclick = $('again').onclick = () => act({ t: 'start' });
  $('swap').onclick = () => { pending = []; pen = null; act({ t: 'swap' }); };
  $('shut').onclick = () => act({ t: 'close' });
  $('replay').onclick = () => board.replay();
  $('save').onclick = () => { const a = el('a'); a.download = `каляка-${S.word}.png`; board.stop(); board.redraw(); a.href = $('board').toDataURL('image/png'); a.click(); };
  document.querySelectorAll('[data-exit]').forEach(b => b.onclick = () => { if (isHost()) $('ask').showModal(); else { act({ t: 'leave' }); goHome(); } });
  $('ask').querySelector('form').onsubmit = e => { if (e.submitter && e.submitter.value === 'yes') act({ t: 'close' }); };
  $('copy').onclick = async () => {
    const u = new URL(location.href); u.searchParams.set('room', S.code);
    try { await navigator.clipboard.writeText(u.href); toast('Ссылка скопирована'); } catch { toast(`Код комнаты: ${S.code}`); }
  };

  function confetti() {
    if (calm) return;
    for (let i = 0; i < 44; i++) {
      const b = el('i', 'bit'), w = 26 + Math.random() * 50;
      b.style.cssText = `left:${Math.random() * 100}vw;top:-20px;width:${w}px;height:${7 + Math.random() * 7}px;background:${COLORS[2 + i % 9][0]}`;
      body.append(b);
      b.animate([{ transform: `rotate(${Math.random() * 360}deg)` }, { transform: `translate(${Math.random() * 200 - 100}px, 110vh) rotate(${Math.random() * 900 - 450}deg)` }], { duration: 1500 + Math.random() * 1600, delay: Math.random() * 350, easing: 'cubic-bezier(.3,.2,.7,1)' }).onfinish = () => b.remove();
    }
  }

  addEventListener('beforeunload', e => { if (room && S && S.players.length > 1) e.preventDefault(); });
  addEventListener('pagehide', () => { if (link) link.close(); });
  addEventListener('pageshow', e => { if (e.persisted) location.reload(); });

  // Обновили страницу во время игры: возвращаемся в ту же комнату
  const back = mem(sessionStorage, 'room');
  if (back && back === $('code').value && $('name').value.trim()) join(back);
  else mem(sessionStorage, 'pid', null);
})();
