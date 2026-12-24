// Связь между игроками. Комнату держит вкладка того, кто её создал.
// localhost: вкладки одного браузера (BroadcastChannel).
// Сайт, открытие файлом или ?net=online: браузеры напрямую друг с другом (WebRTC через PeerJS).
(() => {
  const LIB = 'https://cdn.jsdelivr.net/npm/peerjs@1.5.5/dist/peerjs.min.js';
  const LIB_HASH = 'sha384-x0YgkOr/3UOZP2CRDxGW9e0Q+2Qjyr3uJrm4xU32Y7ZCNAo7Cc7bjhrZMi/dwczu';
  const PREFIX = 'chillibek-kalyaka-';
  const forced = new URLSearchParams(location.search).get('net');
  const atHome = /^(localhost|127\.0\.0\.1|\[::1\])$/.test(location.hostname);
  const online = forced ? forced === 'online' : !atHome;
  const uid = () => Array.from(crypto.getRandomValues(new Uint32Array(3)), n => n.toString(36)).join('');

  const local = {
    host(code, on) {
      const bus = new BroadcastChannel(PREFIX + code), me = uid(), guests = new Set();
      let open = false;
      const post = (to, d) => bus.postMessage({ from: me, to, d });
      bus.onmessage = ({ data: m }) => {
        // Две вкладки не могут держать одну комнату: старая хозяйка отзывается первой.
        if (m.claim) { if (open) bus.postMessage({ from: me, to: m.from, taken: 1 }); return; }
        if (m.taken && m.to === me && !open) { clearTimeout(wait); bus.close(); on.error('taken'); return; }
        if (!open || (m.to !== me && m.to !== 'host')) return;
        if (m.bye) { if (guests.delete(m.from)) on.leave(m.from); return; }
        guests.add(m.from);
        on.message(m.from, m.d);
      };
      bus.postMessage({ from: me, claim: 1 });
      const wait = setTimeout(() => { open = true; on.open(); }, 150);
      return {
        send: post,
        drop(id) { guests.delete(id); bus.postMessage({ from: me, to: id, bye: 1 }); },
        close() { clearTimeout(wait); for (const id of guests) bus.postMessage({ from: me, to: id, bye: 1 }); bus.close(); }
      };
    },
    join(code, on) {
      const bus = new BroadcastChannel(PREFIX + code), me = uid();
      let host = null, dead = false;
      const end = () => { dead = true; clearTimeout(wait); bus.close(); };
      const wait = setTimeout(() => { if (!host) { end(); on.error('missing'); } }, 1500);
      bus.onmessage = ({ data: m }) => {
        if (m.to !== me || dead) return;
        if (m.bye) { end(); on.leave(); return; }
        host = m.from; clearTimeout(wait);
        on.message(m.d);
      };
      setTimeout(() => { if (!dead) on.open(); });
      return {
        send(d) { if (!dead) bus.postMessage({ from: me, to: host || 'host', d }); },
        close() { if (!dead) { bus.postMessage({ from: me, to: host || 'host', bye: 1 }); end(); } }
      };
    }
  };

  let lib;
  const load = () => lib ||= new Promise((ok, no) => {
    const s = document.createElement('script');
    s.src = LIB; s.integrity = LIB_HASH; s.crossOrigin = 'anonymous';
    s.onload = ok; s.onerror = () => { lib = null; s.remove(); no(); };
    document.head.append(s);
  });

  const remote = {
    host(code, on) {
      const links = new Map();
      let peer, dead = false, ready = false;
      const lose = id => { if (links.delete(id) && !dead) on.leave(id); };
      load().then(() => {
        if (dead) return;
        peer = new Peer(PREFIX + code);
        peer.on('open', () => { if (!ready) { ready = true; on.open(); } });
        peer.on('error', e => { if (!ready && !dead) { dead = true; peer.destroy(); on.error(e.type === 'unavailable-id' ? 'taken' : 'network'); } });
        // Посредник отвалился, но игра идёт напрямую. Возвращаемся, чтобы могли войти новые.
        peer.on('disconnected', () => setTimeout(() => { if (!dead && !peer.destroyed && peer.disconnected) peer.reconnect(); }, 2000));
        peer.on('connection', c => {
          const id = uid();
          links.set(id, c);
          c.on('data', d => { if (links.has(id)) on.message(id, d); });
          c.on('close', () => lose(id));
          c.on('error', () => lose(id));
        });
      }, () => { if (!dead) on.error('network'); });
      return {
        send(id, d) { const c = links.get(id); if (c && c.open) c.send(d); },
        drop(id) { const c = links.get(id); links.delete(id); if (c) setTimeout(() => c.close(), 300); },
        close() { dead = true; setTimeout(() => peer && peer.destroy(), 400); }
      };
    },
    join(code, on) {
      let peer, link, dead = false, ready = false;
      const fail = why => { if (dead) return; dead = true; clearTimeout(wait); if (peer) peer.destroy(); ready ? on.leave() : on.error(why); };
      const wait = setTimeout(() => fail('network'), 15000);
      load().then(() => {
        if (dead) return;
        peer = new Peer();
        peer.on('error', e => { if (!ready) fail(e.type === 'peer-unavailable' ? 'missing' : 'network'); });
        peer.on('open', () => {
          if (link) return;
          link = peer.connect(PREFIX + code, { reliable: true });
          link.on('open', () => { ready = true; clearTimeout(wait); on.open(); });
          link.on('data', d => { if (!dead) on.message(d); });
          link.on('close', () => fail());
          link.on('error', () => fail('network'));
        });
      }, () => fail('network'));
      return {
        send(d) { if (link && link.open) link.send(d); },
        close() { dead = true; clearTimeout(wait); if (link) link.close(); if (peer) peer.destroy(); }
      };
    }
  };

  window.Net = { ...(online ? remote : local), online, uid };
})();
