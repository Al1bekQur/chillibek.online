// Cloudflare Worker: бесплатный DDoS-щит перед kali.pythonanywhere.com.
// Cloudflare принимает весь трафик на своей сети (L3/L4/L7 DDoS-защита),
// а сюда доходят только запросы, которые он пропустил. Worker пересылает их
// на PythonAnywhere и передаёт WAF настоящий IP клиента вместе с секретом,
// чтобы WAF мог отличить запрос от Worker'а от подделки напрямую на origin.

const DEFAULT_ORIGIN = 'https://kali.pythonanywhere.com';

// Заголовки, которые клиент мог подделать. Удаляем ДО того, как ставим свои.
const STRIPPED_REQUEST_HEADERS = [
  'host',
  'x-chillibek-edge-secret',
  'x-chillibek-client-ip',
  'x-real-ip',
  'x-forwarded-for',
  'x-forwarded-proto',
  'x-forwarded-host',
  'forwarded',
];

export default {
  async fetch(request, env) {
    const secret = env.EDGE_SECRET || '';
    if (secret.length < 32) {
      return new Response('Edge proxy is not configured.', { status: 500 });
    }
    const origin = new URL(env.ORIGIN || DEFAULT_ORIGIN);
    const incoming = new URL(request.url);
    const target = new URL(incoming.pathname + incoming.search, origin);

    // Cloudflare сам выставляет CF-Connecting-IP; клиент подделать его не может.
    const clientIp = request.headers.get('cf-connecting-ip');
    if (!clientIp) {
      return new Response('Client address unavailable.', { status: 400 });
    }

    const headers = new Headers(request.headers);
    for (const name of STRIPPED_REQUEST_HEADERS) headers.delete(name);
    headers.set('x-chillibek-client-ip', clientIp);
    headers.set('x-chillibek-edge-secret', secret);

    const init = { method: request.method, headers, redirect: 'manual' };
    if (request.method !== 'GET' && request.method !== 'HEAD') init.body = request.body;

    const upstream = await fetch(target, init);
    const response = new Response(upstream.body, upstream);

    // Редиректы origin'а на kali.pythonanywhere.com возвращаем на адрес Worker'а,
    // чтобы пользователь не уходил мимо Cloudflare.
    const location = response.headers.get('location');
    if (location && location.startsWith(origin.origin)) {
      response.headers.set('location', incoming.origin + location.slice(origin.origin.length));
    }
    return response;
  },
};
