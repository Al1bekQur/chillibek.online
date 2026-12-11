# Бесплатная защита от DDoS через Cloudflare

## Зачем

WAF Chillibek работает внутри WSGI-воркера PythonAnywhere. Он ограничивает частоту
запросов (120 за 60 с на IP), число одновременных запросов и попытки входа, то есть
защищает от DoS на уровне приложения. Но сетевой DDoS (миллионы запросов, SYN/UDP-флуд)
кладёт сервер раньше, чем запрос доходит до WAF ([PYTHONANYWHERE_WAF.md](PYTHONANYWHERE_WAF.md)).

Решение — двухуровневая защита:

```
Пользователь ──► Cloudflare (Free) ──► Worker chillibek-edge ──► PythonAnywhere ──► WAF ──► Flask
                 L3/L4/L7 DDoS,         настоящий IP + секрет      kali.pythonanywhere.com
                 Bot Fight, rate rule
```

* **Cloudflare** — сетевой DDoS, боты, грубый флуд. Бесплатно, без лимита по объёму атаки.
* **WAF Chillibek** — SQLi, XSS, перебор паролей, лимиты на каждого реального клиента.

## Что уже сделано в коде

| Файл | Что |
| --- | --- |
| [deploy/cloudflare-worker/worker.js](deploy/cloudflare-worker/worker.js) | Прокси на `kali.pythonanywhere.com`. Удаляет поддельные `X-Forwarded-*`/`X-Real-IP`, передаёт `CF-Connecting-IP` как `X-Chillibek-Client-IP` и секрет `X-Chillibek-Edge-Secret`. Переписывает редиректы на адрес Worker'а. |
| [deploy/cloudflare-worker/wrangler.toml](deploy/cloudflare-worker/wrangler.toml) | Конфиг для деплоя. Секрета в нём нет. |
| [waf/config.py](waf/config.py) | `WAF_EDGE_PROXY_SECRET`, `WAF_EDGE_PROXY_REQUIRED`. |
| [waf/wsgi.py](waf/wsgi.py) | Если секрет совпал (сравнение `hmac.compare_digest`), IP клиента берётся из `X-Chillibek-Client-IP`. Без секрета заголовок игнорируется. Оба заголовка всегда удаляются до WAF и Flask. В режиме `REQUIRED` запросы в обход Cloudflare получают 403 до инспекции. |
| [waf/tests/test_wsgi.py](waf/tests/test_wsgi.py) | Тесты `test_cloudflare_edge_*`. |

Без переменной `WAF_EDGE_PROXY_SECRET` поведение WAF не меняется.

## Шаги (делаешь сам, всё бесплатно)

### 1. Аккаунт и домен в Cloudflare

1. Зарегистрируйся на <https://dash.cloudflare.com/sign-up>, тариф **Free**.
2. **Add a site** → `chillibek.online`. Cloudflare импортирует DNS-записи — проверь,
   что записи GitHub Pages (`A 185.199.108–111.153` или `CNAME`) на месте.
3. У регистратора домена замени NS-серверы на два, которые покажет Cloudflare.
   Активация обычно занимает от минут до суток.
4. **SSL/TLS → Overview → Full (strict)**. **Edge Certificates → Always Use HTTPS: On**.

### 2. Секрет

Сгенерируй случайную строку (64 символа):

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Никуда не коммить. Он нужен в двух местах: в Worker и в env-файле на PythonAnywhere.

### 3. Деплой Worker'а

```powershell
cd deploy\cloudflare-worker
```

```powershell
npx wrangler login
```

```powershell
npx wrangler secret put EDGE_SECRET
```

```powershell
npx wrangler deploy
```

Потом в `wrangler.toml` раскомментируй `routes` (`app.chillibek.online`) и снова
`npx wrangler deploy` — Cloudflare сам создаст DNS-запись и сертификат.
Бесплатный лимит Workers — 100 000 запросов в день.

### 4. WAF на PythonAnywhere (только после отдельной проверки на staging)

В `/home/kali/.config/chillibek-waf.env` добавь:

```
WAF_EDGE_PROXY_SECRET=<тот же секрет>
WAF_EDGE_PROXY_REQUIRED=false
```

Обнови код, нажми **Reload** на вкладке Web. Сначала `REQUIRED=false`: сайт работает
и напрямую, и через Cloudflare. Проверь `https://app.chillibek.online/health` и
что на дашборде WAF в событиях видны реальные IP, а не адреса Cloudflare.

Когда всё работает — `WAF_EDGE_PROXY_REQUIRED=true` и Reload. Теперь прямые запросы на
`kali.pythonanywhere.com` получают дешёвый 403 до инспекции. Дашборд и настройки
открывай через `https://app.chillibek.online/dashboard`.

### 5. Ссылки на сайте

Переключи `data-api-base` в `index.html`, `admin.html`, `kitchen.html` и редиректы в
`deploy/pages-gateway/*.html` с `https://kali.pythonanywhere.com` на
`https://app.chillibek.online`. Обнови проверки в `deploy/release.py`. Это
изменение продакшена — делать в отдельном релизе по [RELEASE_PROCEDURE.md](RELEASE_PROCEDURE.md).

### 6. Бесплатные настройки Cloudflare

* **Security → Bots → Bot Fight Mode: On.**
* **Security → WAF → Rate limiting rules** (на Free доступно одно правило):
  например, `URI Path starts with /api/` — больше 100 запросов за 10 с с IP → Block.
* **Security → Settings → Security Level: Medium**. Во время атаки — **I'm Under Attack Mode**.
* **DDoS-защита L3/L4/L7** включена по умолчанию, ничего настраивать не нужно.

## Ограничения (честно для диплома)

* Адрес `kali.pythonanywhere.com` публичный, скрыть его на бесплатном PythonAnywhere нельзя.
  Режим `REQUIRED` отвечает на обход за микросекунды, но объёмная атака напрямую на
  PythonAnywhere всё равно нагружает его инфраструктуру. Полностью закрыть origin можно
  только на платном хостинге (свой домен + разрешить вход только с IP Cloudflare).
* Секрет общий: при утечке смени его в Worker (`wrangler secret put`) и в env-файле одновременно.
* 100 000 запросов в день на Worker. При превышении Cloudflare отвечает ошибкой вместо
  пересылки на origin — сайт временно недоступен через `app.chillibek.online`, но
  PythonAnywhere нагрузку не получает. Проверь актуальные лимиты в документации Workers.
* Сайт на GitHub Pages и без Cloudflare уже стоит за CDN Fastly.
