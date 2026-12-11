"""One-shot SQL Injection demonstration for the diploma defense.

Runs entirely in this process, in-memory: no network socket, no real
database. Everything here is synthetic, invented only for this lab
(see sqli_lab.py). Prints a short report comparing:

  A) vulnerable endpoint, WAF disabled   -> expect: secret note leaks
  B) vulnerable endpoint, WAF in block    -> expect: request blocked (403)
  C) fixed endpoint,      WAF disabled   -> expect: no leak, regardless of WAF

Run from the repository root:
    python -m waf.scripts.sqli_demo
"""
import tempfile
from pathlib import Path

from werkzeug.test import Client

from waf.config import WAFSettings
from waf.policy import Policy
from waf.wsgi import protect_wsgi
from waf.scripts.sqli_lab import build_database, create_lab_app, SYNTHETIC_ORDERS

PAYLOAD = "x' OR '1'='1' -- "
SECRET_MARKER = "LAB-SECRET-4411"


def set_mode(lab_app, mode):
    store = lab_app.config["SECURITY_POLICY_STORE"]
    snapshot = store.read()
    store.update(Policy(**{**snapshot["policy"], "mode": mode}), snapshot["revision"], "sqli_demo")


def request(protected, path, params):
    client = Client(protected)
    response = client.get(path, query_string=params)
    body = response.get_data(as_text=True)
    response.close()
    return response.status_code, body


def main():
    with tempfile.TemporaryDirectory(prefix="chillibek-sqli-demo-") as folder:
        root = Path(folder)
        database_path = root / "lab.sqlite3"
        build_database(database_path)
        lab = create_lab_app(database_path)
        protected = protect_wsgi(lab, WAFSettings(
            log_path=root / "events.log", policy_path=root / "policy.sqlite3",
            allow_disabled_mode=True,
        ))

        print("Синтетические заказы в тестовой базе (все выдуманы для этой лабы):")
        for table, dish, note in SYNTHETIC_ORDERS:
            print(f"  стол {table}: {dish} -- {note}")
        print()

        set_mode(lab, "disabled")
        status, body = request(protected, "/api/kitchen-search", {"dish": PAYLOAD})
        leaked = SECRET_MARKER in body
        print("A) Уязвимый запрос, WAF выключен")
        print(f"   payload: dish={PAYLOAD}")
        print(f"   HTTP {status}, секрет утёк: {'ДА' if leaked else 'нет'}")
        print(f"   ответ: {body[:200]}")
        print()

        set_mode(lab, "block")
        status, body = request(protected, "/api/kitchen-search", {"dish": PAYLOAD})
        leaked = SECRET_MARKER in body
        print("B) Уязвимый запрос, WAF включён (block)")
        print(f"   HTTP {status}, секрет утёк: {'ДА' if leaked else 'нет'}")
        print(f"   ответ: {body[:200]}")
        print()

        set_mode(lab, "disabled")
        status, body = request(protected, "/api/kitchen-search-fixed", {"dish": PAYLOAD})
        leaked = SECRET_MARKER in body
        print("C) Исправленный запрос (параметризованный), WAF выключен")
        print(f"   HTTP {status}, секрет утёк: {'ДА' if leaked else 'нет'}")
        print(f"   ответ: {body[:200]}")
        print()
        print("Вывод: уязвимость — в запросе (A). WAF её блокирует отдельно от кода (B).")
        print("Параметризованный запрос закрывает её даже без WAF (C).")

        protected.close()


if __name__ == "__main__":
    main()
