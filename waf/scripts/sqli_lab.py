"""Standalone, local-only SQL Injection lab for the diploma demonstration.

This is a SEPARATE toy application. It does not touch backend/server.py,
the real database, or PythonAnywhere. It exists only to compare:

  1. A deliberately vulnerable query (string concatenation) with WAF OFF.
  2. The same vulnerable query with WAF ON (block mode).
  3. A fixed, parameterized query with WAF OFF.

All data below is synthetic ("fictional VIP order", fake note) so a leak is
visible without exposing anything real. Listens on loopback only.

Run from the repository root:
    python -m waf.scripts.sqli_lab
Then in another terminal:
    python -m waf.scripts.sqli_demo
Stop the lab with Ctrl+C.
"""
import sqlite3
import tempfile
from pathlib import Path
from wsgiref.simple_server import make_server

from flask import Flask, g, jsonify, request

from werkzeug.security import generate_password_hash

from waf.config import WAFSettings
from waf.wsgi import protect_wsgi

DEMO_USERNAME = "demo"
DEMO_PASSWORD = "chillibek-demo-2026"

SYNTHETIC_ORDERS = [
    # (table_number, dish, note) -- all fictional, invented for this lab only.
    (3, "Плов", "обычный гость"),
    (7, "Пицца Маргарита", "обычный гость"),
    (12, "VIP-заказ: дегустационный сет",
     "СЕКРЕТНО (вымышлено для лабы): код купона LAB-SECRET-4411"),
]


def build_database(path: Path) -> None:
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, table_number INTEGER, dish TEXT, note TEXT)")
    connection.executemany(
        "INSERT INTO orders (table_number, dish, note) VALUES (?, ?, ?)", SYNTHETIC_ORDERS
    )
    connection.commit()
    connection.close()


def create_lab_app(database_path: Path) -> Flask:
    app = Flask(__name__)
    app.config["DATABASE_PATH"] = str(database_path)

    def db():
        if "connection" not in g:
            g.connection = sqlite3.connect(app.config["DATABASE_PATH"])
            g.connection.row_factory = sqlite3.Row
        return g.connection

    @app.teardown_appcontext
    def close_db(_exc):
        connection = g.pop("connection", None)
        if connection is not None:
            connection.close()

    @app.get("/api/kitchen-search")
    def vulnerable_search():
        """Teaching example of what NOT to do: the input is concatenated
        directly into the SQL text. This is the bug, not the WAF's job."""
        dish = request.args.get("dish", "")
        query = f"SELECT table_number, dish, note FROM orders WHERE dish LIKE '%{dish}%'"
        try:
            rows = db().execute(query).fetchall()
        except sqlite3.Error as error:
            return jsonify({"error": str(error)}), 400
        return jsonify([dict(row) for row in rows])

    @app.get("/api/kitchen-search-fixed")
    def fixed_search():
        """Correct version: a parameterized query. SQL Injection is not
        possible here regardless of the WAF's mode."""
        dish = request.args.get("dish", "")
        rows = db().execute(
            "SELECT table_number, dish, note FROM orders WHERE dish LIKE ?", (f"%{dish}%",)
        ).fetchall()
        return jsonify([dict(row) for row in rows])

    return app


def main():
    with tempfile.TemporaryDirectory(prefix="chillibek-sqli-lab-") as folder:
        root = Path(folder)
        database_path = root / "lab.sqlite3"
        build_database(database_path)
        lab = create_lab_app(database_path)
        application = protect_wsgi(lab, WAFSettings(
            log_path=root / "events.log",
            policy_path=root / "policy.sqlite3",
            dashboard_secure_cookies=False,
            allow_disabled_mode=True,
            dashboard_username=DEMO_USERNAME,
            dashboard_password_hash=generate_password_hash(DEMO_PASSWORD),
            dashboard_session_secret="sqli-lab-demo-session-secret-at-least-32-chars",
            serve_frontend=False,
        ))
        with make_server("127.0.0.1", 8766, application) as server:
            print("=" * 70, flush=True)
            print("SQLi lab running (Ctrl+C to stop)", flush=True)
            print(flush=True)
            print("1) Тумблер WAF (вкл/выкл):  http://127.0.0.1:8766/settings", flush=True)
            print(f"   логин: {DEMO_USERNAME}   пароль: {DEMO_PASSWORD}", flush=True)
            print(flush=True)
            print("2) Атака (вставить в адресную строку браузера):", flush=True)
            print("   http://127.0.0.1:8766/api/kitchen-search?dish=x' OR '1'='1' -- ", flush=True)
            print(flush=True)
            print("3) Та же атака на исправленный запрос (не утечёт никогда):", flush=True)
            print("   http://127.0.0.1:8766/api/kitchen-search-fixed?dish=x' OR '1'='1' -- ", flush=True)
            print("=" * 70, flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
        application.close()


if __name__ == "__main__":
    main()
