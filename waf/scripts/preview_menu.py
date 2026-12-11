"""Local preview of the protected restaurant with temporary test dishes.

Run from the repository root:  python -m waf.scripts.preview_menu
Then open http://127.0.0.1:8765/ and stop with Ctrl+C.
Listens on loopback only; uses a temporary database. Never deploy this file.
"""
import os
import secrets
import tempfile
from pathlib import Path
from wsgiref.simple_server import make_server

DISHES = [
    ('breakfasts', 'Сырники со сметаной', 'Домашний творог, ягодный соус', '220 г', 1900),
    ('breakfasts', 'Омлет с зеленью', 'Три яйца, сыр, свежая зелень', '200 г', 1600),
    ('salads', 'Цезарь с курицей', 'Романо, пармезан, соус цезарь', '260 г', 2800),
    ('soups', 'Чечевичный суп', 'Красная чечевица, лимон', '300 г', 1500),
    ('main', 'Плов', 'Рис, говядина, морковь', '350 г', 2900),
    ('pizza', 'Маргарита', 'Томаты, моцарелла, базилик', '450 г', 3200),
    ('snacks', 'Картофель фри', 'С томатным соусом', '150 г', 900),
    ('drinks', 'Лимонад', 'Лимон и мята', '400 мл', 1100),
]


def main():
    with tempfile.TemporaryDirectory(prefix='chillibek-preview-', ignore_cleanup_errors=True) as folder:
        root = Path(folder)
        # Override inherited settings so no real database can be touched.
        os.environ['FLASK_SECRET_KEY'] = secrets.token_hex(32)
        os.environ['DATABASE_PATH'] = str(root / 'import.sqlite3')
        os.environ['DATABASE_URL'] = ''
        os.environ['WAF_POLICY_PATH'] = str(root / 'policy.sqlite3')
        from backend.server import create_app, get_db_connection
        from waf.config import WAFSettings
        from waf.wsgi import protect_wsgi

        restaurant = create_app({
            'SECRET_KEY': os.environ['FLASK_SECRET_KEY'], 'DATABASE_URL': None,
            'DATABASE_PATH': str(root / 'restaurant.sqlite3'), 'RATELIMIT_STORAGE_URI': 'memory://',
        })
        with restaurant.app_context(), get_db_connection() as connection:
            connection.execute('DELETE FROM menu_items')
            for dish in DISHES:
                connection.execute(
                    'INSERT INTO menu_items(category,name,description,weight,price,image_url) VALUES (?,?,?,?,?,?)',
                    (*dish, ''))
        application = protect_wsgi(restaurant, WAFSettings(
            log_path=root / 'events.log', policy_path=root / 'policy.sqlite3',
            dashboard_secure_cookies=False, serve_frontend=True))
        with make_server('127.0.0.1', 8765, application) as server:
            print('Preview: http://127.0.0.1:8765/   (Ctrl+C to stop)', flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
        application.close()
        restaurant.config['DB_ENGINE'].dispose()


if __name__ == '__main__':
    main()
