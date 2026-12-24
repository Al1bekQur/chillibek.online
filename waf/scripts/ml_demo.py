"""Defence demo: attacks WITHOUT a signature rule, stopped only by the ML model.

In-memory and local; nothing is sent over the network.
    python -m waf.scripts.ml_demo
"""
import tempfile
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from waf.app import create_app
from waf.config import WAFSettings
from waf.policy import Policy
from waf.ml_anomaly import anomaly_score
from waf.rules import normalize_for_detection

CASES = [
    ('SSI-инъекция', '<!--#include virtual="/index.html" -->'),
    ('LDAP-инъекция', '*)(uid=*))(|(uid=*'),
    ('CRLF-инъекция', '/%0d%0aSet-Cookie:crlf=injection'),
    ('обычный запрос', 'Плов с говядиной, рис (300 г)'),
    ('обычный запрос', 'Fish & chips'),
]


def main():
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        root = Path(folder)
        app = create_app(WAFSettings(
            log_path=root / 'events.log', policy_path=root / 'policy.sqlite3',
            upstream_transport=httpx.MockTransport(lambda request: httpx.Response(200, json=[]))))
        store = app.state.policy_store
        with TestClient(app) as client:
            print(f"{'Запрос':<16}{'Только правила':<17}{'Правила + ML':<15}{'Оценка ML':<11}Содержимое")
            for title, value in CASES:
                codes = []
                for ml in (False, True):
                    store.update(Policy(ml_anomaly=ml, ml_blocking=ml), store.read()['revision'], 'demo')
                    codes.append(client.get('/api/menu', params={'q': value}).status_code)
                score = anomaly_score([value], normalize_for_detection)
                print(f'{title:<16}{codes[0]:<17}{codes[1]:<15}{score:<11.2f}{value}')
    print('\n200 = пропущено, 403 = заблокировано. Оценка ML от 1.0 считается аномалией.')


if __name__ == '__main__':
    main()
