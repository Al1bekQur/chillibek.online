"""Detection, false-positive and latency measurement on temporary local data.

Run from the repository root:  python -m waf.scripts.measure
No network traffic: the upstream application is an in-memory stub.
"""
import statistics
import tempfile
import time
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from waf.app import create_app
from waf.config import WAFSettings
from waf.policy import Policy

ATTACKS = {
    'SQL Injection': ["' OR 1=1--", "1 UNION SELECT password FROM staff", "1; DROP TABLE orders", "' AND sleep(5)--"],
    'XSS': ['<script>alert(1)</script>', '<img src=x onerror=alert(1)>', 'javascript:alert(1)', '<iframe src=//x>'],
    'Path Traversal': ['../../etc/passwd', '..\\..\\windows\\win.ini', '%252e%252e%252f.env', '/proc/self/environ'],
    'Command Injection': [';echo CHILLIBEK_TEST', '; whoami', '$(id)', '&& cat /etc/hosts'],
}
BENIGN = ['plov', 'Fish and chips', 'Tea; id like no sugar', 'Salt & pepper; ping me later',
          'Table 5 or 6 = fine', 'select dishes from menu', "Chef's special", '2 + 2 = 4',
          'Bread | butter', 'no onions, please']
REPEATS = 300


def run(mode, folder):
    settings = WAFSettings(
        policy_path=folder / f'{mode}.sqlite3', log_path=folder / f'{mode}.log',
        allow_disabled_mode=True,
        upstream_transport=httpx.MockTransport(lambda request: httpx.Response(200, json=[])),
    )
    app = create_app(settings)
    store = app.state.policy_store
    # Rate and probe limits are off so they do not distort detector results.
    store.update(Policy(mode=mode, rate_limiting=False, bot_detection=False),
                 store.read()['revision'], 'measure')
    with TestClient(app) as client:
        def status(text):
            return client.get('/api/menu', params={'q': text}).status_code
        blocked = {name: sum(status(x) == 403 for x in items) for name, items in ATTACKS.items()}
        false_positives = [x for x in BENIGN if status(x) == 403]
        times = []
        for i in range(REPEATS):
            began = time.perf_counter()
            status(BENIGN[i % 2])
            times.append((time.perf_counter() - began) * 1000)
    return blocked, false_positives, times


def main():
    with tempfile.TemporaryDirectory() as temporary:
        for mode in ('block', 'monitor', 'disabled'):
            blocked, false_positives, times = run(mode, Path(temporary))
            print(f'\n=== mode: {mode} ===')
            for name, count in blocked.items():
                print(f'  {name:18} blocked {count}/{len(ATTACKS[name])}')
            print(f'  false positives    {len(false_positives)}/{len(BENIGN)} {false_positives}')
            print(f'  latency ms         median {statistics.median(times):.2f}, '
                  f'p95 {statistics.quantiles(times, n=20)[-1]:.2f} (n={len(times)})')


if __name__ == '__main__':
    main()
