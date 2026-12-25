"""Train and evaluate BEHAV-001 (waf/behaviour.py).

There is no public traffic log for this kind of site, so ordinary behaviour is
SIMULATED from how the real pages work (the kitchen screen polls every 3 s, the
customer page loads the menu once). Numbers from this script therefore describe
the simulation, not real visitors. Real traffic can be added to training:

    python -m waf.scripts.train_behaviour [--log waf/logs/waf.log]

Only use a log period without known attacks. Needs requirements-ml.txt.
"""
import argparse
import json
import random
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest

from waf.behaviour import FEATURES, MIN_REQUESTS, MODEL_PATH, WINDOW, Forest, activity, features

REPORT = Path('security/reports/behaviour-results.json')
DURATION = 1800


def customer(rng, start):
    events, now = [], start
    for _ in range(rng.choice((1, 1, 1, 2, 2, 3, 5))):
        events.append((now, 'menu', 0))
        if rng.random() < 0.15:
            events.append((now + 0.4, 'other', 1))
        now += rng.expovariate(1 / 90) + 5
        if rng.random() < 0.5:
            events += [(now, 'queue', 0), (now + 0.2, 'order', int(rng.random() < 0.04))]  # CORS preflight, then POST
            now += rng.expovariate(1 / 200) + 20
    return events


def login(rng, start):
    events, now = [], start
    for attempt in range(rng.choice((1, 1, 1, 1, 2, 2, 3, 4))):
        events.append((now, 'login', 0))
        now += rng.uniform(3, 15)
        events.append((now, 'login', 1))
    return events[:-1] + [(events[-1][0], 'login', 0)], now


def kitchen(rng, start):
    events, now = login(rng, start)
    period = 3 * rng.uniform(0.98, 1.05)
    while now < DURATION:
        events.append((now, 'queue', int(rng.random() < 0.004)))
        if rng.random() < 0.03:  # Moving an order to the next status.
            events += [(now + 0.5, 'queue', 0), (now + 0.7, 'queue', 0), (now + 0.9, 'queue', 0)]
        now += period + abs(rng.gauss(0, 0.15))
        if rng.random() < 0.002:
            now += rng.uniform(30, 400)
    return events


def manager(rng, start):
    events, now = login(rng, start)
    events.append((now, 'menu', 0))
    for _ in range(rng.randrange(0, 40)):
        now += rng.expovariate(1 / 35) + 4
        events += [(now, 'manage', 0), (now + 0.2, 'manage', int(rng.random() < 0.05)), (now + 0.5, 'menu', 0)]
    return events


def ordinary(rng):
    """One address: a visitor, a staff device, or a whole restaurant behind one router."""
    kind = rng.choices(('customer', 'kitchen', 'manager', 'wifi'), (4, 2, 2, 4))[0]
    if kind == 'customer':
        events = customer(rng, 0)
    elif kind == 'kitchen':
        events = kitchen(rng, 0)
    elif kind == 'manager':
        events = manager(rng, 0)
    else:
        events = [e for _ in range(rng.randrange(1, 60)) for e in customer(rng, rng.uniform(0, DURATION))]
        for _ in range(rng.choice((0, 1, 1, 2))):
            events += kitchen(rng, rng.uniform(0, 300))
        if rng.random() < 0.4:
            events += manager(rng, rng.uniform(0, 900))
    return sorted(e for e in events if e[0] < DURATION)


def steady(rng, name, period, jitter, failed=0.0):
    now, events = 0.0, []
    while now < 900:
        events.append((now, name(rng) if callable(name) else name, int(rng.random() < failed)))
        now += max(0.01, period * (1 + rng.uniform(-jitter, jitter)))
    return events


# All of these stay below the fixed limits (120/min per IP, 90/min per route, 12 missing pages/min).
UNUSUAL = {
    'menu_flood_70_per_minute': lambda r: steady(r, 'menu', 60 / 70, 0.4),
    'menu_scraper_every_4_s': lambda r: steady(r, 'menu', 4, 0.1),
    'slow_menu_scraper_every_15_s': lambda r: steady(r, 'menu', 15, 0.3),
    'missing_page_scan_8_per_minute': lambda r: steady(r, 'other', 7.5, 0.5, 0.95),
    'login_guessing_3_per_minute': lambda r: steady(r, 'login', 20, 0.4, 0.98),
    'order_spam_every_6_s': lambda r: steady(r, 'order', 6, 0.5, 0.1),
    'random_crawler_1_per_second': lambda r: steady(r, lambda q: q.choice(('menu', 'queue', 'other', 'manage')), 1, 0.6, 0.5),
}


def decisions(events, rng=None, count=None):
    """Feature rows at the moments the WAF would decide."""
    points = range(MIN_REQUESTS - 1, len(events))
    if count and len(points) > count:
        points = sorted(rng.sample(points, count))
    rows = []
    for index in points:
        now = events[index][0]
        history = [e for e in events[:index] if e[0] > now - WINDOW][-1500:] + [(now, events[index][1], 0)]
        if len(history) >= MIN_REQUESTS:
            rows.append((now, features(history, now)))
    return rows


def from_log(path):
    clients = defaultdict(list)
    for line in path.read_text(encoding='utf-8').splitlines():
        try:
            item = json.loads(line)
            if item['decision'] == 'blocked':
                continue
            clients[item['client_ip']].append((datetime.fromisoformat(item['timestamp']).timestamp(),
                                               activity(item['method'], item['path']), int(item['status_code'] >= 400)))
        except (ValueError, KeyError, TypeError):
            continue
    return [sorted(events) for events in clients.values()]


def export(forest, sample):
    from sklearn.ensemble._iforest import _average_path_length as average
    trees = []
    for estimator in forest.estimators_:
        tree = estimator.tree_
        depth = np.zeros(tree.node_count)
        for node in range(tree.node_count):
            for child in (tree.children_left[node], tree.children_right[node]):
                if child >= 0:
                    depth[child] = depth[node] + 1
        leaf = depth + average(tree.n_node_samples)
        trees.append([[int(f) if f >= 0 else -1 for f in tree.feature], [round(float(c), 4) for c in tree.threshold],
                      tree.children_left.tolist(), tree.children_right.tolist(), [round(float(v), 3) for v in leaf]])
    return trees, float(average(np.array([sample]))[0])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--log', type=Path)
    args = parser.parse_args()
    rng = random.Random(20261225)
    clients = [ordinary(rng) for _ in range(2600)] + (from_log(args.log) if args.log else [])
    rng.shuffle(clients)
    cut = len(clients) // 3
    calibration = [row for events in clients[:cut] for _, row in decisions(events, rng, 25)]
    training = np.array([row for events in clients[cut:] for _, row in decisions(events, rng, 25)])
    forest = IsolationForest(n_estimators=60, max_samples=256, random_state=7).fit(training)
    trees, expected = export(forest, 256)
    data = {'features': FEATURES, 'trees': trees, 'expected_depth': expected, 'threshold': 1.0,
            # 15% headroom above everything seen in ordinary behaviour.
            'high': [round(float(v) * 1.15, 4) for v in np.maximum(training.max(axis=0), np.array(calibration).max(axis=0))]}
    model = Forest(data)
    data['high'][-1] = 0  # Irregular pace is human; only the forest may use it.
    model.high = data['high']
    data['threshold'] = float(np.quantile([model.isolation(row) for row in calibration], 0.999))
    model.threshold = data['threshold']

    exam = random.Random(1)
    ordinary_rows = [[model.score(row) >= 1 for _, row in decisions(ordinary(exam), exam, 40)] for _ in range(1000)]
    ordinary_rows = [flags for flags in ordinary_rows if flags]
    report = {
        'scope': 'SIMULATED behaviour only; no real visitors were measured.',
        'training_rows': len(training), 'real_log_used': bool(args.log),
        'ordinary': {'decisions': sum(map(len, ordinary_rows)), 'flagged_decisions': sum(map(sum, ordinary_rows)),
                     'clients': len(ordinary_rows), 'clients_flagged_at_least_once': sum(any(f) for f in ordinary_rows)},
        'unusual': {},
    }
    for name, make in UNUSUAL.items():
        delays = []
        for _ in range(100):
            events = make(exam)
            delays.append(next((now for now, row in decisions(events) if model.score(row) >= 1), None))
        found = sorted(d for d in delays if d is not None)
        report['unusual'][name] = {'clients': 100, 'detected': len(found),
                                   'median_seconds_to_detection': round(found[len(found) // 2]) if found else None}
    MODEL_PATH.write_text(json.dumps(data, separators=(',', ':')) + '\n', encoding='utf-8')
    REPORT.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=1))


if __name__ == '__main__':
    main()
