"""BEHAV-001: learned model of how a client behaves, not of what it sends.

An Isolation Forest trained on ordinary behaviour only (customers, staff screens,
several people behind one restaurant Wi-Fi address). Clients whose pace, choice
of routes or error share does not fit are reported. This targets bots and
application-level DoS that stay below the fixed rate limits; it cannot stop a
volumetric DDoS, which has to be absorbed before traffic reaches this server.

Training: python -m waf.scripts.train_behaviour. Inference needs no libraries.
"""
import json
import math
from functools import lru_cache
from pathlib import Path

MODEL_PATH = Path(__file__).with_name('behaviour_model.json')
WINDOW = 600       # seconds of history
MIN_REQUESTS = 8   # too little evidence below this
ACTIVITIES = ('menu', 'queue', 'order', 'login', 'manage', 'other')
FEATURES = tuple(f'{name}_{span}s' for span in (60, WINDOW) for name in ACTIVITIES) + ('burst_10s', 'error_share', 'pace_variation')


def activity(method, route):
    if route == '/api/staff/login':
        return 'login'
    if route == '/api/menu':
        return 'menu'
    if route.startswith('/api/orders'):
        return 'order' if method == 'POST' else 'queue'
    return 'manage' if route.startswith('/api/menu/') else 'other'


def features(events, current):
    """events: oldest-first (timestamp, activity, failed) within WINDOW."""
    minute = [event for event in events if event[0] > current - 60]
    row = [math.log1p(sum(event[1] == name for event in span)) for span in (minute, events) for name in ACTIVITIES]
    gaps = [later[0] - earlier[0] for earlier, later in zip(events[-31:], events[-30:])]
    mean = sum(gaps) / len(gaps) if gaps else 0
    deviation = math.sqrt(sum((gap - mean) ** 2 for gap in gaps) / len(gaps)) if gaps else 0
    row.append(math.log1p(sum(event[0] > current - 10 for event in events)))
    row.append(sum(event[2] for event in events) / (len(events) + 5))
    row.append(min(deviation / mean, 5) if mean > 0 else 0)
    return row


class Forest:
    def __init__(self, data):
        self.trees, self.expected = data['trees'], data['expected_depth']
        self.high, self.threshold = data['high'], data['threshold']

    def isolation(self, row):
        """Isolation Forest score in (0, 1); larger is easier to isolate."""
        depth = 0.0
        for feature, cut, left, right, leaf in self.trees:
            node = 0
            while feature[node] >= 0:
                node = left[node] if row[feature[node]] <= cut[node] else right[node]
            depth += leaf[node]
        return 2 ** (-depth / len(self.trees) / self.expected)

    def score(self, row):
        """At least 1.0 means unusual. A tree cannot tell 'a little above' from 'far
        above' anything it has seen, so exceeding the trained range counts directly."""
        beyond = max((value / limit for value, limit in zip(row, self.high) if limit), default=0)
        return max(self.isolation(row) / self.threshold, beyond if beyond >= 1 else 0)


@lru_cache(maxsize=1)
def load_forest():
    return Forest(json.loads(MODEL_PATH.read_text(encoding='utf-8')))


def assess(history, current_activity, current):
    """Score the client including the request being decided now."""
    events = list(history) + [(current, current_activity, 0)]
    if len(events) < MIN_REQUESTS:
        return 0.0
    return load_forest().score(features(events, current))
