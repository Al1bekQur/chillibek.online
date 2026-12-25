"""BEHAV-001 and the separate traffic counter file."""
import json
import sqlite3

import httpx
import pytest

from waf.app import create_app
from waf.behaviour import MIN_REQUESTS, WINDOW, activity, assess
from waf.config import WAFSettings
from waf.policy import Policy, PolicyStore


def history(count, period, name='menu', failed=0):
    return [(1000 + index * period, name, failed) for index in range(count)], 1000 + count * period


@pytest.mark.parametrize('method,route,expected', [
    ('GET', '/api/menu', 'menu'), ('POST', '/api/orders', 'order'), ('GET', '/api/orders', 'queue'),
    ('PUT', '/api/orders/:id', 'queue'), ('POST', '/api/staff/login', 'login'),
    ('DELETE', '/api/menu/delete/:id', 'manage'), ('GET', '/[unrecognized]', 'other')])
def test_activity(method, route, expected):
    assert activity(method, route) == expected


def test_kitchen_screen_polling_is_ordinary():
    events, now = history(190, 3.05, 'queue')
    assert assess(events, 'queue', now) < 1


def test_customer_and_short_history_are_ordinary():
    assert assess([(1000, 'menu', 0), (1100, 'queue', 0), (1100.2, 'order', 0)], 'menu', 1200) == 0
    events, now = history(MIN_REQUESTS - 2, 0.01)
    assert assess(events, 'menu', now) == 0


@pytest.mark.parametrize('period,name,failed', [(0.8, 'menu', 0), (7, 'other', 1), (18, 'login', 1)])
def test_unusual_pace_is_reported(period, name, failed):
    events, now = history(30, period, name, failed)
    assert assess(events, name, now) >= 1


@pytest.fixture
async def waf(tmp_path):
    settings = WAFSettings(
        log_path=tmp_path / 'events.log', policy_path=tmp_path / 'policy.sqlite3', upstream_base_url='https://synthetic.test',
        upstream_transport=httpx.MockTransport(lambda request: httpx.Response(200, json=[])))
    app = create_app(settings)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='https://waf.test') as client:
        yield client, app.state.policy_store, settings


async def burst(client, count=75):
    return [(await client.get('/api/menu')).status_code for _ in range(count)]


@pytest.mark.anyio
async def test_observes_first_then_slows_down(waf):
    client, store, settings = waf
    assert set(await burst(client)) == {200}
    last = json.loads(settings.log_path.read_text(encoding='utf-8').splitlines()[-1])
    assert last['matched_rules'] == ['BEHAV-001'] and last['decision'] == 'detected' and last['risk_score'] == 0
    store.update(Policy(behaviour_blocking=True), store.read()['revision'], 'test')
    recorded = len(store.behaviour('127.0.0.1', WINDOW))
    assert (await client.get('/api/menu')).status_code == 429
    assert len(store.behaviour('127.0.0.1', WINDOW)) == recorded  # Refusals do not extend the block.
    store.update(Policy(behaviour_ml=False, behaviour_blocking=True), store.read()['revision'], 'test')
    assert (await client.get('/api/menu')).status_code == 200


def test_damaged_counters_are_recreated_without_touching_policy(tmp_path):
    store = PolicyStore(tmp_path / 'policy.sqlite3')
    store.update(Policy(xss=False), store.read()['revision'], 'test')
    assert store.over_limit('proxy', '1.1.1.1', 1, 60) is False
    store.traffic_path.write_bytes(b'not a database' * 100)
    again = PolicyStore(tmp_path / 'policy.sqlite3')
    assert again.over_limit('proxy', '1.1.1.1', 1, 60) is False
    assert again.over_limit('proxy', '1.1.1.1', 1, 60) is True
    assert again.read()['policy']['xss'] is False


def test_limits_are_shared_between_workers(tmp_path):
    first, second = (PolicyStore(tmp_path / 'policy.sqlite3') for _ in range(2))
    assert [store.over_limit('proxy', 'a', 2, 60) for store in (first, second, first)] == [False, False, True]


def test_locked_counters_fail_closed(tmp_path, monkeypatch):
    store = PolicyStore(tmp_path / 'policy.sqlite3')
    store.over_limit('proxy', 'a', 5, 60)
    def locked(*args, **kwargs):
        raise sqlite3.OperationalError('database is locked')
    monkeypatch.setattr('waf.policy.sqlite3.connect', locked)
    with pytest.raises(sqlite3.OperationalError):
        store.over_limit('proxy', 'a', 5, 60)
