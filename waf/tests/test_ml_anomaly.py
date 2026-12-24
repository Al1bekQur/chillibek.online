"""ML-001: detection, ordinary traffic, toggles, login safety, bounded work, migration."""
import json
import sqlite3
import time

import httpx
import pytest

from waf.app import create_app
from waf.config import WAFSettings
from waf.ml_anomaly import anomaly, anomaly_score
from waf.policy import ML_POLICY_KEYS, Policy, PolicyStore
from waf.rules import inspect_values, normalize_for_detection

# Attack families for which the WAF has no signature rule.
UNKNOWN = ['<!--#include virtual="/index.html" -->', '*)(uid=*))(|(uid=*', '/%0d%0aSet-Cookie:crlf=injection']
ORDINARY = ['/', 'id', '0.5', '10.5', 'Плов с говядиной, рис и морковь', 'Қазақша ет, 350 г', "Chef's salad (large)",
            'Fish & chips', 'Суп дня: борщ; 300 мл', 'Tom & Jerry',
            'https://images.unsplash.com/photo-1546069901-ba9599a7e63c?w=800&q=80&auto=format&fit=crop']


def score(value):
    return anomaly_score([value], normalize_for_detection)


@pytest.mark.parametrize('value', UNKNOWN)
def test_unknown_syntax_is_anomalous_without_a_rule(value):
    assert inspect_values([value])[0] == []
    assert score(value) >= 1


@pytest.mark.parametrize('value', ORDINARY)
def test_ordinary_values_are_not_anomalous(value):
    assert score(value) < 1


ORDINARY_LONG = 'Плов с говядиной и рисом, свежий салат, хлеб и чай. '


@pytest.mark.parametrize('values', [
    [ORDINARY_LONG * 1200 + UNKNOWN[1] + ORDINARY_LONG * 1200],
    [f'суп {index}' for index in range(700)] + [UNKNOWN[1]],
    [f'суп ({index}) & хлеб' for index in range(700)] + [UNKNOWN[1]],
])
def test_attack_cannot_hide_behind_ordinary_padding(values):
    assert anomaly_score(values, normalize_for_detection) >= 1


def test_long_ordinary_text_is_not_anomalous():
    assert anomaly_score([ORDINARY_LONG * 1200], normalize_for_detection) < 1


def test_more_dense_input_than_can_be_scored_is_reported():
    smileys = [f'привет :) :) :) {index}' for index in range(3000)]
    score_value, reason = anomaly(smileys, normalize_for_detection)
    assert score_value >= 1 and reason in ('overflow', 'novelty', 'classifier')


def test_large_input_has_bounded_cost():
    started = time.perf_counter()
    score('{<%=;|' * 200_000)
    assert time.perf_counter() - started < 5


@pytest.fixture
async def waf(tmp_path):
    settings = WAFSettings(
        log_path=tmp_path / 'events.log', policy_path=tmp_path / 'policy.sqlite3', upstream_base_url='https://synthetic.test',
        upstream_transport=httpx.MockTransport(lambda request: httpx.Response(200, json=[])))
    app = create_app(settings)

    def policy(**changes):
        store = app.state.policy_store
        store.update(Policy(**changes), store.read()['revision'], 'test')

    def last():
        return json.loads(settings.log_path.read_text(encoding='utf-8').splitlines()[-1])
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='https://waf.test') as client:
        yield client, policy, last


@pytest.mark.anyio
async def test_observes_by_default_then_blocks_when_enabled(waf):
    client, policy, last = waf
    query = {'q': UNKNOWN[1]}
    assert (await client.get('/api/menu', params=query)).status_code == 200
    assert (last()['decision'], last()['matched_rules'], last()['risk_score']) == ('detected', ['ML-001'], 0)
    policy(ml_blocking=True)
    assert (await client.get('/api/menu', params=query)).status_code == 403
    assert last()['decision'] == 'blocked' and last()['ml_score'] >= 1
    assert last()['ml_reason'] in ('novelty', 'classifier')
    assert UNKNOWN[1] not in json.dumps(last())
    assert (await client.get('/api/menu')).status_code == 200
    policy(ml_blocking=True, mode='monitor')
    assert (await client.get('/api/menu', params=query)).status_code == 200
    policy(ml_blocking=True, ml_anomaly=False)
    assert (await client.get('/api/menu', params=query)).status_code == 200
    assert last()['matched_rules'] == [] and last()['ml_score'] is None


@pytest.mark.anyio
async def test_strong_password_is_not_scored_but_username_is(waf):
    client, policy, last = waf
    policy(ml_blocking=True)
    password = 'x}{%)(*=]"[~^9'
    assert score(password) >= 1
    login = await client.post('/api/staff/login', json={'username': 'chef', 'password': password})
    assert login.status_code == 200
    assert (await client.post('/api/staff/login', json={'username': UNKNOWN[1], 'password': 'x'})).status_code == 403
    assert (await client.post('/api/orders', json={'password': UNKNOWN[1]})).status_code == 403


def test_policy_without_ml_fields_is_migrated(tmp_path):
    path = tmp_path / 'policy.sqlite3'
    PolicyStore(path).read()
    previous = {k: v for k, v in Policy(ssrf=False).model_dump(mode='json').items() if k not in ML_POLICY_KEYS}
    with sqlite3.connect(path) as connection:
        connection.execute('UPDATE policy SET value=?', (json.dumps(previous),))
    migrated = PolicyStore(path).read()['policy']
    assert migrated['ml_anomaly'] is True and migrated['ml_blocking'] is False and migrated['ssrf'] is False
