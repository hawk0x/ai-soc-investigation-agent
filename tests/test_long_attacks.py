"""Large and ongoing attacks: the success must reach the model, and one attack stays one case."""
import json

import pytest
from fastapi.testclient import TestClient

from app import engine, facts, main, splunk, store

IP = '203.0.113.42'
HEADERS = {'X-API-Key': 'test-only-key'}


@pytest.mark.parametrize('call', [lambda: splunk.login_events('alex', 1, 1000), lambda: splunk.ip_events(IP, 1, 1000)])
def test_row_cap_keeps_the_newest_events(monkeypatch, call):
    monkeypatch.setattr(splunk, 'search', lambda query, start, end: query)
    query = call()
    assert query.index('sort 0 - _time') < query.index('head 200') < query.rindex('sort 0 _time')


@pytest.mark.parametrize('failures', [80, 199])
def test_success_after_many_failures_reaches_the_model(auth_events, failures):
    rows = auth_events('attack', 'alex', IP, ['failure'] * failures + ['success'])
    limitations = []
    data, supplied = engine.assessment_input({'user': 'alex', 'src_ip': IP}, [], rows, limitations)
    assert rows[-1] in supplied
    assert supplied == sorted(supplied, key=facts.event_time)
    assert json.loads(data)['computed_facts']['successes'] == 1
    assert limitations and len(data.encode()) <= engine.MAX_PROMPT_BYTES


def test_success_early_in_a_long_spray_reaches_the_model(auth_events):
    rows = auth_events('hit', 'jordan', IP, ['success']) + auth_events('spray', 'lee', IP, ['failure'] * 150, start=1_000_100)
    _, supplied = engine.assessment_input({'user': None, 'src_ip': IP}, [], rows, [])
    assert rows[0] in supplied


@pytest.fixture
def desk(tmp_path, monkeypatch):
    monkeypatch.setattr(store, 'ROOT', tmp_path)
    monkeypatch.setenv('AGENT_API_KEY', 'test-only-key')
    monkeypatch.setattr(splunk, 'alerts', lambda start, end: [])
    last = {}
    monkeypatch.setattr(splunk, 'spray_alerts', lambda start, end: [{'src_ip': IP, 'last_failure': str(last['at'])}])
    approved = []

    async def investigate(case_id, alert):
        approved.append(alert)
    monkeypatch.setattr(engine, 'investigate', investigate)
    with TestClient(main.app) as client:
        def poll(at):
            last['at'] = at
            return client.post('/api/alerts/collect', headers=HEADERS).json()['cases'][0]['id']
        yield client, poll, approved


def test_ongoing_spray_extends_its_pending_case(desk):
    client, poll, approved = desk
    first = poll(1_000_000)
    assert poll(1_000_300) == first and poll(1_000_300) == first
    detail = client.get(f'/api/cases/{first}', headers=HEADERS).json()
    assert (detail['alert']['start'], detail['alert']['end']) == (996_400, 1_000_301)
    assert [a['action'] for a in detail['audit']] == ['created', 'window_extended']
    client.post(f'/api/cases/{first}/approve', headers=HEADERS)
    assert approved == [detail['alert']]
    assert poll(1_000_300) == first
    assert poll(1_000_600) != first


def test_separate_attacks_stay_separate_cases(desk):
    _, poll, _ = desk
    assert poll(1_000_000) != poll(1_010_000)
