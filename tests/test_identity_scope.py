from stillgrant.core import evaluate, validate_policy
from stillgrant.collectors import collect
from stillgrant.demo import snapshot, policy
import pytest


def identity_policy():
    p = policy()
    p.update(identity_only=True, repositories=[])
    for person in p['people']:
        person['allowed'] = {}
    return p


def test_identity_only_scope():
    p = identity_policy()
    report = evaluate(p, snapshot())
    assert report['scope'] == {'people': 2, 'repositories': 0, 'endpoint_checks': 0}
    assert report['counts'] == {'PASS': 1, 'FAIL': 1, 'UNKNOWN': 0}
    assert all(f['resource'] == 'identity' for f in report['findings'])
    assert evaluate(p, snapshot(True))['counts'] == {'PASS': 2, 'FAIL': 0, 'UNKNOWN': 0}


def test_identity_only_rejects_repository():
    p = identity_policy()
    p['repositories'] = ['lab/repo']
    with pytest.raises(ValueError):
        validate_policy(p)


def test_identity_only_missing_observations(monkeypatch):
    monkeypatch.delenv('KEYCLOAK_TOKEN', raising=False)
    def unexpected():
        raise AssertionError('SOFA is outside the identity-only scope')
    monkeypatch.setattr('stillgrant.collectors.sofa', unexpected)
    p = identity_policy()
    report = evaluate(p, collect(p))
    assert report['counts'] == {'PASS': 0, 'FAIL': 0, 'UNKNOWN': 2}
    with pytest.raises(ValueError):
        collect(p, runner=True)
