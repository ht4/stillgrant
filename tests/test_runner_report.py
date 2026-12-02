import json
from stillgrant.core import evaluate, validate_policy
from stillgrant.demo import snapshot
from stillgrant.collectors import SOFA, patch_status
from stillgrant.evidence import bundle, digest, load
from stillgrant.cli import main
import pytest


def test_endpoint_only_scope():
    policy = {'people': [], 'repositories': [], 'endpoint_id': 'ci'}
    s = snapshot(); s['mode'] = 'runner'
    result = evaluate(policy, s)
    assert result['scope'] == {'people': 0, 'repositories': 0, 'endpoint_checks': 5}
    assert len(result['findings']) == 5
    assert all(f['category'] == 'endpoint' for f in result['findings'])


def test_partial_identity_scope_rejected():
    with pytest.raises(ValueError):
        validate_policy({'people': [], 'repositories': ['lab/repo']})


def test_runner_public_details(tmp_path):
    policy = {'people': [], 'repositories': [], 'endpoint_id': 'private-hostname'}
    s = snapshot(); s['mode'] = 'runner'
    feed = {'OSVersions': [{'Latest': {'ProductVersion': '15.7.3'}}], 'private': 'do-not-export'}
    s['sofa'] = {'status': 'ok', 'url': SOFA, 'retrieved_at': s['evaluated_at'],
                 'canonical_sha256': digest(json.dumps(feed, sort_keys=True, separators=(',', ':')).encode()), 'data': feed}
    s['endpoint']['data']['patch'] = patch_status('15.7.2', feed)
    s['endpoint']['data']['gatekeeper']['observed'] = 'enabled'
    s['endpoint']['data']['sip']['observed'] = 'private-raw-command'
    bundle(tmp_path/'run', policy, s)
    out = tmp_path/'public.json'
    assert main(['publish', str(tmp_path/'run'), '--public-lab', '--out', str(out)]) == 0
    report = load(out)
    d = report['runner_details']
    assert d['observed'] == {'patch': {'installed': '15.7.2', 'latest': '15.7.3'}, 'gatekeeper': 'enabled'}
    assert d['sofa']['canonical_sha256'] == s['sofa']['canonical_sha256']
    assert all(x not in out.read_text() for x in ['private-hostname', 'do-not-export', 'private-raw-command'])


def test_runner_feed_unavailable(tmp_path):
    s = snapshot(); s['mode'] = 'runner'
    bundle(tmp_path/'run', {'people': [], 'repositories': []}, s)
    out = tmp_path/'public.json'
    assert main(['publish', str(tmp_path/'run'), '--public-lab', '--out', str(out)]) == 0
    assert load(out)['runner_details']['sofa'] == {'status': 'unavailable'}
