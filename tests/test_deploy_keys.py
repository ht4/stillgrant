from urllib.error import HTTPError
import pytest
from stillgrant.deploy_keys import capture, compare


def fake(rows, private=True):
    def fetch(url, token, github):
        if '/keys?' in url:
            return rows, {}
        return {'private': private, 'permissions': {'admin': True}}, {}
    return fetch


def key(i, read_only=True):
    return {'id': i, 'read_only': read_only}


def test_real_shape_and_redaction():
    before = capture('owner/lab', 1, 2, 'test', fake([key(1), key(2)]))
    after = capture('owner/lab', 1, 2, 'test', fake([key(2)]))
    assert before['status'] == 'FAIL' and after['status'] == 'PASS'
    report = compare(before, after)
    assert report['resolved_findings'] == 1 and report['retained_control_preserved']
    assert 'repository' not in report and 'key_ids' not in report


def test_unknown_on_public_or_incomplete():
    assert capture('owner/lab', 1, 2, 'test', fake([], False))['status'] == 'UNKNOWN'
    assert capture('owner/lab', 1, 2, 'test', fake([key(2), key(2)]))['status'] == 'UNKNOWN'
    def denied(*args):
        raise HTTPError('https://api.github.com', 403, 'Forbidden', {}, None)
    assert capture('owner/lab', 1, 2, 'test', denied)['status'] == 'UNKNOWN'


def test_negative_control_and_scope():
    before = capture('owner/lab', 1, 2, 'test', fake([key(1), key(2)]))
    for rows in ([], [key(2, False)], [key(1), key(2)]):
        after = capture('owner/lab', 1, 2, 'test', fake(rows))
        with pytest.raises(ValueError):
            compare(before, after)
    with pytest.raises(ValueError):
        compare(before, capture('owner/other', 1, 2, 'test', fake([key(2)])))


def test_pagination():
    def fetch(url, token, github):
        if url.endswith('&page=1') and '/keys?' in url:
            return [key(2)], {'Link': '<next>; rel="next"'}
        if '/keys?' in url:
            return [key(1)], {}
        return {'private': True, 'permissions': {'admin': True}}, {}
    assert capture('owner/lab', 1, 2, 'test', fetch)['status'] == 'FAIL'
