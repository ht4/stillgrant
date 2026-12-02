import importlib.util
from pathlib import Path

import pytest


@pytest.fixture
def lab():
    path = Path(__file__).resolve().parents[1] / 'scripts' / 'keycloak-lab.py'
    spec = importlib.util.spec_from_file_location('keycloak_lab', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_admin_api_scope_assignment(lab, monkeypatch):
    calls = []
    def api(path, method='GET', token=None):
        calls.append((path, method, token))
        if method == 'GET':
            return [{'name': 'roles', 'id': 'other'}, {'name': 'kc-admin-api', 'id': 'scope-id'}]
    monkeypatch.setattr(lab, 'api', api)
    lab.configure_reader_scope('/admin/realms/lab', 'admin', 'reader-id')
    assert calls == [('/admin/realms/lab/client-scopes', 'GET', 'admin'),
                     ('/admin/realms/lab/clients/reader-id/default-client-scopes/scope-id', 'PUT', 'admin')]


def test_admin_api_scope_missing_fails_closed(lab, monkeypatch):
    def api(path, method='GET', token=None):
        assert method == 'GET'
        return []
    monkeypatch.setattr(lab, 'api', api)
    with pytest.raises(RuntimeError, match='kc-admin-api'):
        lab.configure_reader_scope('/admin/realms/lab', 'admin', 'reader-id')
