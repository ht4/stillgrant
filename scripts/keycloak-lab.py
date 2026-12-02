"""Disposable local-only Keycloak experiment. Never use against production."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, quote
from urllib.request import Request, build_opener

from stillgrant.collectors import NoRedirect, keycloak_user
from stillgrant.core import now, compare
from stillgrant.evidence import bundle, verify, public_report, write

BASE = 'http://127.0.0.1:18080'
REALM = 'stillgrant-lab'
IMAGE = 'quay.io/keycloak/keycloak:26.8.2'
OUT = Path('private/keycloak-lab')


def api(path, method='GET', token=None, data=None, form=False):
    assert path.startswith('/') and not path.startswith('//')
    headers = {'Accept': 'application/json'}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    payload = None
    if data is not None:
        headers['Content-Type'] = 'application/x-www-form-urlencoded' if form else 'application/json'
        payload = urlencode(data).encode() if form else json.dumps(data).encode()
    with build_opener(NoRedirect()).open(Request(BASE + path, data=payload, headers=headers, method=method), timeout=15) as response:
        raw = response.read()
        return json.loads(raw) if raw else None


def token(realm, fields):
    return api(f'/realms/{realm}/protocol/openid-connect/token', 'POST', data=fields, form=True)['access_token']


def expect(condition, message):
    if not condition:
        raise RuntimeError(message)


def configure_reader_scope(prefix, admin, reader_id):
    # Keycloak 26.8.2 requires an Admin API audience on custom clients.
    scopes = api(prefix + '/client-scopes', token=admin)
    matches = [scope['id'] for scope in scopes if scope.get('name') == 'kc-admin-api']
    expect(len(matches) == 1, 'Expected exactly one built-in kc-admin-api scope')
    api(prefix + f'/clients/{reader_id}/default-client-scopes/{matches[0]}', 'PUT', admin)


def run():
    admin_password = secrets.token_urlsafe(32)
    name = 'stillgrant-lab-' + secrets.token_hex(6)
    env = dict(os.environ, KC_BOOTSTRAP_ADMIN_USERNAME='lab-admin', KC_BOOTSTRAP_ADMIN_PASSWORD=admin_password)
    subprocess.run(['docker', 'run', '-d', '--name', name, '-p', '127.0.0.1:18080:8080', '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME', '-e', 'KC_BOOTSTRAP_ADMIN_PASSWORD', IMAGE, 'start-dev'], env=env, check=True, stdout=subprocess.DEVNULL)
    try:
        for _ in range(90):
            try:
                api('/realms/master/.well-known/openid-configuration')
                break
            except (URLError, TimeoutError, OSError):
                time.sleep(2)
        else:
            raise RuntimeError('Keycloak readiness timeout')
        admin = token('master', {'grant_type': 'password', 'client_id': 'admin-cli', 'username': 'lab-admin', 'password': admin_password})
        api('/admin/realms', 'POST', admin, {'realm': REALM, 'enabled': True, 'sslRequired': 'none'})
        prefix = f'/admin/realms/{REALM}'
        api(prefix + '/clients', 'POST', admin, {'clientId': 'lab-login', 'enabled': True, 'publicClient': True, 'directAccessGrantsEnabled': True, 'standardFlowEnabled': False})
        reader_secret = secrets.token_urlsafe(32)
        api(prefix + '/clients', 'POST', admin, {'clientId': 'lab-reader', 'enabled': True, 'publicClient': False, 'secret': reader_secret, 'serviceAccountsEnabled': True, 'standardFlowEnabled': False, 'directAccessGrantsEnabled': False, 'fullScopeAllowed': True})
        def client_id(client):
            return api(prefix + '/clients?clientId=' + quote(client), token=admin)[0]['id']
        management = client_id('realm-management')
        reader_id = client_id('lab-reader')
        configure_reader_scope(prefix, admin, reader_id)
        service_user = api(prefix + f'/clients/{reader_id}/service-account-user', token=admin)['id']
        view_role = api(prefix + f'/clients/{management}/roles/view-users', token=admin)
        api(prefix + f'/users/{service_user}/role-mappings/clients/{management}', 'POST', admin, [view_role])
        people = []
        for username, state in [('lab-departed', 'departed'), ('lab-active', 'active')]:
            password = secrets.token_urlsafe(32)
            api(prefix + '/users', 'POST', admin, {'username': username, 'enabled': True, 'email': username+'@example.invalid', 'emailVerified': True, 'firstName': 'Lab', 'lastName': 'User', 'requiredActions': [], 'credentials': [{'type': 'password', 'value': password, 'temporary': False}]})
            uid = api(prefix + '/users?exact=true&username=' + quote(username), token=admin)[0]['id']
            # Create an actual online session. Password grant is lab-only, not a production recommendation.
            token(REALM, {'grant_type': 'password', 'client_id': 'lab-login', 'username': username, 'password': password})
            people.append({'id': username, 'github': username, 'keycloak_id': uid, 'state': state, 'allowed': {}})
        policy = {'identity_only': True, 'repositories': [], 'people': people, 'max_age_hours': 1}
        def capture(stage):
            reader = token(REALM, {'grant_type': 'client_credentials', 'client_id': 'lab-reader', 'client_secret': reader_secret})
            observations = {p['keycloak_id']: keycloak_user(BASE, REALM, p['keycloak_id'], reader) for p in people}
            failures = [f"{p['state']}: {observations[p['keycloak_id']]['reason']}"
                        for p in people if observations[p['keycloak_id']]['status'] != 'ok']
            expect(not failures, 'Read-only identity collection failed: ' + '; '.join(failures))
            snap = {'mode': 'live', 'github': {}, 'keycloak': observations, 'endpoint': None, 'evaluated_at': now()}
            folder = OUT/stage
            bundle(folder, policy, snap)
            report, _ = verify(folder)
            values = {p['state']: observations[p['keycloak_id']]['data'] for p in people}
            return report, values
        before, before_values = capture('before')
        expect(all(v['enabled'] and v['sessions'] >= 1 for v in before_values.values()), 'Expected two enabled users with online sessions')
        expect(before['counts'] == {'PASS': 1, 'FAIL': 1, 'UNKNOWN': 0}, 'Unexpected baseline classification')
        departed = people[0]['keycloak_id']
        api(prefix + f'/users/{departed}', 'PUT', admin, {'enabled': False})
        api(prefix + f'/users/{departed}/logout', 'POST', admin)
        after, after_values = capture('after')
        expect(after_values['departed'] == {'enabled': False, 'sessions': 0}, 'Revocation not verified')
        expect(after_values['active']['enabled'] and after_values['active']['sessions'] >= 1, 'Active control account affected')
        expect(after['counts'] == {'PASS': 2, 'FAIL': 0, 'UNKNOWN': 0}, 'Unexpected final classification')
        transitions = compare(before, after)['transitions']
        expect(len(transitions) == 1 and transitions[0]['status'] == 'resolved', 'Expected one resolved finding')
        # Only fixed labels, safe status values and counts; no IDs, tokens or raw responses.
        result = {'mode': 'live', 'environment': 'ephemeral Keycloak CI lab', 'image': IMAGE,
                  'scope': 'account enablement and observed online sessions only',
                  'limitations': 'Controlled lab accounts; no GitHub grants, offline tokens, client-side JWT validity, or device retirement assessed.',
                  'before': {'report': public_report(before), 'observed': before_values},
                  'after': {'report': public_report(after), 'observed': after_values},
                  'resolved_findings': 1}
        write(OUT/'public'/'identity-report.json', result)
        print(json.dumps(result, indent=2))
    finally:
        subprocess.run(['docker', 'rm', '-f', name], check=False, stdout=subprocess.DEVNULL)


if __name__ == '__main__':
    try:
        run()
    except HTTPError as exc:
        print(f'Keycloak lab failed: HTTP {exc.code} on {exc.geturl().split("?")[0]}', file=sys.stderr)
        sys.exit(1)
