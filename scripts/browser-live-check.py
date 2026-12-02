"""Check all six observations over HTTP with the original published JSON files.
Requires playwright and Chromium; run from repository root after copying reports.
"""
import os
import json
import re
import sys
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

root = Path(__file__).resolve().parents[1] / 'web'
for file in ('macos.json', 'keycloak.json', 'deploy-keys.json', 'report.json'):
    if not (root / 'data' / file).is_file():
        raise SystemExit(f'Missing published observation: {file}')
offline = '--offline' in sys.argv
server = ThreadingHTTPServer(('127.0.0.1', 0), partial(SimpleHTTPRequestHandler, directory=str(root)))
threading.Thread(target=server.serve_forever, daemon=True).start()
try:
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.getenv('CHROMIUM_PATH', '/usr/bin/chromium'), args=['--no-sandbox'])
        page = browser.new_page()
        errors = []
        page.on('pageerror', lambda error: errors.append(str(error)))
        if offline:
            html = (root / 'index.html').read_text()
            html = re.sub(r'<meta http-equiv="Content-Security-Policy"[^>]*>', '', html)
            html = re.sub(r'<link rel="stylesheet"[^>]*>', '', html)
            html = re.sub(r'<script defer[^>]*></script>', '', html)
            page.set_content(html)
            page.evaluate('data => { window.reports = data; window.fetch = async path => ({ok: true, json: async () => structuredClone(data[path])}); }',
                          {'data/' + f.name: json.loads(f.read_text()) for f in (root / 'data').glob('*.json')})
            page.add_script_tag(content=(root / 'assets/app.js').read_text())
        else:
            page.goto(f'http://127.0.0.1:{server.server_port}/')
        for key, total, failures in [('macos', 5, 4), ('identity-before', 2, 1), ('identity-after', 2, 0), ('keys-before', 2, 1), ('keys-after', 2, 0), ('synthetic', 12, 4)]:
            page.locator('#dataset').select_option(key)
            expect(page.locator('#rows tr')).to_have_count(total)
            expect(page.locator('#rows .status.fail')).to_have_count(failures)
            expect(page.locator('#run-mode')).not_to_have_text('Unavailable')
            expect(page.locator('#notice')).to_have_class('notice')
            page.locator('a[href="#evidence"]').click()
            expect(page.locator('#metadata dd').first).to_be_visible()
            page.locator('.sidebar a[href="#overview"]').click()
        page.locator('a[href="#research"]').click()
        expect(page.locator('#experiment-results a')).to_have_count(3)
        page.locator('.sidebar a[href="#overview"]').click()
        page.locator('#dataset').select_option('macos')
        page.locator('a[href="#identities"]').click()
        expect(page.locator('#dataset')).to_have_value('identity-before')
        expect(page.locator('#rows tr')).to_have_count(2)
        page.locator('a[href="#endpoints"]').click()
        expect(page.locator('#dataset')).to_have_value('macos')
        expect(page.locator('#rows tr')).to_have_count(5)
        page.locator('#dataset').select_option('identity-before')
        expect(page.locator('#empty')).to_contain_text('does not contain checks')
        # Reject a nested report without an explicit redaction flag.
        def invalid(route):
            response = route.fetch()
            data = response.json()
            data['before']['report']['redacted'] = False
            route.fulfill(response=response, json=data)
        if offline:
            page.evaluate("window.reports['data/keycloak.json'].before.report.redacted = false")
        else:
            page.route('**/data/keycloak.json', invalid)
        page.locator('#dataset').select_option('identity-after')
        expect(page.locator('#run-mode')).to_have_text('Unavailable')
        expect(page.locator('#notice')).to_have_class('notice warning')
        assert not errors, errors
        browser.close()
finally:
    server.shutdown()
    server.server_close()
print('All six observations, research links, scoped navigation and invalid-report handling passed (' + ('offline fixture transport' if offline else 'HTTP') + ').')
