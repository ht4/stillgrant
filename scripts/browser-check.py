"""Optional offline UI smoke test: pip install playwright; requires local Chromium.
Uses a fixture response; HTTP delivery and CSP are deliberately not exercised.
"""
import json, os, re
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

root=Path(__file__).resolve().parents[1]/'web'
html=(root/'index.html').read_text()
html=re.sub(r'<meta http-equiv="Content-Security-Policy"[^>]*>','',html)
html=re.sub(r'<link rel="stylesheet"[^>]*>','',html)
html=re.sub(r'<script defer[^>]*></script>','',html)
with sync_playwright() as p:
    browser=p.chromium.launch(executable_path=os.getenv('CHROMIUM_PATH','/usr/bin/chromium'),args=['--no-sandbox'])
    page=browser.new_page(viewport={'width':1440,'height':1000})
    errors=[]; page.on('pageerror',lambda e:errors.append(str(e)))
    page.set_content(html)
    page.add_style_tag(content=(root/'assets/app.css').read_text())
    page.evaluate('(data)=>{window.fetch=()=>Promise.resolve({ok:true,json:()=>Promise.resolve(data)});}',json.loads((root/'data/report.json').read_text()))
    page.locator('#dataset').select_option('synthetic')
    page.add_script_tag(content=(root/'assets/app.js').read_text())
    expect(page.locator('#rows tr')).to_have_count(12)
    if os.getenv('SCREENSHOT'): page.screenshot(path=os.environ['SCREENSHOT'],full_page=True)
    page.locator('.sidebar a[href="#findings"]').click(); expect(page.locator('#rows tr')).to_have_count(5)
    page.locator('#status').select_option('FAIL'); expect(page.locator('#rows tr')).to_have_count(4)
    page.locator('#search').fill('firewall'); expect(page.locator('#rows tr')).to_have_count(1)
    page.locator('#reset').click(); expect(page.locator('#rows tr')).to_have_count(5)
    page.locator('.sidebar a[href="#offboarding"]').click(); expect(page.locator('#rows tr')).to_have_count(4)
    page.locator('.sidebar a[href="#endpoints"]').click(); expect(page.locator('#rows tr')).to_have_count(5)
    page.locator('.sidebar a[href="#evidence"]').click(); expect(page.locator('#detail')).to_be_visible()
    page.set_viewport_size({'width':390,'height':844}); page.locator('.sidebar a[href="#overview"]').click(); expect(page.locator('#rows tr')).to_have_count(12)
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    assert not errors,errors
    browser.close()
print('Offline browser checks passed (fixture transport; not HTTP/CSP).')
