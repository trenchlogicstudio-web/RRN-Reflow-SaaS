# Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
"""Optional integration check. Needs Python Playwright and Chromium.
Runs the real app with an in-memory database, fake accounts and providers off.
"""
import os
from datetime import date, timedelta
import shutil
import socket
import subprocess
import time
from pathlib import Path
from urllib.request import urlopen
from playwright.sync_api import sync_playwright

root = Path(__file__).resolve().parent.parent
with socket.socket() as s:
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
host = f'http://127.0.0.1:{port}'
env = {k: v for k, v in os.environ.items() if k.upper() in ('PATH', 'SYSTEMROOT', 'TEMP', 'HOME')}
env.update(DB_PATH=':memory:', PORT=str(port), HOST='127.0.0.1')
errors = []
checks = 0

def check(page, widths=(320, 390, 768, 1280)):
    global checks
    for w in widths:
        page.set_viewport_size({'width': w, 'height': 850})
        overflow = page.evaluate("""() => [document.documentElement, ...document.querySelectorAll('.table-wrap')].filter(e =>
          e.scrollWidth > e.clientWidth + 1).map(e => [e.tagName,e.scrollWidth,e.clientWidth])""")
        assert not overflow, (w, page.title(), overflow)
        checks += 1
    page.set_viewport_size({'width': 390, 'height': 850})

def go(page,url):
    response = page.goto(host+url)
    assert response.status == 200, (url, response.status)
    check(page)

def click(page,sel):
    with page.expect_navigation() as nav:
        page.locator(sel).first.click()
    assert nav.value.status == 200, (sel,nav.value.status)
    check(page)

def setup(browser, name, code, free):
    ctx = browser.new_context(viewport={'width':390,'height':850},locale='en-US')
    page = ctx.new_page()
    page.on('pageerror',lambda e: errors.append(str(e)))
    def post(path,data):
        result=ctx.request.post(host+path,form=data,headers={'origin':host},max_redirects=0)
        assert result.status==303,(path,result.status)
    post('/signup',dict(salon=name,email=code+'@example.org',password='Local sample account only',terms='on',timezone='Europe/Berlin',currency='EUR'))
    post('/app/settings',dict(name=name,slug=code,address=name+' Avenue',timezone='Europe/Berlin',currency='EUR',locale='en',uplift='30',lead='120'))
    post('/app/services',dict(name='Cut & finish',duration='45',price='40'))
    post('/app/upgrades',dict(name='Deep conditioning',minutes='15',service='all'))
    if free:
        post('/app/hours',dict(day='3',start='12:00',end='16:00',capacity='2'))
    return page

def run(browser):
    print('Chromium',browser.version)
    client=browser.new_page(viewport={'width':390,'height':850},locale='en-US')
    client.on('pageerror',lambda e:errors.append(str(e)))
    client.goto((root/'dist/RRN_Demo_EN.html').as_uri())
    check(client)
    assert client.locator('[data-choose]').count()==4
    client.select_option('#service', '2')
    assert client.locator('[data-choose]').count() == 2
    client.select_option('#until', '840')
    assert client.locator('[data-choose]').count() == 1
    assert client.locator('[data-choose]').first.get_attribute('data-choose') == '3'
    check(client)
    client.select_option('#until', '1440')
    client.select_option('#service', '1')
    client.select_option('#scenario','2')
    assert client.locator('[data-choose]').count()==2
    client.locator('[data-choose="2"]').click()
    client.locator('[data-act=Declined]').click()
    client.locator('[data-go=client]').click()
    assert client.locator('[data-choose]').first.get_attribute('data-choose')=='3'
    client.select_option('#scenario','3')
    client.locator('[data-act=join]').click()
    client.locator('[data-act=open]').click()
    client.locator('[data-choose="0"]').click()
    client.locator('[data-act=confirm]').click()
    client.locator('[data-act=Completed]').click()
    assert client.locator('#desk .figure').inner_text()=='€40'
    check(client)
    client.locator('[data-tab=value]').click()
    check(client)
    assert client.locator('#calc .figure').inner_text()=='€180'
    client.locator('#fixed').fill('360')
    assert '120' in client.locator('#calc .figure').inner_text()
    print('Offline routing, ordering, waitlist, confirmation, completion and calculator OK')
    for lang in ['en','de','es','fr','it','pt','nl']:
        go(client,'/?lang='+lang)
        go(client,'/signup?lang='+lang)
    a=setup(browser,'Studio Lumen','lumen',False)
    b=setup(browser,'Linden House','linden',True)
    go(a,'/app/network')
    a.select_option('select[name=channel]','nexus')
    a.locator('#peer').fill('linden')
    click(a,'form[action$="/invite"] button')
    click(a,'form[action$="/invite"] button')
    go(b,'/app/network')
    click(b,'form[action$="/approve"] button')
    go(client,'/s/lumen')
    click(client,'.menu a')
    assert client.locator('input[name=offer]').count()==0
    go(a,'/app/recovery')
    a.locator('#day').fill((date.today()+timedelta(days=28)).isoformat())
    a.locator('#time').fill('11:00')
    a.locator('#contact').fill('visitor@example.org')
    a.locator('[name=checked]').check()
    click(a,'form[action="/app/recovery"] button')
    invite=a.locator('#private-reply').input_value().split('/claim/')[1].strip()
    go(client,'/claim/'+invite)
    click(client,'.peer')
    assert client.locator('input[name="offer"]:checked').count()==1
    client.locator('#name').fill('Sample Visitor')
    client.locator('#contact').fill('visitor@example.org')
    client.locator('[name="consent"]').check()
    click(client,'form[action$="/request"] button')
    assert 'Request sent' in client.locator('h1').inner_text()
    go(b,'/app')
    click(b,'form[action$="/confirm"] button')
    client.reload()
    assert 'Confirmed' in client.locator('h1').inner_text()
    click(client,'a[href$="/reschedule"]')
    client.locator('input[name=offer]').first.check()
    click(client,'form[method=post] button')
    go(b,'/app')
    click(b,'form[action$="/confirm"] button')
    go(a,'/app/network')
    assert 'Nexus · Requests 1' in a.locator('main').inner_text()
    assert 'Sample Visitor' not in a.locator('main').inner_text()
    print('Owner review, approval, referral, request, confirmation and reschedule OK')
    for path in ('/app','/app/services','/app/upgrades','/app/hours','/app/appointments','/app/availability','/app/team','/app/share','/app/settings','/app/audit','/app/plan','/app/account'):
        go(b,path)
    b.emulate_media(color_scheme='dark')
    go(b,'/app/network')
    assert not errors,errors
    print('Viewport checks',checks,'· 320, 390, 768 and 1280 CSS px. No page errors.')

proc=subprocess.Popen(['node','local.js'],cwd=root,env=env,stdout=subprocess.DEVNULL)
try:
    for _ in range(100):
        try:
            with urlopen(host+'/healthz') as reply:
                assert reply.status==200
            break
        except OSError:
            time.sleep(.1)
    else:
        raise RuntimeError('Local test server did not start')
    with sync_playwright() as p:
        browser=p.chromium.launch(executable_path=os.getenv('CHROMIUM_PATH') or (None if Path(p.chromium.executable_path).exists() else shutil.which('chromium')))
        run(browser)
        browser.close()
finally:
    proc.terminate()
    proc.wait(timeout=10)
