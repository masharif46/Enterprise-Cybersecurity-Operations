"""Capture an authenticated LOCAL Wazuh UI, never a mock or unauthenticated page.
No desktop, remote browser, TLS bypass, or persistent browser session required.
"""
import argparse, hashlib, json, os, re, shutil, subprocess, tempfile, time, uuid
from pathlib import Path
from urllib.parse import urlsplit
from common import LAB, STACK, RAW, VERSION, report, require_lab, private_raw
from lab import verify_local_docker, verify_bindings

HOST = 'wazuh.dashboard'
PORT = 8443
ORIGIN = f'https://{HOST}:{PORT}'
VIEWS = {'overview': ('/app/wz-home', r'Overview|Endpoint security|Threat hunting'),
         'threat-hunting': (None, r'Threat Hunting'),
         'configuration-assessment': (None, r'Configuration Assessment'),
         'file-integrity': (None, r'File Integrity Monitoring'),
         'vulnerability-detection': (None, r'Vulnerability Detection'),
         'mitre-attack': (None, r'MITRE ATT&CK')}
SCOPE = 'Authenticated local Wazuh dashboard rendering; screenshots private until reviewed; not proof of production health or compliance'


def same_origin(url):
    try:
        p = urlsplit(url)
        return p.scheme == 'https' and p.hostname == HOST and p.port == PORT and p.username is None and p.password is None
    except ValueError:
        return False


def tls_check(ca):
    # Same CA- and hostname-verified curl path as the successful v2 HTTPS check.
    # Do not relax certificate validation, follow redirects or use a proxy.
    proc=subprocess.run(['curl','--noproxy','*','--silent','--show-error','--connect-timeout','5','--max-time','12','--cacert',str(ca),'--resolve',f'{HOST}:{PORT}:127.0.0.1','--output','/dev/null','--write-out','%{http_code}',ORIGIN+'/'],capture_output=True,text=True,timeout=15)
    if proc.returncode!=0 or proc.stdout.strip() not in ('200','302','303','307','308'):
        raise RuntimeError('CA/hostname verification or dashboard readiness failed')
    return True


def browser_env(home, ca):
    # Chromium before M146 uses ~/.pki/nssdb; newer Chromium honors an existing DB.
    # Configure both in a fresh temporary HOME; do not modify global trust.
    env = dict(os.environ)
    for k in list(env):
        if k.lower().endswith('_proxy') or k in ('SSLKEYLOGFILE', 'DEBUG', 'PWDEBUG', 'NODE_DEBUG'):
            env.pop(k, None)
    env.update(HOME=str(home), XDG_CONFIG_HOME=str(home/'config'), XDG_DATA_HOME=str(home/'data'), XDG_CACHE_HOME=str(home/'cache'))
    if 'PLAYWRIGHT_BROWSERS_PATH' not in env:
        env['PLAYWRIGHT_BROWSERS_PATH'] = str(Path.home()/'.cache/ms-playwright')
    for db in (home/'.pki/nssdb', home/'.local/share/pki/nssdb', home/'data/pki/nssdb'):
        db.mkdir(parents=True, mode=0o700)
        for args in (['-N', '--empty-password'], ['-A', '-t', 'C,,', '-n', 'Portfolio lab CA', '-i', str(ca)]):
            subprocess.run(['certutil','-d','sql:'+str(db),*args],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
    return env


def visible(page, selector, timeout=30000):
    loc = page.locator(selector).first
    loc.wait_for(state='visible', timeout=timeout)
    return loc


def login(page, password, timeout):
    response = page.goto(ORIGIN+'/', wait_until='domcontentloaded', timeout=timeout)
    if not response or response.status >= 400 or not same_origin(page.url):
        raise RuntimeError('Login page unavailable')
    user = visible(page,'input[autocomplete="username"], input[name="username"], input[data-test-subj="loginUsername"], input[id="username"], input[type="text"]',timeout)
    pwd = visible(page,'input[type="password"]',timeout)
    user.fill('admin'); pwd.fill(password)
    # Wazuh 4.14 sets aria-label="basicauth_login_button", which overrides
    # the visible "Log in" text in the accessibility tree. Prefer that stable
    # selector, then fall back to submit buttons and visible text for other
    # supported dashboard builds.
    button = page.locator('button[aria-label="basicauth_login_button"]').first
    if button.count() == 0:
        button = page.locator('button[type="submit"]').first
    if button.count() == 0:
        button = page.locator('button').filter(has_text=re.compile(r'^\s*(log\s*in|sign\s*in|login)\s*$',re.I)).first
    button.wait_for(state='visible',timeout=timeout)
    with page.expect_response(lambda r: same_origin(r.url) and urlsplit(r.url).path == '/auth/login' and r.request.method == 'POST', timeout=timeout) as pending:
        button.click()
    if pending.value.status not in (200,201,204,302,303):
        raise RuntimeError('Dashboard rejected login')
    # Check the session via a version-specific authenticated Wazuh endpoint,
    # then require rendered content on a non-login Wazuh app page.
    page.wait_for_url(lambda u: same_origin(u) and '/app/login' not in urlsplit(u).path, timeout=timeout)
    res = page.evaluate('''async () => { const r = await fetch('/api/setup', {headers:{'osd-xsrf':'true'}, redirect:'error', signal:AbortSignal.timeout(15000)}); if (!r.ok) return null; const j=await r.json(); return j.data && j.data['app-version']; }''')
    if res != VERSION:
        raise RuntimeError('Authenticated Wazuh setup/version check failed')


def capture_view(page, key, out, timeout):
    path, label = VIEWS[key]
    # Navigate from a known same-origin landing page or use visible menu/card links.
    response = page.goto(ORIGIN+'/app/wz-home',wait_until='domcontentloaded',timeout=timeout)
    if not response or response.status >= 400 or not same_origin(page.url):
        raise RuntimeError('Wazuh overview unavailable')
    if key != 'overview':
        overview_url=page.url
        target = page.get_by_role('link', name=re.compile(label,re.I)).first
        try:
            target.wait_for(state='visible',timeout=min(8000,timeout))
        except Exception:
            # Wazuh's navigation drawer is collapsed by default on some releases.
            menu = page.get_by_role('button',name=re.compile(r'^(open (navigation|menu)|navigation menu|toggle navigation|menu)$',re.I)).first
            if menu.is_visible(): menu.click()
            target = page.get_by_text(re.compile('^'+label+'$',re.I)).first
            target.wait_for(state='visible',timeout=timeout)
        target.click(timeout=timeout)
        page.wait_for_url(lambda u: same_origin(u) and u != overview_url,timeout=timeout)
    page.get_by_text(re.compile(label,re.I)).filter(visible=True).first.wait_for(state='visible',timeout=timeout)
    if not same_origin(page.url) or not urlsplit(page.url).path.startswith('/app/') or '/app/login' in page.url or page.locator('input[type="password"]').count():
        raise RuntimeError('Not an authenticated application page')
    # Allow client charts to settle; screenshots never taken on a login page.
    page.wait_for_timeout(2500)
    if not same_origin(page.url) or '/app/login' in page.url or page.locator('input[type="password"]').count():
        raise RuntimeError('Session expired during rendering')
    target = out/(key+'.png')
    page.screenshot(path=str(target),animations='disabled',timeout=timeout)
    target.chmod(0o600)
    return {'view':key,'file':target.name,'sha256':hashlib.sha256(target.read_bytes()).hexdigest()}


def run_browser(ca, password, out, keys, timeout, executable=None):
    from playwright.sync_api import sync_playwright
    # Browser routes cannot make requests to non-lab origins; DNS and proxies also restricted.
    # Do not enable Playwright traces, video, storage-state exports or screenshots of login.
    with tempfile.TemporaryDirectory(prefix='soc-browser-') as tmp:
        home=Path(tmp)
        env=browser_env(home,ca)
        with sync_playwright() as pw:
            launch={'headless':True,'env':env,'args':[f'--host-resolver-rules=MAP {HOST} 127.0.0.1, MAP * ~NOTFOUND','--no-proxy-server','--disable-background-networking'],'timeout':timeout}
            if executable: launch['executable_path']=executable
            # Playwright Chromium defaults to no sandbox. Prefer sandbox on normal Linux.
            launch['chromium_sandbox']=os.geteuid()!=0
            browser=pw.chromium.launch(**launch)
            try:
                ctx=browser.new_context(ignore_https_errors=False,viewport={'width':1600,'height':1000},device_scale_factor=1,service_workers='block',accept_downloads=False)
                ctx.route('**/*',lambda route:route.continue_() if same_origin(route.request.url) else route.abort())
                page=ctx.new_page(); page.set_default_timeout(timeout)
                login(page,password,timeout)
                captures=[]; failed=[]
                for key in keys:
                    try: captures.append(capture_view(page,key,out,timeout))
                    except Exception: failed.append(key)
                ctx.close()
                return captures,failed
            finally: browser.close()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--views',nargs='+',choices=tuple(VIEWS),default=['overview'])
    p.add_argument('--timeout',type=int,default=90)
    p.add_argument('--system-chromium',action='store_true')
    a=p.parse_args(); require_lab()
    if not 15<=a.timeout<=240 or len(set(a.views))!=len(a.views):p.error('Timeout 15-240 seconds; no duplicate views')
    if os.geteuid()==0: raise SystemExit('Run as a non-root lab user with Docker access. Do not run the browser as root.')
    os.umask(0o077)
    private_raw()
    out=RAW/('dashboard-capture-'+uuid.uuid4().hex);out.mkdir(parents=True,mode=0o700)
    stage='local lab validation'; start=time.monotonic(); captures=[]; failed=list(a.views); tls=False; auth=False
    try:
        verify_local_docker();verify_bindings()
        ca=STACK/'config/wazuh_indexer_ssl_certs/root-ca.pem'
        stage='TLS trust'; tls_check(ca); tls=True
        stage='private credentials'; password=json.loads((LAB/'credentials.json').read_text())['admin']
        if not isinstance(password,str) or not password: raise ValueError('Missing credential')
        stage='browser prerequisites'
        if not shutil.which('certutil'): raise RuntimeError('Install libnss3-tools')
        exe=shutil.which('chromium') if a.system_chromium else None
        if a.system_chromium and not exe:raise RuntimeError('System Chromium not found')
        stage='browser launch, login or authenticated view verification'
        captures,failed=run_browser(ca,password,out,a.views,a.timeout*1000,exe);auth=True
        stage='view rendering' if failed else 'complete'
    except (Exception,SystemExit) as exc:
        # Never print exception bodies: Playwright errors may include typed credentials.
        print(f'Capture stopped at {stage} ({type(exc).__name__}). See docs/browser-capture.md.')
    ok=auth and tls and not failed and bool(captures)
    data={'status':'pass' if ok else 'fail','scope':SCOPE,'tls_verified':tls,'authenticated':auth,'wazuh_version':VERSION,'views':[x['view'] for x in captures],'failed_views':failed,'screenshots':captures,'capture_dir':out.name,'elapsed_seconds':round(time.monotonic()-start,3),'stage':stage}
    r=report('dashboard-browser',data)
    r.chmod(0o600)
    if not ok: raise SystemExit('Requested views not all verified. No passing evidence; retry overview or inspect the guide.')
    print('Private screenshots:',out)

if __name__=='__main__':main()
