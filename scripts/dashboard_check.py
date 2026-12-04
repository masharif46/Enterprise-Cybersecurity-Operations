"""Check the actual local HTTPS dashboard with CA and hostname verification.
Does not claim login, alert rendering, or production availability.
"""
import argparse, subprocess, time
from common import STACK, report
from lab import verify_local_docker, verify_bindings


def ready(code):
    return code in ('200', '302', '303', '307', '308')


def main():
    p = argparse.ArgumentParser(); p.add_argument('--timeout', type=int, default=300); a = p.parse_args()
    if not 1 <= a.timeout <= 900: raise SystemExit('Timeout must be 1-900 seconds.')
    verify_local_docker(); verify_bindings()
    ca = STACK / 'config/wazuh_indexer_ssl_certs/root-ca.pem'
    if not ca.is_file(): raise SystemExit('Generated CA not found. Prepare and start the lab first.')
    start = time.monotonic(); code = None; ok = False
    while time.monotonic() - start < a.timeout:
        try:
            proc = subprocess.run(['curl','--noproxy','*','--silent','--show-error','--connect-timeout','5','--max-time','12','--cacert',str(ca),'--resolve','wazuh.dashboard:8443:127.0.0.1','--output','/dev/null','--write-out','%{http_code}','https://wazuh.dashboard:8443/'], capture_output=True,text=True,timeout=15)
            code = proc.stdout.strip()
            ok = proc.returncode == 0 and ready(code)
            if ok: break
        except subprocess.TimeoutExpired: pass
        time.sleep(5)
    report('dashboard', {'status':'pass' if ok else 'fail','scope':'Local dashboard HTTPS response; CA and hostname validated; no login or UI rendering asserted','http_status':int(code) if code and code.isdecimal() else None,'tls_verified':ok,'elapsed_seconds':round(time.monotonic()-start,3)})
    if not ok: raise SystemExit('Dashboard HTTPS not ready. Check certificates, dashboard logs and resources. Do not bypass TLS.')

if __name__ == '__main__': main()
