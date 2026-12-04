"""Diagnose missing browser prerequisites without Wazuh credentials or network access."""
import argparse, os, shutil, sys
from pathlib import Path

def main():
    p=argparse.ArgumentParser();p.add_argument('--system-chromium',action='store_true');a=p.parse_args()
    if os.geteuid()==0:raise SystemExit('Run as the non-root owner of the lab; do not use sudo for capture.')
    if not shutil.which('certutil'):raise SystemExit('Missing certutil: sudo apt-get install libnss3-tools')
    try:from playwright.sync_api import sync_playwright
    except ImportError:raise SystemExit('Missing Playwright: python -m pip install -r requirements-browser.txt')
    with sync_playwright() as pw:
        exe=shutil.which('chromium') if a.system_chromium else pw.chromium.executable_path
        if not exe or not Path(exe).is_file():raise SystemExit('Missing browser executable: python -m playwright install chromium')
        try:
            args={'headless':True,'chromium_sandbox':True,'args':['--disable-background-networking','--no-proxy-server'],'timeout':30000}
            if a.system_chromium:args['executable_path']=exe
            browser=pw.chromium.launch(**args)
            try:
                page=browser.new_page();page.goto('about:blank');page.set_content('<h1>Local prerequisite check</h1>');assert page.locator('h1').inner_text()=='Local prerequisite check'
            finally:browser.close()
        except Exception as e:raise SystemExit(f'Browser launch/render prerequisite failed ({type(e).__name__}); check supported OS libraries and sandbox configuration. No Wazuh evidence produced.')
    print('Browser prerequisite check passed. No Wazuh login, screenshot or security evidence asserted.')
if __name__=='__main__':main()
