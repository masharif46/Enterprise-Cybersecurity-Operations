from pathlib import Path
from datetime import datetime, timezone
import json, os, subprocess, uuid

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / '.lab'
STACK = LAB / 'upstream' / 'single-node'
RAW = ROOT / 'evidence' / 'raw'
VERSION = (ROOT / 'wazuh/version.txt').read_text().strip()
PROJECT = 'portfolio-soc'
MANAGER = 'wazuh.manager'
LOG = '/var/ossec/logs/portfolio-lab.jsonl'
FIM = '/var/ossec/portfolio-fim'

def require_lab():
    if os.environ.get('CONFIRM_LAB') != 'YES':
        raise SystemExit('Set CONFIRM_LAB=YES only on your own disposable Linux lab VM.')

def run(args, *, check=True, **kw):
    return subprocess.run([str(x) for x in args], check=check, **kw)

def compose(*args, **kw):
    return run(['docker', 'compose', '--project-name', PROJECT, '--project-directory', STACK, '-f', STACK / 'docker-compose.yml', *args], **kw)

def manager(*args, **kw):
    return compose('exec', '-T', MANAGER, *args, **kw)

def now():
    return datetime.now(timezone.utc).isoformat()

def report(kind, data):
    RAW.mkdir(parents=True, exist_ok=True)
    path = RAW / (kind + '-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8] + '.json')
    path.write_text(json.dumps({'schema':1, 'kind':kind, 'recorded_at_utc':now(), **data}, indent=2)+'\n')
    print(path.relative_to(ROOT))
    return path
