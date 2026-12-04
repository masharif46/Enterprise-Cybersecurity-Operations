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

def private_raw():
    """Create/restrict the raw evidence directory; never follow a symlink."""
    if RAW.is_symlink():
        raise ValueError("Raw evidence directory must not be a symlink")
    RAW.mkdir(parents=True, exist_ok=True, mode=0o700)
    RAW.chmod(0o700)
    return RAW

def report(kind, data):
    private_raw()
    path = RAW / (kind + '-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8] + '.json')
    # Exclusive creation at 0600 prevents a briefly world-readable report.
    payload = json.dumps({'schema':1, 'kind':kind, 'recorded_at_utc':now(), **data}, indent=2)+'\n'
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(payload)
    print(path.relative_to(ROOT))
    return path
