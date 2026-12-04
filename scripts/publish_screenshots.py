"""Copy exact, reviewed local screenshots from a passing capture manifest.
No automatically published images and no credentials, session data or raw exports.
"""
import argparse, hashlib, json, os, re, shutil, struct, zlib
from pathlib import Path
from common import ROOT, RAW
from dashboard_capture import VIEWS, SCOPE


def png_dimensions(data):
    """Validate PNG chunk framing and checksums, not screenshot authenticity."""
    if data[:8]!=b'\x89PNG\r\n\x1a\n':raise ValueError('Not PNG')
    pos=8; dims=None; seen_data=False
    while pos+12<=len(data):
        n=struct.unpack('>I',data[pos:pos+4])[0]; end=pos+12+n
        if end>len(data):raise ValueError('Truncated PNG')
        typ=data[pos+4:pos+8]; chunk=data[pos+8:pos+8+n]
        if zlib.crc32(typ+chunk)&0xffffffff!=struct.unpack('>I',data[end-4:end])[0]:raise ValueError('PNG checksum mismatch')
        if pos==8:
            if typ!=b'IHDR' or n!=13:raise ValueError('Missing PNG header')
            dims=struct.unpack('>II',chunk[:8])
        if typ==b'IDAT':seen_data=True
        if typ==b'IEND':
            if n!=0 or end!=len(data) or not seen_data:raise ValueError('Incomplete PNG')
            return dims
        pos=end
    raise ValueError('Missing PNG end')


def validate_capture(doc, raw):
    if doc.get('schema')!=1 or doc.get('kind')!='dashboard-browser' or doc.get('status')!='pass' or doc.get('scope')!=SCOPE or doc.get('authenticated') is not True or doc.get('tls_verified') is not True or doc.get('failed_views')!=[]:
        raise ValueError('Passing authenticated screenshot manifest required')
    name=doc.get('capture_dir','')
    if not re.fullmatch(r'dashboard-capture-[a-f0-9]{32}',name):raise ValueError('Invalid capture directory')
    base=raw/name
    if base.is_symlink() or not base.is_dir():raise ValueError('Missing private capture directory')
    rows=doc.get('screenshots',[])
    if not rows or doc.get('views')!=[x['view'] for x in rows] or len(set(doc['views']))!=len(rows):raise ValueError('Capture views mismatch')
    files=[]
    for x in rows:
        if x['view'] not in VIEWS or x['file']!=x['view']+'.png':raise ValueError('Unknown screenshot')
        f=base/x['file']
        if f.is_symlink() or not f.is_file() or not 1000<f.stat().st_size<30*1024*1024:raise ValueError('Screenshot missing or unexpected size')
        b=f.read_bytes()
        if png_dimensions(b)!=(1600,1000) or hashlib.sha256(b).hexdigest()!=x['sha256']:raise ValueError('Screenshot integrity check failed')
        files.append((x['view'],f,x['sha256']))
    return files


def main():
    p=argparse.ArgumentParser();p.add_argument('report',type=Path);p.add_argument('--slot', choices=('core','supplemental'), default='core');a=p.parse_args()
    if os.environ.get('CONFIRM_SCREENSHOT_REVIEW')!='YES':raise SystemExit('Manually inspect every image for private data, then set CONFIRM_SCREENSHOT_REVIEW=YES. Do not publish if unsure.')
    src=a.report.resolve()
    if src.parent!=RAW.resolve() or not src.is_file():raise SystemExit('Select exact manifest under evidence/raw.')
    d=json.loads(src.read_text());files=validate_capture(d,RAW)
    dest=ROOT/'evidence/published/screenshots'/d['capture_dir'];dest.mkdir(parents=True,exist_ok=False)
    for _,f,_ in files:shutil.copyfile(f,dest/f.name)
    summary={k:d[k] for k in ('schema','kind','recorded_at_utc','status','scope','tls_verified','authenticated','wazuh_version','views','elapsed_seconds')}
    summary['screenshots']=[{'view':v,'file':str((dest/f.name).relative_to(ROOT/'evidence/published')),'sha256':h} for v,f,h in files]
    manifest = 'dashboard-browser-summary.json' if a.slot == 'core' else 'dashboard-security-views-summary.json'
    (ROOT/'evidence/published'/manifest).write_text(json.dumps(summary,indent=2)+'\n')
    print(dest.relative_to(ROOT));print('Review git diff and images before commit.')
if __name__=='__main__':main()
