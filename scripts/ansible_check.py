import argparse,json,os,re,subprocess,tempfile
from pathlib import Path
from common import ROOT,report,require_lab

def recap(text):
    tail=text.split('PLAY RECAP')[-1] if 'PLAY RECAP' in text else ''
    rows=[]
    for line in tail.splitlines():
        if re.search(r'\bok=\d+',line):
            row={k:int(v) for k,v in re.findall(r'\b(ok|changed|unreachable|failed|skipped|rescued|ignored)=(\d+)',line)}
            if not {'changed','unreachable','failed','rescued','ignored'}<=row.keys(): raise ValueError('Incomplete Ansible recap')
            rows.append(row)
    if not rows: raise ValueError('No Ansible recap found')
    return rows

def main():
    p=argparse.ArgumentParser(); p.add_argument('--inventory',type=Path);a=p.parse_args()
    with tempfile.TemporaryDirectory(prefix='soc-baseline-',dir='/tmp') as d:
        work=Path(d); inv=a.inventory.resolve() if a.inventory else work/'inventory.yml'
        mode='vm' if a.inventory else 'stage'
        if mode=='vm': require_lab()
        else: inv.write_text(json.dumps({'all':{'children':{'security_lab':{'hosts':{'localhost':{'ansible_connection':'local','lab_authorized':True,'ansible_python_interpreter':os.sys.executable}}}}}}))
        cmd=['ansible-playbook','-i',str(inv),'playbooks/hardening.yml','-e',json.dumps({'baseline_mode':mode,'stage_root':str(work)})]
        rows=[]; rc=[]
        for _ in range(2):
            proc=subprocess.run(cmd,cwd=ROOT/'ansible',env={**os.environ,'ANSIBLE_CONFIG':str(ROOT/'ansible/ansible.cfg'),'ANSIBLE_NOCOLOR':'1','ANSIBLE_FORCE_COLOR':'0'},capture_output=True,text=True,timeout=1200)
            print(proc.stdout,proc.stderr)
            rc.append(proc.returncode)
            try: rows.append(recap(proc.stdout))
            except ValueError: rows.append([])
            if proc.returncode: break
        ok=len(rows)==2 and rc==[0,0] and all(rows) and all(not any(r[k] for k in ('failed','unreachable','rescued','ignored')) for phase in rows for r in phase) and all(r['changed']==0 for r in rows[1])
        report('ansible',{'status':'pass' if ok else 'fail','scope':'real Ansible execution on isolated staging tree (not live system hardening)' if mode=='stage' else 'real Ansible execution on authorized VM; lab files and audit package/rule','mode':mode,'runs':rows,'return_codes':rc})
        if not ok: raise SystemExit('Ansible execution/idempotence verification failed.')
if __name__=='__main__':main()
