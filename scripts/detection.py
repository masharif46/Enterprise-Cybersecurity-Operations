"""Actual Wazuh rule matching and manager alert ingestion, using only synthetic JSON."""
import argparse, json, subprocess, time, uuid
from common import ROOT, LOG, FIM, manager, require_lab, report, now
from lab import wait_manager

CASES=json.loads((ROOT/'detection/test-events/cases.json').read_text())

def event(case, run_id):
    return {'portfolio_lab':'synthetic-v1','run_id':run_id,'event_id':case['name'],'event_type':case['event_type'],'generated_at_utc':now(),'synthetic':'yes'}

def alerts():
    proc=manager('tail','-n','12000','/var/ossec/logs/alerts/alerts.json',capture_output=True,text=True,timeout=25)
    rows=[]
    for line in proc.stdout.splitlines():
        try: rows.append(json.loads(line))
        except json.JSONDecodeError: continue
    return rows

def summarize(rows, run_id):
    found={}
    for a in rows:
        d=a.get('data',{})
        if d.get('run_id')!=run_id or d.get('portfolio_lab')!='synthetic-v1': continue
        event_id=d.get('event_id'); rid=str(a.get('rule',{}).get('id',''))
        if not isinstance(event_id,str): continue
        found.setdefault(event_id,set()).add(rid)
    return {k:sorted(v) for k,v in found.items()}

def evaluate(cases, observed):
    results=[]
    for case in cases:
        ids=observed.get(case['name'],[])
        passed=(ids==[str(case['expected_rule'])]) if case['level'] else not ids
        results.append({'name':case['name'],'expected_rule':case['expected_rule'] if case['level'] else None,'observed_rules':ids,'passed':passed})
    unexpected=sorted(set(observed)-{c['name'] for c in cases})
    return results, all(r['passed'] for r in results) and not unexpected

def rule_test():
    results=[]
    for case in CASES:
        payload=json.dumps(event(case,uuid.uuid4().hex))+'\n'
        try:
            manager('/var/ossec/bin/wazuh-logtest','-U',f"{case['expected_rule']}:{case['level']}:json",input=payload,text=True,capture_output=True,timeout=60)
            passed=True
        except subprocess.CalledProcessError as e:
            print(case['name'], 'did not match expected rule:', e.stdout[-1200:], e.stderr[-600:]); passed=False
        results.append({'name':case['name'],'expected_rule':case['expected_rule'],'level':case['level'],'passed':passed})
    ok=all(r['passed'] for r in results)
    report('rule-test',{'status':'pass' if ok else 'fail','scope':'wazuh-logtest synthetic rule matching','cases':results})
    if not ok: raise SystemExit(1)

def replay():
    require_lab(); wait_manager(60)
    run_id=uuid.uuid4().hex
    payload=''.join(json.dumps(event(c,run_id))+'\n' for c in CASES)
    start=time.monotonic()
    manager('sh','-c','cat >> '+LOG,input=payload,text=True,timeout=20)
    deadline=start+120; first={}; observed={}; completed=None; grace_observed=False
    while time.monotonic()<deadline:
        try: observed=summarize(alerts(),run_id)
        except subprocess.CalledProcessError: time.sleep(3); continue
        elapsed=round(time.monotonic()-start,3)
        for name in observed: first.setdefault(name,elapsed)
        results,ok=evaluate(CASES,observed)
        if ok and completed is None: completed=time.monotonic()
        # Observe benign case for at least 20 seconds after positive matches.
        if completed is not None and time.monotonic()-completed>=20:
            grace_observed=True; break
        time.sleep(3)
    results,ok=evaluate(CASES,observed)
    ok=ok and grace_observed
    data={'status':'pass' if ok else 'fail','scope':'manager alert ingestion; synthetic events only','run_id':run_id,'cases':results,'observed_detection_seconds_upper_bound':first,'observation_seconds':round(time.monotonic()-start,3),'unexpected_event_ids':sorted(set(observed)-{c['name'] for c in CASES})}
    report('replay',data)
    print(json.dumps(data,indent=2))
    if not ok: raise SystemExit(1)

def fim():
    require_lab(); wait_manager(60)
    path=FIM+'/canary-'+uuid.uuid4().hex+'.txt'
    manager('sh','-c','printf "%s\n" "SOC-LAB-FIM-canary" > "$1"','sh',path)
    start=time.monotonic(); match=None
    while time.monotonic()-start<150:
        try:
            for a in alerts():
                if a.get('syscheck',{}).get('path')==path and a.get('syscheck',{}).get('event')=='added':
                    match=a; break
        except subprocess.CalledProcessError: pass
        if match: break
        time.sleep(3)
    inotify_error=False
    if not match:
        try:
            diagnostic=manager('sh','-c',"grep -F '(6607): Unable to initialize inotify' /var/ossec/logs/ossec.log | tail -1",capture_output=True,text=True,timeout=10,check=False)
            inotify_error=bool(diagnostic.stdout.strip())
        except (subprocess.SubprocessError,OSError):
            pass
    report('fim',{'status':'pass' if match else 'fail','scope':'native Wazuh FIM on a dedicated directory inside manager container','event':'added','rule_id':str(match['rule']['id']) if match else None,'observed_detection_seconds_upper_bound':round(time.monotonic()-start,3) if match else None,'inotify_initialization_error':inotify_error})
    # Remove only the file created by this invocation; may generate a deletion alert.
    manager('rm','-f','--',path)
    if not match:
        if inotify_error:
            raise SystemExit('No FIM alert observed: Wazuh could not initialize inotify (host instance limit reached). On the lab host run `sudo sysctl -w fs.inotify.max_user_instances=1024`, then restart the lab manager and retry.')
        raise SystemExit('No FIM alert observed. Ensure initial syscheck scan completed, then retry.')

def main():
    p=argparse.ArgumentParser(); p.add_argument('action',choices=['rule-test','replay','fim']); a=p.parse_args()
    {'rule-test':rule_test,'replay':replay,'fim':fim}[a.action]()
if __name__=='__main__': main()
