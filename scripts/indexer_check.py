"""Verify synthetic replay events reached the indexer, using its local CA."""
import argparse,json,re,subprocess,time
from pathlib import Path
from common import LAB,ROOT,compose,report
from detection import CASES,evaluate,summarize

def main():
    p=argparse.ArgumentParser();p.add_argument('replay_report',type=Path);a=p.parse_args()
    previous=json.loads(a.replay_report.read_text())
    rid=previous.get('run_id','')
    if previous.get('kind')!='replay' or previous.get('status')!='pass' or not re.fullmatch('[a-f0-9]{32}',rid): raise SystemExit('Provide a passing raw replay report.')
    admin=json.loads((LAB/'credentials.json').read_text())['admin']
    # Generated passwords contain only alphanumerics and a dot. Pass credentials on stdin, never print them.
    if not re.fullmatch('[A-Za-z0-9.]+',admin): raise SystemExit('Unsupported credential characters; use the documented manual query.')
    query={'size':100,'query':{'match_phrase':{'data.run_id':rid}},'_source':['data','rule.id']}
    config=f'user = "admin:{admin}"\n'
    start=time.monotonic(); observed={}; ok=False
    while time.monotonic()-start<180:
        try:
            response=compose('exec','-T','wazuh.indexer','curl','--config','-','--silent','--show-error','--fail','--cacert','/usr/share/wazuh-indexer/config/certs/root-ca.pem','--header','Content-Type: application/json','--data',json.dumps(query),'https://wazuh.indexer:9200/wazuh-alerts-*/_search',input=config,text=True,capture_output=True,timeout=30)
            hits=json.loads(response.stdout)['hits']['hits']
            observed=summarize([hit['_source'] for hit in hits],rid)
            results,ok=evaluate(CASES,observed)
            if ok: break
        except (subprocess.SubprocessError,ValueError,KeyError): pass
        time.sleep(5)
    results,ok=evaluate(CASES,observed)
    report('indexer',{'status':'pass' if ok else 'fail','scope':'indexer search for synthetic replay','run_id':rid,'cases':results,'observation_seconds':round(time.monotonic()-start,3)})
    if not ok: raise SystemExit('Expected indexed events not observed; inspect manager/indexer logs and dashboard.')
if __name__=='__main__':main()
