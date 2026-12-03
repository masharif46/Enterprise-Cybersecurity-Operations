import argparse,json,re,subprocess
from common import report
REPO='masharif46/Enterprise-Cybersecurity-Operations'
REQUIRED={'Static and unit checks','Ansible staging idempotence','Secrets scan','Trivy filesystem scan','Offline detection engines'}
def evaluate(data):
    jobs=data.get('jobs',[]); relevant={j['name']:j['conclusion'] for j in jobs}
    return data.get('conclusion')=='success' and REQUIRED<=relevant.keys() and all(v=='success' for v in relevant.values())
def main():
    p=argparse.ArgumentParser();p.add_argument('run_id');p.add_argument('--repo',default=REPO);a=p.parse_args()
    if not a.run_id.isdecimal() or not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',a.repo):raise SystemExit('Use a real GitHub Actions run ID and owner/repo.')
    data=json.loads(subprocess.run(['gh','run','view',a.run_id,'--repo',a.repo,'--json','name,conclusion,headSha,url,jobs'],check=True,capture_output=True,text=True,timeout=60).stdout)
    ok=data.get('name')=='Security CI' and evaluate(data)
    report('ci',{'status':'pass' if ok else 'fail','scope':'GitHub Security CI run; does not test full Wazuh or cloud deployment','run_id':a.run_id,'commit':data['headSha'],'url':data['url'],'jobs':[{'name':j['name'],'conclusion':j['conclusion']} for j in data['jobs']]})
    if not ok: raise SystemExit('Required CI jobs not all successful.')
if __name__=='__main__':main()
