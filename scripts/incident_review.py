"""Correlate the existing verified synthetic replay and indexer summaries."""
import argparse,json,re
from pathlib import Path
from common import RAW,report
from detection import CASES,evaluate

def load(path,kind):
    path=Path(path).resolve()
    if RAW.resolve() not in path.parents: raise ValueError('Use private raw reports')
    d=json.loads(path.read_text())
    if d.get('schema')!=1 or d.get('kind')!=kind or d.get('status')!='pass':raise ValueError('Passing '+kind+' report required')
    return d

def correlate(replay,indexer):
    rid=replay.get('run_id','')
    if not re.fullmatch(r'[a-f0-9]{32}',rid) or rid!=indexer.get('run_id'):raise ValueError('Reports must share the same synthetic run ID')
    for d in (replay,indexer):
        rows=d['cases']; actual={x['name']:x['observed_rules'] for x in rows}
        if len(rows)!=len(CASES) or len(actual)!=len(CASES) or not all(x['passed'] is True for x in rows) or not evaluate(CASES,actual)[1]:raise ValueError('Expected exact positive and negative controls')
    return {'run_id':rid,'positive_controls':sum(bool(x['level']) for x in CASES),'negative_controls':sum(not x['level'] for x in CASES),'correlation_verified':True,'classification':'authorized synthetic exercise','analyst_disposition':'pending manual triage and documented closure'}

def main():
    p=argparse.ArgumentParser();p.add_argument('replay');p.add_argument('indexer');a=p.parse_args()
    try: data=correlate(load(a.replay,'replay'),load(a.indexer,'indexer'))
    except (ValueError,KeyError,TypeError) as e:raise SystemExit(str(e))
    report('incident-review',{'status':'pass','scope':'Synthetic event correlation only; not a real compromise or completed incident response',**data})
if __name__=='__main__':main()
