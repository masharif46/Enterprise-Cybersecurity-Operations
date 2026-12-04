"""Publish a reviewed, passing report as an allowlisted summary, never raw logs."""
import argparse,json,os,re
from pathlib import Path
from common import ROOT,RAW
FIELDS={
 'rule-test':('scope','cases'),
 'replay':('scope','run_id','cases','observed_detection_seconds_upper_bound','observation_seconds','unexpected_event_ids'),
 'indexer':('scope','run_id','cases','observation_seconds'),
 'fim':('scope','event','rule_id','observed_detection_seconds_upper_bound'),
 'ansible':('scope','mode','runs','return_codes'),
 'suricata':('scope','expected_alerts','observed_alerts'),
 'yara':('scope','positive_matched','negative_matched'),
 'ci':('scope','run_id','commit','url','jobs'),
 'dashboard':('scope','http_status','tls_verified','elapsed_seconds'),
 'agent':('scope','active','version'),
 'sca':('scope','policies'),
 'openscap':('scope','profile_id','total_rule_results','outcomes'),
 'openscap-post':('scope','profile_id','total_rule_results','outcomes','selected_rules','comparison','baseline_outcomes','transitions','residual_failed'),
 'openscap-followup':('scope','profile_id','total_rule_results','outcomes'),
 'incident-review':('scope','run_id','positive_controls','negative_controls','correlation_verified','classification','analyst_disposition'),
 'aws-posture':('scope','checks'),
}
def main():
    p=argparse.ArgumentParser();p.add_argument('report',type=Path);a=p.parse_args()
    if os.environ.get('CONFIRM_PUBLICATION')!='YES':raise SystemExit('Review every field first, then set CONFIRM_PUBLICATION=YES.')
    src=a.report.resolve()
    if RAW.resolve() not in src.parents or src.suffix!='.json':raise SystemExit('Choose a generated JSON report under evidence/raw.')
    data=json.loads(src.read_text());kind=data.get('kind')
    if data.get('schema')!=1 or data.get('status')!='pass' or kind not in FIELDS:raise SystemExit('Only passing supported reports can be published.')
    summary={k:data[k] for k in ('schema','kind','recorded_at_utc','status',*FIELDS[kind])}
    # Report producers output only aggregate values and synthetic identifiers. Human review is still mandatory.
    out=ROOT/'evidence/published'/f'{kind}-summary.json';out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(summary,indent=2)+'\n');print(out.relative_to(ROOT))
if __name__=='__main__':main()
