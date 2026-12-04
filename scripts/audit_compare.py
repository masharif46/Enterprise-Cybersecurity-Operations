"""Read-only full-profile XCCDF follow-up. Never runs remediation or changes host policy."""
import argparse,collections,json,os,xml.etree.ElementTree as ET
from pathlib import Path
from common import RAW, ROOT, report
from assessment import openscap,safe_id

FULL='xccdf_org.ssgproject.content_profile_cis_level1_server'
NS={'x':'http://checklists.nist.gov/xccdf/1.2'}
# A full Ubuntu 24.04 profile must be compared with matching baseline selection;
# a 15-rule tailored profile is explicitly not accepted as a full post-audit.
SKIP={'notselected'}

def read_full(path):
    summary=openscap(path)
    if summary['profile_id']!=FULL:raise ValueError('Expected unmodified CIS Level 1 Server profile; targeted/tailored scan is not full-profile evidence')
    root=ET.parse(path).getroot(); t=root if root.tag.endswith('}TestResult') else root.find('.//x:TestResult',NS)
    rows={}
    for r in t.findall('x:rule-result',NS):
        # Repeated rule IDs can represent multiple instances; reject ambiguous comparison.
        key=safe_id(r.attrib['idref'])
        if key in rows:raise ValueError('Repeated rule id: use a single-instance audit for rule comparison')
        rows[key]=r.findtext('x:result',namespaces=NS)
    selected={k for k,v in rows.items() if v not in SKIP}
    if len(selected)<100:raise ValueError('Too few selected rules for this full-profile lab audit')
    return summary,rows,selected

def compare(after,before=None,baseline=None):
    summary,rows,selected=read_full(after)
    result={**summary,'selected_rules':len(selected),'comparison':'standalone full-profile export','baseline_outcomes':{},'transitions':{},'residual_failed':summary['outcomes'].get('fail',0)}
    if before is not None:
        old,old_rows,old_selected=read_full(before)
        if set(old_rows)!=set(rows) or old_selected!=selected:raise ValueError('Rule universe or selected scope changed; no like-for-like comparison')
        result.update(comparison='same rule IDs and selected scope; same endpoint and chronology operator attested',baseline_outcomes=old['outcomes'],transitions=dict(sorted(collections.Counter(old_rows[k]+'->'+rows[k] for k in selected).items())))
    elif baseline:
        old=baseline
        if old.get('profile_id')!=FULL or old.get('total_rule_results')!=summary['total_rule_results'] or old['total_rule_results']-old['outcomes'].get('notselected',0)!=len(selected):raise ValueError('Historical aggregate scope differs; cannot compare')
        result.update(comparison='aggregate only; equal profile and counts, raw baseline unavailable; same endpoint operator attested',baseline_outcomes=old['outcomes'])
    return result


def private(path):
    p=Path(path).resolve()
    if RAW.resolve() not in p.parents or not p.is_file():raise ValueError('Use actual private XML under evidence/raw')
    return p


def main():
    p=argparse.ArgumentParser();p.add_argument('after');p.add_argument('--before');p.add_argument('--historical-baseline',action='store_true');a=p.parse_args()
    if os.environ.get('CONFIRM_SAME_ENDPOINT')!='YES':raise SystemExit('Confirm full audit was run after remediation on the same authorized endpoint; set CONFIRM_SAME_ENDPOINT=YES.')
    if a.before and a.historical_baseline:p.error('Choose one baseline method')
    try:
        baseline=json.loads((ROOT/'evidence/published/openscap-summary.json').read_text()) if a.historical_baseline else None
        result=compare(private(a.after),private(a.before) if a.before else None,baseline)
    except (ValueError,KeyError,TypeError,ET.ParseError,OSError) as e:raise SystemExit('Audit comparison rejected: '+str(e))
    report('openscap-post',{'status':'pass','scope':'Actual full-profile export comparison only; passing extraction does not establish compliance',**result})
if __name__=='__main__':main()
