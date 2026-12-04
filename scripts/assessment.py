"""Extract aggregate evidence from actual Wazuh API exports and OpenSCAP XCCDF.
No endpoint changes, remote calls, credentials or raw report publication.
"""
import argparse, collections, json, re, xml.etree.ElementTree as ET
from pathlib import Path
from common import RAW, report

SAFE = re.compile(r'[A-Za-z0-9_.:-]{1,160}\Z')

def safe_id(value):
    if not isinstance(value,str) or not SAFE.fullmatch(value): raise ValueError('Unexpected identifier')
    return value

def count(value):
    if type(value) is not int or value < 0: raise ValueError('Expected nonnegative integer')
    return value

def complete_items(doc):
    d=doc['data']; rows=d['affected_items']
    if doc.get('error') != 0 or d.get('total_failed_items') != 0 or not isinstance(rows,list) or len(rows)!=d.get('total_affected_items') or not rows:
        raise ValueError('Export must contain all affected items, no failed items, and nonempty results')
    return rows

def sca(doc):
    rows=[]
    for x in complete_items(doc):
        policy=safe_id(x['policy_id']); passed=count(x['pass']); failed=count(x['fail']); invalid=count(x['invalid']); total=count(x['total_checks'])
        if total<1 or passed+failed+invalid!=total: raise ValueError('SCA totals disagree')
        end=x.get('end_scan')
        if not isinstance(end,str) or not re.fullmatch(r'[0-9TtZz:+. -]{10,40}',end): raise ValueError('Completed scan time required')
        rows.append({'policy_id':policy,'passed':passed,'failed':failed,'invalid':invalid,'total':total,'scan_end':end})
    if len({r['policy_id'] for r in rows})!=len(rows): raise ValueError('Duplicate policy')
    return sorted(rows,key=lambda r:r['policy_id'])

def agent(doc):
    rows=complete_items(doc)
    if len(rows)!=1: raise ValueError('Export one specific authorized agent')
    x=rows[0]
    if not re.fullmatch(r'\d{3,}',str(x.get('id',''))) or int(x['id'])==0 or x.get('status')!='active': raise ValueError('An active non-manager agent is required')
    version=x.get('version','')
    if not re.fullmatch(r'Wazuh v[0-9.]+',version): raise ValueError('Unexpected agent version')
    return {'active':True,'version':version}

def openscap(path):
    if path.stat().st_size>100*1024*1024: raise ValueError('Oversize XML')
    root=ET.parse(path).getroot()
    ns={'x':'http://checklists.nist.gov/xccdf/1.2'}
    result=root.findall('.//x:TestResult',ns)
    if root.tag=='{'+ns['x']+'}TestResult': result=[root]
    if len(result)!=1: raise ValueError('Exactly one XCCDF 1.2 TestResult required')
    t=result[0]; profile=t.find('x:profile',ns); benchmark=t.find('x:benchmark',ns)
    if profile is None or benchmark is None: raise ValueError('Missing profile or benchmark')
    profile_id=safe_id(profile.attrib['idref'])
    # A public benchmark identifier is optional; never expose source file paths.
    ids=[]; outcomes=collections.Counter()
    for r in t.findall('x:rule-result',ns):
        ids.append(safe_id(r.attrib['idref'])); v=r.findtext('x:result',namespaces=ns)
        if v not in ('pass','fail','error','unknown','notapplicable','notchecked','notselected','informational','fixed'): raise ValueError('Unknown XCCDF outcome')
        outcomes[v]+=1
    if not ids or not outcomes['pass']+outcomes['fail']: raise ValueError('No assessed rules')
    return {'profile_id':profile_id,'total_rule_results':len(ids),'outcomes':dict(sorted(outcomes.items()))}

def main():
    p=argparse.ArgumentParser(); p.add_argument('kind',choices=['sca','agent','openscap','openscap-followup']);p.add_argument('source',type=Path);a=p.parse_args()
    path=a.source.resolve()
    if RAW.resolve() not in path.parents:
        raise SystemExit('Store the private actual export under evidence/raw first; this command validates a saved export and does not query Wazuh or OpenSCAP.')
    if not path.is_file():
        source={'agent':'an actual active non-manager agent API export','sca':'a completed SCA API export for an enrolled agent','openscap':'an actual XCCDF 1.2 TestResult XML export','openscap-followup':'an actual targeted XCCDF 1.2 TestResult XML export'}[a.kind]
        raise SystemExit(f'Export file not found: {path}. Save {source} under evidence/raw, then rerun this command.')
    try:
        if a.kind in ('openscap','openscap-followup'): data=openscap(path)
        else:
            if path.stat().st_size>20*1024*1024: raise ValueError('Oversize JSON')
            doc=json.loads(path.read_text()); data={'policies':sca(doc)} if a.kind=='sca' else agent(doc)
    except (ValueError,KeyError,TypeError,ET.ParseError) as e: raise SystemExit('Invalid or incomplete source export: '+str(e))
    report(a.kind, {'status':'pass','scope':'Operator-provided actual export; pass means validated evidence extraction, NOT a clean or compliant endpoint',**data})

if __name__=='__main__':main()
