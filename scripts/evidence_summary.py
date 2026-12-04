"""Build a Markdown evidence index from deliberately published, passing summaries.
Does not overwrite the case study or publish raw files.
"""
import json,re,math,hashlib
from common import ROOT
from publish import FIELDS
from dashboard_capture import VIEWS

LABELS={'rule-test':'Wazuh rule matching','replay':'Manager synthetic replay','indexer':'Indexed synthetic alerts','fim':'Manager native FIM','dashboard':'Dashboard HTTPS check','dashboard-browser':'Authenticated dashboard screenshots','ansible':'Ansible execution and idempotence','suricata':'Suricata offline detection','yara':'YARA marker detection','ci':'GitHub Security CI','aws-posture':'Read-only S3 posture','agent':'Native endpoint active (export)','sca':'SCA result export','openscap':'OpenSCAP result export','openscap-followup':'Targeted OpenSCAP remediation follow-up','openscap-post':'Full-profile OpenSCAP post-audit','incident-review':'Synthetic incident correlation'}

def metric(kind,d):
    # Only use numerical/boolean aggregate data; never inject private raw text into Markdown.
    if kind in ('rule-test','replay','indexer'):
        cases=d['cases']
        if isinstance(cases,list) and cases and all(isinstance(c,dict) and type(c.get('passed')) is bool for c in cases):
            text=f"{sum(c['passed'] for c in cases)}/{len(cases)} controls passed"
            if kind=='replay':
                latency=d.get('observed_detection_seconds_upper_bound',{})
                if isinstance(latency,dict) and latency and all(type(v) in (float,int) and math.isfinite(v) and v>=0 for v in latency.values()): text+=f"; maximum observed detection upper bound {max(latency.values()):.3f} s"
            return text
    if kind=='fim' and d.get('event')=='added': return 'Native file-added event observed'
    if kind=='dashboard' and d.get('tls_verified') is True: return 'CA and hostname verified (no login assertion)'
    if kind=='ansible' and d.get('mode') in ('stage','vm') and len(d.get('runs',[]))==2:
        rows=d['runs'][1]
        if rows and all(type(r.get('changed')) is int and r['changed']>=0 for r in rows):return f"{d['mode']} mode: second-run changes {sum(r['changed'] for r in rows)}"
    if kind=='ci' and isinstance(d.get('jobs'),list):return f"{sum(j.get('conclusion')=='success' for j in d['jobs'])}/{len(d['jobs'])} jobs successful"
    if kind=='sca':
        rows=d['policies']
        if rows and all(type(r.get(k)) is int and r[k]>=0 for r in rows for k in ('passed','failed','invalid')):
            return f"{len(rows)} policies; {sum(r['passed'] for r in rows)} passed, {sum(r['failed'] for r in rows)} failed, {sum(r['invalid'] for r in rows)} other/invalid checks (as exported)"
    if kind=='dashboard-browser' and d.get('authenticated') is True and d.get('tls_verified') is True: return f"{len(d['views'])} reviewed screenshot view(s); authenticated UI"
    if kind in ('openscap','openscap-followup','openscap-post'):
        outcomes=d['outcomes']
        if isinstance(outcomes,dict) and all(type(outcomes.get(k,0)) is int and outcomes.get(k,0)>=0 for k in ('pass','fail','error')):return f"{outcomes.get('pass',0)} passed; {outcomes.get('fail',0)} failed; {outcomes.get('error',0)} errors"
    if kind=='incident-review' and d.get('correlation_verified') is True:return 'Replay/indexer correlation verified; analyst exercise review documented separately'
    return 'See report for scope and results'

def render(directory):
    lines=['# Published execution evidence','','Generated from reviewed summaries. Missing or invalid reports remain pending. A passing evidence extraction is not a security/compliance certification.','','| Capability | Evidence status | Observed results | Report |','| --- | --- | --- | --- |']
    entries=[]
    for kind,label in LABELS.items():
        entries.append((kind,label,kind+'-summary.json'))
        if kind=='dashboard-browser':
            entries.append((kind,'Supplemental security dashboard screenshots','dashboard-security-views-summary.json'))
    verified_views=set()
    for kind,label,filename in entries:
        path=directory/filename; valid=False; observed='-'
        if path.is_file():
            try:
                d=json.loads(path.read_text())
                valid=d.get('schema')==1 and d.get('kind')==kind and d.get('status')=='pass' and all(k in d for k in (('scope','tls_verified','authenticated','wazuh_version','views','screenshots','elapsed_seconds') if kind=='dashboard-browser' else FIELDS[kind])) and bool(re.fullmatch(r'[0-9TtZz:+. -]{10,40}',d.get('recorded_at_utc','')))
                if valid and kind=='dashboard-browser':
                    captures=d['screenshots']
                    valid=(d['authenticated'] is True and d['tls_verified'] is True
                           and isinstance(captures,list) and bool(captures)
                           and d['views']==[x['view'] for x in captures]
                           and len(set(d['views']))==len(captures)
                           and all(v in VIEWS for v in d['views']))
                    for x in captures:
                        relative=x['file']
                        if not re.fullmatch(r'screenshots/dashboard-capture-[a-f0-9]{32}/[a-z-]+\.png',relative):
                            valid=False; break
                        f=directory/relative
                        valid=(valid and f.name==x['view']+'.png'
                               and not f.is_symlink() and not f.parent.is_symlink()
                               and directory.resolve() in f.resolve().parents and f.is_file()
                               and hashlib.sha256(f.read_bytes()).hexdigest()==x['sha256'])
                    if valid: verified_views.update(d['views'])
                if valid: observed=metric(kind,d)
            except (ValueError,TypeError,KeyError,AttributeError,OverflowError,OSError): valid=False
        lines.append(f'| {label} | '+(f'Reviewed report present | {observed} | [{path.name}](../evidence/published/{path.name}) |' if valid else 'Pending / no valid published report | - | - |'))
    if verified_views:
        lines.extend(['', f'**Dashboard gallery:** {len(verified_views)} distinct authenticated screenshot view(s) with matching published hashes. The [README gallery](../README.md#live-wazuh-dashboard) presents the retained views.'])
    lines.extend(['','Review the scopes and exact measurements in each report. The dashboard check does not prove login; SCA/OpenSCAP imports can contain failing controls. Synthetic correlation is distinct from real incident response; the human review for this exercise is documented in [the triage report](../incident-response/reports/synthetic-replay-2026-12-04.md). See the [endpoint remediation report](endpoint-remediation.md) for the targeted follow-up scope and residual findings.','', 'For headless browser capture, reviewed screenshots, and a full-profile post-audit, see [v3 completion guide](v3-completion.md). Screenshots are separate from HTTPS readiness and must be reviewed before publication.',''])
    return '\n'.join(lines)

def main():
    out=ROOT/'docs/published-evidence.md';out.write_text(render(ROOT/'evidence/published'));print(out.relative_to(ROOT))
if __name__=='__main__':main()
