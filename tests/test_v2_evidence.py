import json,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from assessment import sca,agent,openscap
from dashboard_check import ready
from incident_review import correlate
from detection import CASES,evaluate
from evidence_summary import render

def export(rows):
    return {'error':0,'data':{'affected_items':rows,'total_affected_items':len(rows),'total_failed_items':0,'failed_items':[]}}

class Assessment(unittest.TestCase):
    def example(self):
        return {'policy_id':'cis_lab','pass':2,'fail':1,'invalid':1,'total_checks':4,'end_scan':'2026-12-04T00:00:00Z','agent_name':'private-host'}
    def test_sca(self):
        row=sca(export([self.example()]))[0];self.assertEqual(row['failed'],1);self.assertNotIn('agent_name',row)
    def test_sca_incomplete(self):
        d=export([self.example()]);d['data']['total_affected_items']=2
        with self.assertRaises(ValueError):sca(d)
    def test_sca_counts(self):
        d=self.example();d['pass']=9
        with self.assertRaises(ValueError):sca(export([d]))
    def test_sca_empty(self):
        with self.assertRaises(ValueError):sca(export([]))
    def test_agent(self):
        a=agent(export([{'id':'001','status':'active','version':'Wazuh v4.14.11','ip':'private'}]));self.assertEqual(a,{'active':True,'version':'Wazuh v4.14.11'})
    def test_agent_manager(self):
        with self.assertRaises(ValueError):agent(export([{'id':'000','status':'active','version':'Wazuh v4.14.11'}]))
    def test_agent_disconnected(self):
        with self.assertRaises(ValueError):agent(export([{'id':'001','status':'disconnected','version':'Wazuh v4.14.11'}]))
    def test_openscap(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'results.xml';p.write_text('''<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2"><TestResult id="test"><benchmark href="/private/path"/><profile idref="lab-profile"/><rule-result idref="rule-a"><result>pass</result></rule-result><rule-result idref="rule-b"><result>fail</result></rule-result></TestResult></Benchmark>''')
            result=openscap(p);self.assertEqual(result['outcomes'],{'fail':1,'pass':1});self.assertNotIn('private',json.dumps(result))
    def test_dashboard(self):
        self.assertTrue(ready('302'));self.assertFalse(ready('503'));self.assertFalse(ready('000'))

class Correlation(unittest.TestCase):
    def example(self):
        cases,ok=evaluate(CASES,{x['name']:[str(x['expected_rule'])] for x in CASES if x['level']});self.assertTrue(ok);return {'run_id':'a'*32,'cases':cases}
    def test_good(self):
        d=self.example();self.assertEqual(correlate(d,d)['positive_controls'],3)
    def test_different_run(self):
        d=self.example();e=self.example();e['run_id']='b'*32
        with self.assertRaises(ValueError):correlate(d,e)
    def test_missing(self):
        d=self.example();e=self.example();e['cases'].pop()
        with self.assertRaises(ValueError):correlate(d,e)
    def test_forged_control(self):
        d=self.example();e=self.example();e['cases'][0]['observed_rules']=['999']
        with self.assertRaises(ValueError):correlate(d,e)
    def test_index_missing(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertNotIn('Reviewed report present | [',render(Path(d)))
    def test_index_failed(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'dashboard-summary.json';p.write_text(json.dumps({'schema':1,'kind':'dashboard','status':'fail'}));self.assertNotIn('Reviewed report present | [',render(Path(d)))
    def test_index_good(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'dashboard-summary.json';p.write_text(json.dumps({'schema':1,'kind':'dashboard','status':'pass','recorded_at_utc':'2026-12-04T00:00:00Z','scope':'HTTPS only','http_status':200,'tls_verified':True,'elapsed_seconds':1}));self.assertIn('[dashboard-summary.json]',render(Path(d)))
    def test_index_targeted_openscap_followup(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'openscap-followup-summary.json';p.write_text(json.dumps({'schema':1,'kind':'openscap-followup','status':'pass','recorded_at_utc':'2026-12-04T00:00:00Z','scope':'15 selected controls only','profile_id':'cis_level1_server_customized','total_rule_results':642,'outcomes':{'notselected':627,'pass':15}}));self.assertIn('Targeted OpenSCAP remediation follow-up | Reviewed report present | 15 passed; 0 failed; 0 errors',render(Path(d)))
if __name__=='__main__':unittest.main()
