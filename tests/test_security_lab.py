import copy, json, sys, tempfile, unittest, xml.etree.ElementTree as ET
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from common import VERSION,LOG,FIM
from prepare import patch_compose,patch_manager,password
from detection import CASES,event,evaluate,summarize
from offline_network import packet,checksum,pcap
from ansible_check import recap
from ci_evidence import evaluate as ci_ok,REQUIRED
from validate import validate

class Preparation(unittest.TestCase):
    def config(self):
        return {'services':{name:{'image':f'wazuh/wazuh-{name.split(".")[1]}:{VERSION}','ports':['0.0.0.0:9999:9999'],'environment':env} for name,env in [('wazuh.manager',['INDEXER_PASSWORD=placeholder','API_PASSWORD=placeholder']),('wazuh.indexer',[]),('wazuh.dashboard',['INDEXER_PASSWORD=placeholder','API_PASSWORD=placeholder','DASHBOARD_PASSWORD=placeholder'])]}}
    def test_no_public_ports(self):
        d=patch_compose(self.config(),{'admin':'A','api':'B','kibanaserver':'C'})['services']
        self.assertEqual(d['wazuh.indexer'].get('ports'),None)
        self.assertTrue(all(p.startswith('127.0.0.1:') for svc in d.values() for p in svc.get('ports',[])))
        self.assertEqual(d['wazuh.dashboard']['environment']['DASHBOARD_PASSWORD'],'C')
    def test_unknown_upstream(self):
        d=self.config();d['services']['wazuh.manager']['image']='unexpected'
        with self.assertRaises(ValueError):patch_compose(d,{'admin':'A','api':'B','kibanaserver':'C'})
    def test_no_privileged(self):
        d=self.config();d['services']['wazuh.manager']['privileged']=True
        with self.assertRaises(ValueError):patch_compose(d,{'admin':'A','api':'B','kibanaserver':'C'})
    def test_password_unique(self):
        a,b=password(),password();self.assertNotEqual(a,b);self.assertTrue(8<=len(a)<=64)
    def test_manager(self):
        text=patch_manager('<ossec_config><syscheck></syscheck><active-response><command>x</command></active-response></ossec_config>')
        root=ET.fromstring(text);self.assertEqual(root.findtext('active-response/disabled'),'yes');self.assertEqual(root.findtext('localfile/location'),LOG);self.assertEqual(root.findtext('syscheck/directories'),FIM)

class Detection(unittest.TestCase):
    def good(self):return {c['name']:[str(c['expected_rule'])] for c in CASES if c['level']}
    def test_positive_and_negative(self):self.assertTrue(evaluate(CASES,self.good())[1])
    def test_missing_alert(self):
        d=self.good();d.pop(CASES[0]['name']);self.assertFalse(evaluate(CASES,d)[1])
    def test_wrong_rule(self):
        d=self.good();d[CASES[0]['name']]=['100102'];self.assertFalse(evaluate(CASES,d)[1])
    def test_benign_alert(self):
        d=self.good();d['benign-heartbeat']=['100101'];self.assertFalse(evaluate(CASES,d)[1])
    def test_extra_event(self):
        d=self.good();d['unexpected']=['100101'];self.assertFalse(evaluate(CASES,d)[1])
    def test_scope(self):
        d=event(CASES[0],'a');self.assertEqual(d['synthetic'],'yes');self.assertEqual(summarize([{'data':d,'rule':{'id':100101}}],'b'),{})
        self.assertEqual(summarize([{'data':d,'rule':{'id':100101}}],'a'),{CASES[0]['name']:['100101']})
    def test_duplicate_rules(self):
        d=event(CASES[0],'a');rows=[{'data':d,'rule':{'id':100101}}]*2
        self.assertEqual(summarize(rows,'a'),{CASES[0]['name']:['100101']})

class Evidence(unittest.TestCase):
    def test_recap(self):
        self.assertEqual(recap('PLAY RECAP ***\nlocalhost : ok=5 changed=0 unreachable=0 failed=0 skipped=1 rescued=0 ignored=0')[0]['changed'],0)
    def test_recap_missing(self):
        with self.assertRaises(ValueError):recap('nothing')
    def test_ci_pass(self):
        self.assertTrue(ci_ok({'conclusion':'success','jobs':[{'name':n,'conclusion':'success'} for n in REQUIRED]}))
    def test_ci_skip(self):
        self.assertFalse(ci_ok({'conclusion':'success','jobs':[{'name':n,'conclusion':'skipped'} for n in REQUIRED]}))
    def test_ci_missing(self):self.assertFalse(ci_ok({'conclusion':'success','jobs':[]}))
    def test_pcap(self):
        data=packet(b'abc');self.assertEqual(checksum(data[14:34]),0)
        with tempfile.TemporaryDirectory() as t:
            f=Path(t)/'x.pcap';pcap(f);self.assertIn(b'SOC-LAB-CANARY-v1',f.read_bytes())
    def test_static(self):validate()
if __name__=='__main__':unittest.main()
