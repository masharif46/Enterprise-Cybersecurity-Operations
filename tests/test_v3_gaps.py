import hashlib,json,struct,sys,tempfile,unittest,zlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from dashboard_capture import same_origin,SCOPE
from publish_screenshots import validate_capture
from audit_compare import compare,FULL
from evidence_summary import render

class BrowserSafety(unittest.TestCase):
    def test_exact_origin(self):
        self.assertTrue(same_origin('https://wazuh.dashboard:8443/app/wz-home'))
        for url in ('http://wazuh.dashboard:8443/','https://wazuh.dashboard.evil:8443/','https://wazuh.dashboard:443/','https://user@wazuh.dashboard:8443/','https://127.0.0.1:8443/','https://wazuh.dashboard:bad/'):
            self.assertFalse(same_origin(url))
    def fixture(self,base):
        d=base/('dashboard-capture-'+'a'*32);d.mkdir();f=d/'overview.png'
        # Valid synthetic PNG fixture for integrity tests only; never published.
        def chunk(t,d):return struct.pack('>I',len(d))+t+d+struct.pack('>I',zlib.crc32(t+d)&0xffffffff)
        b=b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',1600,1000,8,2,0,0,0))+chunk(b'IDAT',zlib.compress((b'\0'+b'\x88'*4800)*1000))+chunk(b'IEND',b'');f.write_bytes(b)
        doc={'schema':1,'kind':'dashboard-browser','status':'pass','scope':SCOPE,'authenticated':True,'tls_verified':True,'failed_views':[],'capture_dir':d.name,'views':['overview'],'screenshots':[{'view':'overview','file':'overview.png','sha256':hashlib.sha256(b).hexdigest()}]}
        return doc,f
    def test_manifest_integrity(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc,f=self.fixture(Path(tmp));self.assertEqual(len(validate_capture(doc,Path(tmp))),1)
            f.write_bytes(f.read_bytes()+b'X')
            with self.assertRaises(ValueError):validate_capture(doc,Path(tmp))
    def test_fail_not_publishable(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc,_=self.fixture(Path(tmp));doc['authenticated']=False
            with self.assertRaises(ValueError):validate_capture(doc,Path(tmp))
    def test_path_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc,_=self.fixture(Path(tmp));doc['screenshots'][0]['file']='../other.png'
            with self.assertRaises(ValueError):validate_capture(doc,Path(tmp))
    def test_partial_not_publishable(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc,_=self.fixture(Path(tmp));doc['failed_views']=['threat-hunting']
            with self.assertRaises(ValueError):validate_capture(doc,Path(tmp))
    def test_missing_screenshot_not_complete(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp);doc,_=self.fixture(base);doc.update(recorded_at_utc='2026-12-04T00:00:00Z',wazuh_version='4.14.11',elapsed_seconds=1)
            (base/'dashboard-browser-summary.json').write_text(json.dumps(doc))
            self.assertIn('Authenticated dashboard screenshots | Pending',render(base))

class AuditComparison(unittest.TestCase):
    def audit(self,p,profile=FULL,changes=None):
        changes=changes or {}; rows=''.join(f'<rule-result idref="r{i}"><result>{changes.get(i,"fail" if i<10 else "pass")}</result></rule-result>' for i in range(120));p.write_text(f'<TestResult xmlns="http://checklists.nist.gov/xccdf/1.2"><benchmark href="test"/><profile idref="{profile}"/>{rows}</TestResult>');return p
    def test_matching_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);before=self.audit(p/'before.xml');after=self.audit(p/'after.xml',changes={0:'pass',1:'pass'});r=compare(after,before);self.assertEqual(r['transitions']['fail->pass'],2);self.assertEqual(r['residual_failed'],8)
    def test_targeted_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=self.audit(Path(tmp)/'after.xml',FULL+'_customized');self.assertRaises(ValueError,compare,p)
    def test_changed_scope_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);before=self.audit(p/'before.xml');after=self.audit(p/'after.xml',changes={0:'notselected'});self.assertRaises(ValueError,compare,after,before)
    def test_aggregate_not_transition(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=self.audit(Path(tmp)/'after.xml');r=compare(p,baseline={'profile_id':FULL,'total_rule_results':120,'outcomes':{'pass':100,'fail':20}});self.assertEqual(r['transitions'],{});self.assertIn('aggregate only',r['comparison'])
    def test_historical_count_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=self.audit(Path(tmp)/'after.xml');self.assertRaises(ValueError,compare,p,baseline={'profile_id':FULL,'total_rule_results':119,'outcomes':{'pass':100,'fail':19}})
