import shutil,subprocess
from common import ROOT,report

def main():
    if not shutil.which('yara'):
        raise SystemExit('YARA CLI is not installed. On Debian/Ubuntu install it with: sudo apt-get install -y yara')
    d=ROOT/'detection/yara'; rules=d/'portfolio_canary.yar'
    matches=[]
    for file in ('canary.txt','benign.txt'):
        output=subprocess.run(['yara',str(rules),str(d/file)],check=True,capture_output=True,text=True,timeout=30).stdout
        matches.append('Portfolio_Harmless_Canary' in output)
    ok=matches==[True,False]
    report('yara',{'status':'pass' if ok else 'fail','scope':'harmless marker and benign control; not malware detection','positive_matched':matches[0],'negative_matched':matches[1]})
    if not ok: raise SystemExit(1)
if __name__=='__main__':main()
