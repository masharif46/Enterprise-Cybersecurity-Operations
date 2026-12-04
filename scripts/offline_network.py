"""Generate a harmless offline PCAP (documentation-only IPs); never sends network packets."""
import argparse,json,shutil,struct,subprocess,tempfile
from pathlib import Path
from common import ROOT,report

def checksum(b):
    if len(b)%2: b+=b'\x00'
    s=sum(struct.unpack('!'+str(len(b)//2)+'H',b));s=(s&65535)+(s>>16);s=(s&65535)+(s>>16)
    return (~s)&65535

def packet(payload):
    eth=bytes.fromhex('0200000000020200000000010800')
    udp=struct.pack('!HHHH',40000,9000,8+len(payload),0)+payload
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),1,0,64,17,0,bytes([192,0,2,1]),bytes([192,0,2,2]))
    ip=ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
    return eth+ip+udp

def pcap(path):
    payloads=[b'ordinary lab data',b'SOC-LAB-CANARY-v1']
    with path.open('wb') as f:
        f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
        for i,p in enumerate(payloads):
            frame=packet(p);f.write(struct.pack('<IIII',1700000000+i,0,len(frame),len(frame)));f.write(frame)

def main():
    if not shutil.which('suricata'):
        raise SystemExit('Suricata is not installed. On Debian/Ubuntu install it with: sudo apt-get install -y suricata')
    with tempfile.TemporaryDirectory() as t:
        d=Path(t); sample=d/'fixture.pcap';pcap(sample)
        config=Path('/etc/suricata/suricata.yaml')
        if not config.is_file():
            raise SystemExit(f'Suricata configuration not found: {config}. Install the distro package or pass the correct lab configuration.')
        subprocess.run(['suricata','-c',str(config),'-S',str(ROOT/'network-security/suricata/portfolio.rules'),'-r',str(sample),'-l',str(d),'--runmode','single','-k','none','--set','unix-command.enabled=no'],check=True,timeout=120)
        events=[json.loads(l) for l in (d/'eve.json').read_text().splitlines() if l.strip()]
        hits=[e for e in events if e.get('event_type')=='alert' and e.get('alert',{}).get('signature_id')==1000001]
        ok=len(hits)==1
        report('suricata',{'status':'pass' if ok else 'fail','scope':'offline synthetic PCAP; two UDP frames, no network traffic','expected_alerts':1,'observed_alerts':len(hits)})
        if not ok: raise SystemExit(1)
if __name__=='__main__':main()
