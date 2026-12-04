"""Lifecycle of the isolated lab. No automatic host sysctl changes or data deletion."""
import argparse, json, os, subprocess, time
from common import ROOT, LAB, STACK, VERSION, PROJECT, MANAGER, LOG, FIM, compose, manager, require_lab, run, report

def wait_manager(timeout=300):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        try:
            # wazuh-control status exits nonzero when optional daemons are
            # stopped (for example clusterd in a single-node lab). Read its
            # per-daemon output and gate only on the services this lab needs.
            status=manager('/var/ossec/bin/wazuh-control','status',capture_output=True,text=True,timeout=20,check=False).stdout
            if 'wazuh-analysisd is running' in status and 'wazuh-logcollector is running' in status: return
        except (subprocess.SubprocessError,OSError): pass
        time.sleep(5)
    raise SystemExit('Manager not ready; use make lab-logs. No success evidence written.')

def verify_local_docker():
    # Do not accidentally provision a remote Docker daemon.
    endpoint=os.environ.get('DOCKER_HOST')
    if not endpoint:
        context=run(['docker','context','show'],capture_output=True,text=True).stdout.strip()
        endpoint=json.loads(run(['docker','context','inspect',context],capture_output=True,text=True).stdout)[0]['Endpoints']['docker']['Host']
    if endpoint not in ('unix:///var/run/docker.sock','unix:///run/docker.sock'):
        raise SystemExit('Use a dedicated local rootful Linux Docker context; remote/rootless contexts are not supported by this starter.')

def verify_bindings():
    cfg=json.loads(compose('config','--format','json',capture_output=True,text=True).stdout)
    expected={'wazuh.manager':{('1514','1514'),('1515','1515')},'wazuh.indexer':set(),'wazuh.dashboard':{('8443','5601')}}
    if set(cfg['services'])!=set(expected):raise SystemExit('Unexpected services in resolved Compose config.')
    for name,svc in cfg['services'].items():
        if svc.get('privileged') or svc.get('network_mode')=='host':raise SystemExit('Privileged or host networking not permitted.')
        ports=svc.get('ports',[])
        if any(p.get('host_ip')!='127.0.0.1' or p.get('protocol','tcp')!='tcp' for p in ports):raise SystemExit('Unexpected exposed port; stop.')
        if {(str(p.get('published')),str(p.get('target'))) for p in ports}!=expected[name]:raise SystemExit('Unexpected port mapping; stop.')

def up():
    require_lab()
    if not (LAB/'prepared.json').exists(): raise SystemExit('Run make prepare first.')
    verify_local_docker()
    run(['docker','info'],stdout=subprocess.DEVNULL)
    if int(open('/proc/sys/vm/max_map_count').read())<262144: raise SystemExit('On the lab VM run sudo sysctl -w vm.max_map_count=262144 first.')
    verify_bindings()
    certs=STACK/'config/wazuh_indexer_ssl_certs'
    if not (certs/'root-ca.pem').is_file():
        run(['docker','compose','--project-name',PROJECT,'--project-directory',STACK,'-f',STACK/'generate-indexer-certs.yml','run','--rm','generator'])
    compose('config','--quiet')
    compose('up','-d')
    wait_manager()
    manager('mkdir','-p',FIM)
    manager('touch',LOG)
    manager('chmod','0640',LOG)
    manager('chown','root:wazuh',LOG)
    compose('cp',ROOT/'wazuh/rules/portfolio_lab.xml',MANAGER+':/var/ossec/etc/rules/portfolio_lab.xml')
    manager('chmod','0644','/var/ossec/etc/rules/portfolio_lab.xml')
    manager('/var/ossec/bin/wazuh-analysisd','-t')
    compose('restart',MANAGER)
    wait_manager()
    print('Manager ready. Allow dashboard/indexer initialization; open https://localhost:8443.')
    print('Run make rule-test, make replay, then make indexer-check REPORT=...')

def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=['up','status','logs','down']);a=p.parse_args()
    if a.action=='up': up()
    elif a.action=='status': compose('ps'); wait_manager(30)
    elif a.action=='logs': compose('logs','--tail','100')
    else: require_lab(); verify_local_docker(); compose('down') # persistent volumes retained
if __name__=='__main__': main()
