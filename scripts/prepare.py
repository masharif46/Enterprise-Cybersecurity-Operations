"""Download the pinned upstream stack and prepare a private, loopback-only lab."""
import json, os, re, secrets, sys, xml.etree.ElementTree as ET
from pathlib import Path
import yaml
from common import ROOT, LAB, STACK, VERSION, LOG, FIM, run, require_lab


def password():
    return 'Aa1.' + secrets.token_hex(20)


def write_private(path, data):
    path.write_text(data, encoding='utf-8')
    path.chmod(0o600)


def patch_compose(doc, creds):
    services = doc['services']
    expected = {'wazuh.manager':'wazuh/wazuh-manager:', 'wazuh.indexer':'wazuh/wazuh-indexer:', 'wazuh.dashboard':'wazuh/wazuh-dashboard:'}
    if set(services) != set(expected):
        raise ValueError('Unexpected upstream service layout')
    required = {'wazuh.manager': {'INDEXER_PASSWORD','API_PASSWORD'}, 'wazuh.dashboard': {'INDEXER_PASSWORD','API_PASSWORD','DASHBOARD_PASSWORD'}, 'wazuh.indexer':set()}
    replacements = {'INDEXER_PASSWORD':creds['admin'], 'DASHBOARD_PASSWORD':creds['kibanaserver'], 'API_PASSWORD':creds['api']}
    for name, svc in services.items():
        if svc.get('image') != expected[name]+VERSION:
            raise ValueError('Unexpected upstream image: '+name)
        # Replace ALL published ports rather than merge lists in an override.
        svc.pop('ports', None)
        if name == 'wazuh.manager': svc['ports'] = ['127.0.0.1:1514:1514/tcp','127.0.0.1:1515:1515/tcp']
        if name == 'wazuh.dashboard': svc['ports'] = ['127.0.0.1:8443:5601/tcp']
        if svc.get('network_mode') == 'host' or svc.get('privileged'):
            raise ValueError('Unexpected privileged or host-network service')
        env = svc.get('environment', {})
        if isinstance(env, list): env = dict(item.split('=',1) for item in env)
        if not required[name].issubset(env): raise ValueError('Unexpected upstream environment: '+name)
        for k,v in replacements.items():
            if k in env: env[k]=v
        svc['environment']=env
    return doc


def patch_manager(text):
    text = re.sub(r'<active-response>.*?</active-response>', '', text, flags=re.S)
    snippet = f'\n  <active-response><disabled>yes</disabled></active-response>\n  <localfile><log_format>json</log_format><location>{LOG}</location></localfile>\n'
    if text.count('</ossec_config>') < 1 or text.count('</syscheck>') < 1: raise ValueError('Unexpected manager config')
    text = text.replace('</syscheck>', f'  <directories realtime="yes">{FIM}</directories>\n  </syscheck>', 1)
    text = text.replace('</ossec_config>', snippet+'</ossec_config>', 1)
    ET.fromstring('<root>'+re.sub(r'<\?xml[^?]*\?>','',text)+'</root>')
    return text


def main():
    require_lab()
    import bcrypt
    if (LAB/'prepared.json').exists():
        print('Lab already prepared. Do not regenerate passwords over existing volumes.'); return
    if LAB.exists(): raise SystemExit('Incomplete .lab directory. Inspect it before removing; do not overwrite existing state.')
    # Parent is private; upstream non-root service users need readable bind-mounted configs.
    os.umask(0o022)
    LAB.mkdir(mode=0o700)
    run(['git','clone','--depth','1','--branch','v'+VERSION,'https://github.com/wazuh/wazuh-docker.git', LAB/'upstream'])
    commit=run(['git','-C',LAB/'upstream','rev-parse','HEAD'],capture_output=True,text=True).stdout.strip()
    cp=STACK/'docker-compose.yml'
    doc=yaml.safe_load(cp.read_text())
    users_path=STACK/'config/wazuh_indexer/internal_users.yml'
    users=yaml.safe_load(users_path.read_text())
    creds={'api':password()}
    for name, record in users.items():
        if isinstance(record,dict) and 'hash' in record:
            creds[name]=password()
            record['hash']=bcrypt.hashpw(creds[name].encode(),bcrypt.gensalt(rounds=12,prefix=b'2a')).decode()
    if not {'admin','kibanaserver'} <= creds.keys(): raise ValueError('Expected indexer users missing')
    patch_compose(doc,creds)
    dashboard_path=STACK/'config/wazuh_dashboard/wazuh.yml'
    dashboard=yaml.safe_load(dashboard_path.read_text())
    changed=0
    for host in dashboard['hosts']:
        for conf in host.values():
            if isinstance(conf,dict) and conf.get('username')=='wazuh-wui':
                conf['password']=creds['api']; changed+=1
    if not changed: raise ValueError('No Wazuh API dashboard account found')
    # The upstream manager config is mounted into /wazuh-config-mount/etc/ossec.conf.
    paths=[]
    for mount in doc['services']['wazuh.manager']['volumes']:
        if isinstance(mount,str) and ':/wazuh-config-mount/etc/ossec.conf' in mount:
            paths.append((STACK/mount.split(':',1)[0]).resolve())
    if len(paths)!=1 or STACK.resolve() not in paths[0].parents: raise ValueError('Unexpected manager configuration mount')
    manager_config=patch_manager(paths[0].read_text())
    write_private(cp,yaml.safe_dump(doc,sort_keys=False))
    write_private(users_path,yaml.safe_dump(users,sort_keys=False))
    write_private(dashboard_path,yaml.safe_dump(dashboard,sort_keys=False))
    write_private(paths[0],manager_config)
    write_private(LAB/'credentials.json',json.dumps(creds,indent=2)+'\n')
    # Docker service users must read bind-mounted configs. Parent .lab remains 0700.
    for p in (users_path,dashboard_path,paths[0]): p.chmod(0o644)
    write_private(LAB/'prepared.json',json.dumps({'version':VERSION,'upstream_commit':commit},indent=2)+'\n')
    print('Prepared private lab configuration. Dashboard login: admin; password in .lab/credentials.json (never publish).')

if __name__=='__main__': main()
