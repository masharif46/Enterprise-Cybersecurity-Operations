from pathlib import Path
import json,re,subprocess,xml.etree.ElementTree as ET
import yaml
from common import ROOT

def validate():
    counts={'yaml':0,'json':0,'xml_svg':0,'python':0,'shell':0}
    for p in ROOT.rglob('*'):
        if not p.is_file() or any(part in ('.git','.lab','.venv','__pycache__','raw') for part in p.relative_to(ROOT).parts): continue
        if p.suffix in ('.yml','.yaml') or p.name.endswith('.yml.example'):
            yaml.safe_load(p.read_text());counts['yaml']+=1
        elif p.suffix=='.json':json.loads(p.read_text());counts['json']+=1
        elif p.suffix in ('.xml','.svg'):ET.parse(p);counts['xml_svg']+=1
        elif p.suffix=='.py':compile(p.read_text(),str(p),'exec');counts['python']+=1
        elif p.suffix=='.sh':subprocess.run(['bash','-n',str(p)],check=True);counts['shell']+=1
    rules=ET.parse(ROOT/'wazuh/rules/portfolio_lab.xml').getroot()
    ids=[int(x.attrib['id']) for x in rules.findall('rule')]
    assert len(ids)==len(set(ids)) and all(100000<=i<=120000 for i in ids)
    cases=json.loads((ROOT/'detection/test-events/cases.json').read_text());assert {c['expected_rule'] for c in cases}==set(ids)
    for case in cases:
        rule=next(r for r in rules.findall('rule') if int(r.attrib['id'])==case['expected_rule'])
        assert int(rule.attrib['level'])==case['level']
        if case['level']:
            assert re.fullmatch(rule.find('field').text,case['event_type'])
            assert rule.findtext('if_sid')=='100100'
    print('Static checks:',json.dumps(counts,sort_keys=True))
if __name__=='__main__':validate()
