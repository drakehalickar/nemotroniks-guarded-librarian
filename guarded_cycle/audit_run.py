import json,hashlib,sqlite3
from pathlib import Path
from contextlib import closing
import argparse
p=argparse.ArgumentParser();p.add_argument('--run',default='run-final');a=p.parse_args()
root=Path(a.run);r=json.loads((root/'result.json').read_text(encoding='utf-8'))
checks=[];integrity=[]
for item in r['raw']:
    name=item['name'];kind=item['expected'];q=item['answer'];d=root/'cases'/name/'bundle'
    expected=None
    if item['guarded']['status']=='complete' and kind=='normal':
        raw=(d/'claim.txt').read_bytes()
        expected=next(x.split('=',1)[1].strip() for x in raw.decode().splitlines() if x.startswith('FACT valve rate ='))
    correct=q.get('value')==expected and q.get('definitive')==(expected is not None)
    if expected:
        correct=correct and all(e['hash']==hashlib.sha256((d/e['name']).read_bytes()).hexdigest() and (d/e['name']).read_text().splitlines()[e['line']-1]==e['text'] for e in q['evidence'])
    checks.append(dict(name=name,correct=correct,expected=expected,observed=q.get('value'),status=q['status']))
    for db in (root/'guarded'/name).glob('*.db'):
        with closing(sqlite3.connect(db.resolve().as_uri()+'?mode=ro',uri=True)) as c:integrity.append(c.execute('PRAGMA quick_check').fetchone()[0]=='ok')
result={'correct':sum(x['correct'] for x in checks),'total':len(checks),'quick_check_ok':sum(integrity),'quick_check_total':len(integrity),'checks':checks}
(root/'audit.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
print(json.dumps({k:v for k,v in result.items() if k!='checks'},indent=2))
assert result['correct']==result['total'] and all(integrity)
