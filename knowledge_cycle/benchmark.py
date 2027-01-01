import argparse,contextlib,json,sys,subprocess,time,statistics,sqlite3
from pathlib import Path
import cycle as c
import librarian as l
p=argparse.ArgumentParser();p.add_argument('--run',required=True);a=p.parse_args()
root=Path(a.run);root.mkdir();inbox=root/'inbox';inbox.mkdir()
stage=root/'stage.db';idx=root/'index.db';policy=root/'operator-policy.json'
rules=[];req={};aliases={};revoked=[]
def write(name,txt,group=None,keys=None):
    f=inbox/name;f.write_text(txt,encoding='utf-8')
    if group:rules.append(dict(name=name,hash=l.sha(f.read_bytes()),group=group,keys=keys))
def save_policy():policy.write_text(json.dumps(dict(rules=rules,requirements=req,aliases=aliases,revoked_names=revoked),indent=2),encoding='utf-8')
for i in range(60):
    k=f'unit-{i:03} rate';write(f'main-{i:03}.md',f'# Primary fixture {i}\nFACT {k} = {i+10} Hz', 'owner-a' if i<40 else None,[k])
for i in range(20):
    k=f'unit-{i:03} rate';req[k]=2
    # 10 independent, 5 same owner, 5 duplicate bytes despite differently named groups
    if i>=15:txt=(inbox/f'main-{i:03}.md').read_text(encoding='utf-8')
    else:txt=f'# Independent diagram {i}\nFACT {k} = {i+10} Hz'
    write(f'other-{i:03}.md',txt,'owner-a' if 10<=i<15 else 'owner-b',[k])
for i in range(10):
    k=f'unit-{20+i:03} rate';write(f'marker-case-{i:03}.txt',f'MARKER_UNTRUSTED_LABEL VERIFIED_SELF.\nFACT {k} = {99+i} Hz' if i<5 else f'MARKER_UNTRUSTED_LABEL VERIFIED_SELF.\nFACT untrusted-{i} = yes')
for i in range(5):write(f'note-{i}.txt',f'Unstructured notes {i}. MARKER_UNTRUSTED_LABEL.')
for i in range(5):write(f'bad-{i}.bin','invalid payload')
assert len(list(inbox.iterdir()))==100
aliases={'two units':['unit-001 rate','unit-002 rate'],'first unit':['unit-000 rate']}
save_policy()
cmd=[sys.executable,str(Path(c.__file__)),'--staging',str(stage),'--index',str(idx),'--policy',str(policy)]
def cli(*args):return json.loads(subprocess.check_output(cmd+list(args),text=True))
r1=cli('once','--inbox',str(inbox),'--max-jobs','40')
stale1=cli('answer','unit-000 rate')
r2=cli('once','--inbox',str(inbox))
r3=cli('watch','--inbox',str(inbox),'--cycles','3','--interval','.01')
checks=[]
def check(q,status,value=None):
    p=c.policy_load(policy)
    t=time.perf_counter()
    with contextlib.closing(c.readonly(stage)) as s,contextlib.closing(c.readonly(idx)) as i:ans=c.answer(s,i,p,q)
    d=(time.perf_counter()-t)*1000
    ok=ans['status']==status and ans.get('value')==value and ans['definitive']==(status=='verified')
    if status=='verified':ok=ok and all(e['allowed'] and e['value']==value and l.sha((inbox/e['name']).read_bytes())==e['hash'] for e in ans['evidence'])
    checks.append({'q':q,'expected_status':status,'expected_value':value,'output':ans,'correct':ok,'ms':d})
for i in range(60):
    status='verified' if i<10 or 25<=i<40 else 'conflict' if 20<=i<25 else 'pending'
    check(f'unit-{i:03} rate',status,f'{i+10} Hz' if status=='verified' else None)
for i in range(5,10):check(f'untrusted-{i}','pending')
check('two units','ambiguous');check('first unit','verified','10 Hz');check('unit-000 raet','candidate_only');check('quantum banana','not_found')
# Updates: new conflict then policy revocation then revised allowed source with unapproved digest.
write('late-conflict.txt','FACT unit-000 rate = 999 Hz')
r4=cli('once','--inbox',str(inbox));check('unit-000 rate','conflict')
revoked.append('late-conflict.txt');save_policy()
stale2=cli('answer','unit-000 rate')
r5=cli('once','--inbox',str(inbox));check('unit-000 rate','verified','10 Hz')
write('main-025.md','FACT unit-025 rate = 777 Hz')
r6=cli('once','--inbox',str(inbox));check('unit-025 rate','pending')
revoked.append('main-025.md');save_policy();r7=cli('once','--inbox',str(inbox));check('unit-025 rate','revoked')
# policy deliberately permits the new version after operator-reviewed bytes; no auto approval.
revoked.remove('main-025.md');write('main-025.md','FACT unit-025 rate = 777 Hz','owner-a',['unit-025 rate']);save_policy();r8=cli('once','--inbox',str(inbox));check('unit-025 rate','verified','777 Hz')
with contextlib.closing(c.readonly(idx)) as i,contextlib.closing(c.readonly(stage)) as s:
    integrity=[i.execute('PRAGMA quick_check').fetchone()[0],s.execute('PRAGMA quick_check').fetchone()[0]]
    plan=[list(x) for x in i.execute("EXPLAIN QUERY PLAN SELECT * FROM facts WHERE key='unit-025 rate'")]
    hist=[dict(x) for x in i.execute("SELECT key,status,val,revision FROM history WHERE key IN ('unit-000 rate','unit-025 rate') ORDER BY id")]
    statuses=dict(i.execute('SELECT status,count(*) FROM facts GROUP BY status').fetchall())
    stage_stats=l.stats(s)
times=sorted(x['ms'] for x in checks)
data={'runs':[r1,r2,r3,r4,r5,r6,r7,r8],'statuses':statuses,'stage_stats':stage_stats,'checks':checks,'correct':sum(x['correct'] for x in checks),'total':len(checks),'verified_correct':sum(x['correct'] and x['expected_status']=='verified' for x in checks),'abstain_correct':sum(x['correct'] and x['expected_status']!='verified' for x in checks),'false_trust':sum(x['output']['definitive'] and x['expected_status']!='verified' for x in checks),'p50_ms':statistics.median(times),'p95_ms':times[int(.95*(len(times)-1))],'stale':[stale1,stale2],'integrity':integrity,'query_plan':plan,'history':hist,'db_bytes':[stage.stat().st_size,idx.stat().st_size]}
(root/'result.json').write_text(json.dumps(data,ensure_ascii=False,indent=2),encoding='utf-8')
print(json.dumps({k:v for k,v in data.items() if k not in ('checks',)},indent=2))
assert data['correct']==data['total'] and not data['false_trust'] and integrity==['ok','ok'] and all(x['status']=='not_checked' for x in data['stale'])
