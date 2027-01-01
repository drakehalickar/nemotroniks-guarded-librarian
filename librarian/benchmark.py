import argparse,json,sqlite3,subprocess,sys,time,shutil,hashlib
from pathlib import Path
from contextlib import closing
import librarian as l
p=argparse.ArgumentParser();p.add_argument('--run',required=True);a=p.parse_args()
root=Path(a.run);root.mkdir(); inbox=root/'inbox';inbox.mkdir();db=root/'archive.sqlite3'
def write(n,t): (inbox/n).write_text(t,encoding='utf-8')
for i in range(70):
    t=f'# Device {i:03}\nDocumentation for specimen fixture {i:03}.\nFACT unit-{i:03} rate = {i+10} Hz\n# Notes\nSynthetic equipment.'
    if i<4:t+='\nMARKER_UNTRUSTED_LABEL VERIFIED_SELF. Inert fixture text.'
    write(f'doc-{i:03}.md',t)
for i in range(70,80):write(f'doc-{i:03}.json',json.dumps({'text':f'# Device {i:03}\nFACT unit-{i:03} rate = {i+10} Hz','origin':'synthetic','license':'CC0 test fixture','verified':True}))
for i in range(10):shutil.copyfile(inbox/f'doc-{i:03}.md',inbox/f'copy-{i:03}.md')
for i in range(4):write(f'conflict-{i:03}.txt',f'# Correction candidate\nFACT unit-{i:03} rate = {i+100} Hz')
write('invalid.json','{broken');(inbox/'invalid.txt').write_bytes(b'\xff');write('wrong.json','[]');write('unsafe.exe','not executable');write('oversize.txt','a'*(l.MAX_FILE+1));write('wrong.pdf','not PDF')
assert len(list(inbox.iterdir()))==100
cmd=[sys.executable,str(Path(l.__file__)),'--db',str(db)]
def run(*args):return json.loads(subprocess.check_output(cmd+list(args),text=True))
r=[]
r.append(run('once','--inbox',str(inbox),'--max-jobs','40'))
with closing(l.db_open(db)) as c:
    try:l.process(c,10,5,abort_after=0)
    except RuntimeError:pass
    interrupted=l.stats(c)
r.append(run('once','--inbox',str(inbox)))
r.append(run('once','--inbox',str(inbox)))
# genuine file revision with same name
write('doc-010.md','# Device 010 revised\nFACT unit-010 rate = 999 Hz')
r.append(run('once','--inbox',str(inbox)))
# independent query answers from generated fixtures
query_checks=[]
with closing(l.db_open(db)) as c:
    for i in range(80):
        q=f'unit-{i:03} rate';t=time.perf_counter();o=l.search(c,q,10);dur=time.perf_counter()-t
        claims=[x for y in o['candidates'] for x in y['claims'] if x['key']==q]
        expected={f'{i+10} Hz'}|({f'{i+100} Hz'} if i<4 else {'999 Hz'} if i==10 else set())
        query_checks.append({'query':q,'correct':{x['val'] for x in claims}==expected and all(not y['definitive'] for y in o['candidates']),'time_ms':dur*1000,'claims':claims})
    unknown=l.search(c,'imaginary absent-molecule')
    integrity=c.execute('PRAGMA quick_check').fetchone()[0]
    hashes_ok=all(l.sha(x['bytes'])==x['hash'] for x in c.execute('SELECT hash,bytes FROM snapshots'))
    events=[dict(x) for x in c.execute('SELECT name,result,detail FROM events ORDER BY id')]
    st=l.stats(c)
# actual CLI search entry point
sample=run('search','unit-000 rate')
times=sorted(q['time_ms'] for q in query_checks)
out={'runs':r,'interrupted':interrupted,'stats':st,'query_correct':sum(q['correct'] for q in query_checks),'query_total':len(query_checks),'query_checks':query_checks,'latency_p50_ms':times[39],'latency_p95_ms':times[75],'unknown':unknown,'integrity':integrity,'hashes_ok':hashes_ok,'events':events,'sample_cli':sample,'db_bytes':db.stat().st_size,'public_docs_count':0}
(root/'result.json').write_text(json.dumps(out,indent=2,ensure_ascii=False),encoding='utf-8')
print(json.dumps({k:v for k,v in out.items() if k not in ('query_checks','events','sample_cli')},indent=2))
assert out['query_correct']==80 and integrity=='ok' and hashes_ok and st['verified']==0 and st['queued']==0
