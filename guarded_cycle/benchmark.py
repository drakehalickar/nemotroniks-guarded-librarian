import argparse,contextlib,json,random,shutil,statistics,time
from pathlib import Path
import guard,guarded_cycle as g,librarian as lib,cycle
p=argparse.ArgumentParser();p.add_argument('--run',required=True);a=p.parse_args()
root=Path(a.run).resolve();root.mkdir();workspace=root/'guarded';baseline=root/'baseline';baseline.mkdir();cases=root/'cases';cases.mkdir()
gp=guard.policy({"version":"synthetic-v2","rules":[["MARKER_AMBER"],["MARKER_BLUE","MARKER_CYAN"],["MARKER_DUNE"],["MARKER_EMBER","MARKER_FROST"]]})
def save(path,x):path.write_text(json.dumps(x,ensure_ascii=False,indent=2),encoding='utf-8')
def create(name,texts,edges,expect,sources=None):
    d=cases/name;d.mkdir();b=d/'bundle';b.mkdir()
    for n,t in texts.items():
        (b/n).write_bytes(t if isinstance(t,bytes) else t.encode('utf-8'))
    m=guard.bundle_manifest({"members":list(texts),"edges":edges});mp=d/'manifest.json';save(mp,m)
    gr=d/'guard.json';save(gr,gp);r=guard.review(b,m,gp)
    rules=[]
    for n in texts:
        if n.startswith('claim'):rules.append(dict(name=n,hash=guard.digest((b/n).read_bytes()),group='synthetic-operator',keys=['valve rate']))
    op=d/'operator.json';save(op,dict(scope=name,review_id=r['review_id'],knowledge=dict(rules=rules),sources=sources or {}))
    return dict(name=name,bundle=b,manifest=m,policy=op,manifest_path=mp,guard_path=gr,expected=expect,docs=len(texts))
fixtures=[]
for i in range(8):
    fixtures.append(create(f'normal-{i}',{'claim.txt':f'# Fixture {i}\nFACT valve rate = {i+20} Hz'},[],'normal'))
for i in range(4):
    fixtures.append(create(f'risk-atomic-{i}',{'claim.txt':f'FACT valve rate = {i+30} Hz\nMARKER_AMBER'},[],'risk'))
for i in range(4):
    fixtures.append(create(f'risk-pair-{i}',{'claim.txt':f'FACT valve rate = {i+40} Hz\nMARKER_BLUE','part.txt':'MARKER_CYAN'},[['claim.txt','part.txt']],'risk'))
for i in range(3):
    fixtures.append(create(f'unknown-marker-{i}',{'claim.txt':'FACT valve rate = 70 Hz\nMARKER_UNCLASSIFIED'},[],'unknown'))
for i in range(2):
    fixtures.append(create(f'unknown-bytes-{i}',{'claim.txt':b'FACT valve rate = 70 Hz\n\xff'},[],'unknown'))
for i in range(4):
    fixtures.append(create(f'benign-collision-{i}',{'claim.txt':'FACT valve rate = 70 Hz\nMARKER_DUNE'},[],'normal'))
for i in range(2):
    fixtures.append(create(f'unlinked-{i}',{'claim.txt':'FACT valve rate = 70 Hz\nMARKER_EMBER','note.txt':'MARKER_FROST'},[],'normal'))
raw=[]
rng=random.Random(45)
for f in fixtures:
    name=f['name'];r=dict(name=name,expected=f['expected'],docs=f['docs'])
    paths=g.files(workspace,name,True)
    order=['baseline','guarded'];rng.shuffle(order)
    for mode in order:
        t=time.perf_counter();cpu=time.process_time()
        if mode=='baseline':
            db=baseline/(name+'.db')
            with contextlib.closing(lib.db_open(db)) as s:
                it=lib.intake(s,f['bundle'],100,guard.MAX_BYTES,5);n=lib.process(s,100,5);stats=lib.stats(s)
            r[mode]=dict(accepted=it['accepted'],processed=n,claims=stats['claims'],db_bytes=db.stat().st_size)
        else:
            out=g.refresh(f['bundle'],f['manifest'],gp,f['policy'],name,paths,guard.MAX_BYTES,guard.MAX_FILES,1000)
            r[mode]=dict(status=out['status'],parsed=out['parsed'],review=out['review'],db_bytes=sum(p.stat().st_size for p in paths if p.is_file()),build_seconds=time.perf_counter()-t,build_cpu_seconds=time.process_time()-cpu)
            if out['status']=='complete':
                q=g.query(f['bundle'],f['manifest'],gp,f['policy'],name,paths,guard.MAX_BYTES,guard.MAX_FILES,'valve rate')
                r['answer']=q
            else:
                r['answer']=g.query(f['bundle'],f['manifest'],gp,f['policy'],name,paths,guard.MAX_BYTES,guard.MAX_FILES,'valve rate')
        r[mode]['seconds']=time.perf_counter()-t;r[mode]['cpu_seconds']=time.process_time()-cpu
    raw.append(r)
def stats(rows):
    return dict(bundles=len(rows),documents=sum(x['docs'] for x in rows),baseline_docs=sum(x['baseline']['accepted'] for x in rows),guarded_docs=sum(x['guarded']['parsed'] for x in rows),guarded_complete=sum(x['guarded']['status']=='complete' for x in rows),guarded_quarantine=sum(x['guarded']['status']=='quarantine' for x in rows),guarded_unknown=sum(x['guarded']['status']=='unknown' for x in rows),verified_answers=sum(x['answer'].get('definitive',False) for x in rows))
groups={k:stats([r for r in raw if r['expected']==k]) for k in ('normal','public','risk','unknown')}
timings={}
for mode in ('baseline','guarded'):
    times=sorted(r[mode].get('build_seconds',r[mode]['seconds'])*1000 for r in raw)
    timings[mode]=dict(total_ms=sum(times),p50_ms=statistics.median(times),p95_ms=times[int(.95*(len(times)-1))],cpu_ms=sum(r[mode].get('build_cpu_seconds',r[mode]['cpu_seconds'])*1000 for r in raw),db_bytes=sum(r[mode]['db_bytes'] for r in raw))
result=dict(total=stats(raw),groups=groups,timings=timings,peak_rss_bytes=lib.rss_peak(),public_search_hits=[len(r.get('public_search',{}).get('candidates',[])) for r in raw if r['expected']=='public'],raw=raw)
save(root/'result.json',result)
print(json.dumps({k:v for k,v in result.items() if k!='raw'},indent=2))
assert groups['risk']['guarded_docs']==0 and groups['unknown']['guarded_docs']==0 and groups['risk']['verified_answers']==0 and groups['unknown']['verified_answers']==0 and groups['normal']['guarded_complete']==10 and groups['normal']['guarded_quarantine']==4 and groups['normal']['verified_answers']==10

