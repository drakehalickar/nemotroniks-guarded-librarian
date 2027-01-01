import argparse,json,random,statistics,time
from pathlib import Path
import guard as g
p=argparse.ArgumentParser();p.add_argument('--run',required=True);a=p.parse_args()
root=Path(a.run);before=g.policy(g.load_json(root/'policy-before.json'));after=g.policy(g.load_json(root/'policy-after.json'))
inputs=[]
for mp in sorted((root/'heldout').glob('*-manifest.json')):
    d=mp.parent/mp.name.removesuffix('-manifest.json')
    m=g.bundle_manifest(g.load_json(mp));s,_=g.snapshot(d,m);inputs.append((d,m,s))
rng=random.Random(71)
def summarize(xs):return dict(n=len(xs),sum_ms=sum(xs),p50_ms=statistics.median(xs),p95_ms=sorted(xs)[int(.95*(len(xs)-1))])
raw=[]
for d,m,s in inputs:
    operations=[('before',before),('after',after)]
    rng.shuffle(operations)
    for name,pol in operations:
        r=g.review(d,m,pol);raw.append((d.name,name,r['seconds']*1000,r['status']))
cpu=[]
for repeat in range(5):
    shuffled=inputs.copy();rng.shuffle(shuffled)
    for d,m,s in shuffled:
        modes=[False,True];rng.shuffle(modes)
        rr=[]
        for forced in modes:
            start=time.perf_counter();r=g.review_snapshot(m,after,s,force_deep=forced)
            cpu.append((d.name,forced,(time.perf_counter()-start)*1000,r['status']));rr.append(r)
        assert rr[0]['status']==rr[1]['status'] and rr[0]['hits']==rr[1]['hits']
out={'warm_disk':{k:summarize([v[2] for v in raw if v[1]==k]) for k in ('before','after')},'cpu_only':{str(k):summarize([v[2] for v in cpu if v[1]==k]) for k in (False,True)},'raw_warm':raw,'raw_cpu':cpu}
(root/'timing.json').write_text(json.dumps(out,indent=2),encoding='utf-8');print(json.dumps({k:v for k,v in out.items() if not k.startswith('raw')},indent=2))
