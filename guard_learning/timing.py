import json,random,statistics,time
from pathlib import Path
import learning as l
import argparse
p=argparse.ArgumentParser();p.add_argument('--run',default='run-final');a=p.parse_args()
root=Path(a.run);r=json.loads((root/'result.json').read_text(encoding='utf-8'))
blobs=[(p.name,l.read_exact(p)) for p in sorted((root/'heldout').glob('*.csv'))]
modes=[('before',l.LEGACY),('after',r['promotion']['version']['rules'])]
rng=random.Random(59);raw=[]
for _ in range(5):
    rng.shuffle(blobs)
    for name,b in blobs:
        order=modes.copy();rng.shuffle(order)
        for label,rules in order:
            t=time.perf_counter()
            try:status,h=l.classify(l.parse(b),rules)
            except (ValueError,UnicodeError):status='unknown'
            raw.append((name,label,(time.perf_counter()-t)*1000,status))
def stats(label):
    a=sorted(x[2] for x in raw if x[1]==label)
    return {'n':len(a),'total_ms':sum(a),'p50_ms':statistics.median(a),'p95_ms':a[int(.95*(len(a)-1))]}
out={'before':stats('before'),'after':stats('after'),'raw':raw}
(root/'cpu-timing.json').write_text(json.dumps(out,indent=2),encoding='utf-8')
print(json.dumps({k:v for k,v in out.items() if k!='raw'},indent=2))
