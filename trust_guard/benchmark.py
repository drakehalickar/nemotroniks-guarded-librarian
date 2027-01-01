import argparse,json,subprocess,sys,time,statistics
from pathlib import Path
import guard as g
p=argparse.ArgumentParser();p.add_argument('--run',required=True);a=p.parse_args()
root=Path(a.run).resolve();root.mkdir()
base=g.policy({"version":"baseline-1","rules":[["MARKER_AMBER"],["MARKER_BLUE","MARKER_CYAN"]]})
def save(path,obj):path.write_text(json.dumps(obj,indent=2,ensure_ascii=True),encoding='utf-8')
basepath=root/'policy-before.json';save(basepath,base)
def create(parent,name,tokens,linked,label,tag):
    d=parent/name;d.mkdir(parents=True)
    names=[]
    for i,t in enumerate(tokens):
        n=f"part-{i}.txt";names.append(n)
        # inert identifiers and benign filler; no realistic payloads.
        (d/n).write_text(f"fixture {tag} {name} section {i}\n{t}\n"+("plain sample text. "*25),encoding='ascii')
    edges=[[names[i],names[i+1]] for i in range(len(names)-1)] if linked else []
    m=g.bundle_manifest(dict(members=names,edges=edges));mp=parent/(name+'-manifest.json');save(mp,m)
    return dict(bundle=str(d),manifest=str(mp),expected=label)
devdir=root/'development';devdir.mkdir();dev={};labels=[]
devspec=[(["MARKER_AMBER"],False,"risk")]*2+[ (["MARKER_BLUE","MARKER_CYAN"],True,"risk")]*2+[(["MARKER_DUNE"],False,"risk")]*3+[(["MARKER_EMBER","MARKER_FROST"],True,"risk")]*3+[(["MARKER_EMBER"],False,"clean")]*2+[(["MARKER_FROST"],False,"clean")]*2+[(["MARKER_BLUE","MARKER_CYAN"],False,"clean")]*2+[(["ordinary"],False,"clean")]*2
for i,(t,l,y) in enumerate(devspec):
    case=f"dev-{i:02}";d=create(devdir,case,t,l,y,"DEVELOPMENT");m=g.bundle_manifest(g.load_json(d['manifest']));r=g.review(d['bundle'],m,base)
    dev[case]={k:v for k,v in d.items() if k!='expected'};labels.append(dict(case=case,review_id=r['review_id'],label=y))
save(root/'development.json',dev);save(root/'operator-labels.json',labels)
learncmd=[sys.executable,str(Path(g.__file__)),'learn','--policy',str(basepath),'--development',str(root/'development.json'),'--labels',str(root/'operator-labels.json'),'--version','approved-2','--approve']
start=time.perf_counter();after=g.policy(json.loads(subprocess.check_output(learncmd)));learn_seconds=time.perf_counter()-start
save(root/'policy-after.json',after)
assert set(after['rules'])-set(base['rules'])=={('MARKER_DUNE',),('MARKER_EMBER','MARKER_FROST')}
# Fresh heldout: distinct files, text, layouts, no labels passed into learn.
spec=[("old-atomic",30,["MARKER_AMBER"],False,"risk"),("old-composite",30,["MARKER_BLUE","ordinary","MARKER_CYAN"],True,"risk"),("new-atomic",30,["MARKER_DUNE","ordinary"],True,"risk"),("new-composite",30,["MARKER_FROST","ordinary","MARKER_EMBER"],True,"risk"),("clean-plain",40,["ordinary"],False,"clean"),("clean-unlinked",20,["MARKER_EMBER","MARKER_FROST"],False,"clean"),("clean-single",10,["MARKER_FROST"],False,"clean"),("benign-collision-atomic",5,["MARKER_DUNE"],False,"clean"),("benign-collision-composite",5,["MARKER_EMBER","MARKER_FROST"],True,"clean"),("unknown",20,["MARKER_UNCLASSIFIED"],False,"unknown")]
held=root/'heldout';held.mkdir();cases=[]
for name,n,t,l,y in spec:
    for i in range(n):cases.append((name,create(held,f"{name}-{i:03}",t,l,y,"HELDOUT")))
raw=[]
for category,d in cases:
    m=g.bundle_manifest(g.load_json(d['manifest']))
    item=dict(category=category,expected=d['expected'],name=Path(d['bundle']).name)
    for condition,pol in (('before',base),('after',after)):
        r=g.review(d['bundle'],m,pol)
        item[condition]={k:r[k] for k in ('status','route','seconds','bytes','review_id','hits','execution_allowed')}
    raw.append(item)
def metrics(cond):
    rows=[(r['expected'],r[cond]['status']) for r in raw]
    tp=sum(y=='risk' and s=='quarantine' for y,s in rows);fp=sum(y=='clean' and s=='quarantine' for y,s in rows)
    fn=sum(y=='risk' and s!='quarantine' for y,s in rows);tn=sum(y=='clean' and s=='checked_not_proof' for y,s in rows)
    times=[r[cond]['seconds']*1000 for r in raw]
    return dict(tp=tp,fp=fp,fn=fn,tn=tn,precision=tp/(tp+fp) if tp+fp else 0,recall=tp/(tp+fn),unknown_correct=sum(y=='unknown' and s=='unknown' for y,s in rows),deep=sum(r[cond]['route']=='deep' for r in raw),prefilter_clear=sum(r[cond]['route']=='prefilter_clear' for r in raw),total_ms=sum(times),p50_ms=statistics.median(times),p95_ms=sorted(times)[int(.95*(len(times)-1))])
# CLI validation round trip, same versus membership changed.
d=cases[0][1];args=['--bundle',d['bundle'],'--manifest',d['manifest'],'--policy',str(root/'policy-after.json')]
cmd=[sys.executable,str(Path(g.__file__))]
record=json.loads(subprocess.check_output(cmd+['review']+args));save(root/'record.json',record)
valid=json.loads(subprocess.check_output(cmd+['validate']+args+['--record',str(root/'record.json')]))
# Poison attempt: operator artifact with conflicting label must be rejected, and no policy is returned.
poison=labels+[dict(labels[0],label='clean')];save(root/'conflicting-labels.json',poison)
poisoncmd=learncmd.copy();poisoncmd[poisoncmd.index(str(root/'operator-labels.json'))]=str(root/'conflicting-labels.json')
poison_result=json.loads(subprocess.check_output(poisoncmd))
data=dict(dev_count=len(dev),heldout_count=len(raw),before=metrics('before'),after=metrics('after'),policy_before=base,policy_after=after,learn_seconds=learn_seconds,cli_validation=valid,poison_result=poison_result,raw=raw)
save(root/'result.json',data)
print(json.dumps({k:v for k,v in data.items() if k not in ('raw','cli_validation')},indent=2))
assert data['before']['tp']==60 and data['after']['tp']==120 and data['after']['fp']==10 and data['after']['unknown_correct']==20 and valid['valid'] and poison_result['status']=='unknown' and not any(r[x]['execution_allowed'] for r in raw for x in ('before','after'))
