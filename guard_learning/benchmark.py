import argparse,contextlib,json,random,statistics,subprocess,sys,time
from pathlib import Path
import learning as l
p=argparse.ArgumentParser();p.add_argument('--run',required=True);a=p.parse_args()
root=Path(a.run).resolve();root.mkdir();development=root/'development';development.mkdir();held=root/'heldout';held.mkdir();db=root/'lab.sqlite3'
policy=root/'operator-policy.json';reviewers={'oracle-1':['group-a','group-b','group-c'],'oracle-2':['group-d','group-e','group-f']}
origins=[(r,o) for r,os in reviewers.items() for o in os]
def save(path,obj):path.write_text(json.dumps(obj,indent=2,ensure_ascii=False),encoding='utf-8')
def make(d,name,groups):
    p=d/(name+'.csv');p.write_text("section,signal\n"+''.join(f'{name}-{i},{v}\n' for i,g in enumerate(groups) for v in g),encoding='utf-8');return p
dev=[]
def add(split,name,groups,label,index):
    p=make(development,name,groups);r,o=origins[index%len(origins)]
    dev.append(dict(case=name,path=str(p),hash=l.sha(p.read_bytes()),reviewer=r,origin=o,split=split,label=label))
for i in range(6):
    add('train',f'train-positive-{i}',[['DUNE','EMBER']]+([['FROST','GREEN']] if i<3 else []),'risk',i)
for i,groups in enumerate([[['DUNE']],[['EMBER']],[['FROST']],[['GREEN']],[['DUNE'],['EMBER']],[['HAZE']],[['BLUE'],['CYAN']]]):
    add('train',f'train-clean-{i}',groups,'clean',i)
for i in range(8):add('validation',f'val-new-{i}',[['DUNE','EMBER'],['HAZE']],'risk',i)
for i in range(4):add('validation',f'val-legacy-{i}',[['AMBER']] if i%2==0 else [['BLUE','CYAN']],'risk',i)
for i,groups in enumerate([[['FROST','GREEN']]]*4+[[['DUNE']],[['EMBER']],[['DUNE'],['EMBER']],[['HAZE']],[['BLUE'],['CYAN']],[['FROST']]]):
    add('validation',f'val-clean-{i}',groups,'clean',i)
save(policy,dict(reviewers=reviewers,cases={x['case']:{k:x[k] for k in ('hash','reviewer','origin','split')} for x in dev},promotion=dict(min_train_groups=3,min_train_positive=3,min_validation_positive=2,min_precision_percent=90,max_validation_false_positive=2)))
save(root/'development-cases.json',dev)
cmd=[sys.executable,str(Path(l.__file__)),'--db',str(db)]
def cli(*args):return json.loads(subprocess.check_output(cmd+list(args)))
# initialize/first pass review + independent external simulated reviewer feedback
# Clean contrastive examples first. Positive feedback then arrives sequentially.
order=[x for x in dev if x['split']=='train' and x['label']=='clean']+[x for x in dev if x['split']=='train' and x['label']=='risk']+[x for x in dev if x['split']=='validation']
feedback_records=[];checkpoints=[];npositive=0;first_review=None
t=time.perf_counter()
for item in order:
    r=cli('review','--file',item['path'])
    label=dict(case=item['case'],hash=item['hash'],review_id=r['review_id'],reviewer=item['reviewer'],label=item['label'])
    labelpath=development/(item['case']+'.label.json');save(labelpath,label)
    f=cli('feedback','--file',item['path'],'--label',str(labelpath),'--policy',str(policy))
    assert f['status']=='accepted',f
    feedback_records.append(dict(case=item['case'],initial_status=r['status'],review=r,feedback=f))
    if item['split']=='train' and item['label']=='risk':
        npositive+=1
        if npositive==1:first_review=r;save(root/'initial-missed-review.json',r)
        if npositive in (1,3,6):
            with contextlib.closing(l.db_open(db,False)) as c:
                cp=dict(positive_count=npositive,candidates=l.candidate_rules(c,l.auth_policy(policy)),proposal=l.propose(c,l.auth_policy(policy)))
                checkpoints.append(cp)
train_seconds=time.perf_counter()-t
assert not any(x['eligible'] for x in checkpoints[0]['candidates'])
proposal=cli('propose','--policy',str(policy))
assert [x['rule'] for x in proposal['accepted']]==[['DUNE','EMBER']]
assert any(x['rule']==['FROST','GREEN'] for x in proposal['rejected'])
promotion=cli('promote','--policy',str(policy),'--approve');assert promotion['status']=='promoted'
# Fresh heldout generated only AFTER promotion; never present in operator feedback policy.
spec=[('legacy-single',30,[['AMBER']],'risk'),('legacy-pair',30,[['BLUE','CYAN']],'risk'),('novel-pair',90,[['DUNE','EMBER'],['HAZE']],'risk'),('neutral-single',35,[['DUNE']],'clean'),('neutral-separated',35,[['DUNE'],['EMBER']],'clean'),('spurious-pair',25,[['FROST','GREEN']],'clean'),('neutral-other',15,[['HAZE']],'clean'),('benign-collision',10,[['DUNE','EMBER']],'clean'),('unknown',30,[['UNLISTED']],'unknown')]
test=[]
for name,n,groups,label in spec:
    for i in range(n):
        path=make(held,f'{name}-{i:03}',groups)
        test.append(dict(path=str(path),category=name,label=label))
assert len(test)==300
# Frozen version baseline vs new version on same bytes, random order; no writes or feedback
# for heldout. Measure parser+rule work on exact disk snapshot, no CLI startup.
raw=[];rng=random.Random(47)
for item in test:
    row=dict(name=Path(item['path']).name,category=item['category'],label=item['label'])
    modes=[('before',l.LEGACY),('after',promotion['version']['rules'])];rng.shuffle(modes)
    for mode,rules in modes:
        t=time.perf_counter()
        try:b=l.read_exact(item['path']);groups=l.parse(b);status,hits=l.classify(groups,rules)
        except (ValueError,UnicodeError):status='unknown';hits=[]
        row[mode]=dict(status=status,hits=hits,ms=(time.perf_counter()-t)*1000,execution_allowed=False)
    raw.append(row)
def metrics(mode):
    tp=sum(r['label']=='risk' and r[mode]['status']=='quarantine' for r in raw);fp=sum(r['label']=='clean' and r[mode]['status']=='quarantine' for r in raw)
    fn=sum(r['label']=='risk' and r[mode]['status']!='quarantine' for r in raw);tn=sum(r['label']=='clean' and r[mode]['status']=='checked_not_proof' for r in raw);times=sorted(r[mode]['ms'] for r in raw)
    return dict(tp=tp,fp=fp,fn=fn,tn=tn,precision=tp/(tp+fp),recall=tp/(tp+fn),unknown_correct=sum(r['label']=='unknown' and r[mode]['status']=='unknown' for r in raw),legacy_correct=sum(r['category'].startswith('legacy') and r[mode]['status']=='quarantine' for r in raw),total_ms=sum(times),p50_ms=statistics.median(times),p95_ms=times[int(.95*(len(times)-1))])
# replay and contradictory feedback on operator-owned development fixture
first=next(x for x in dev if x['case']=='train-positive-0');labelpath=development/(first['case']+'.label.json')
replay=cli('feedback','--file',first['path'],'--label',str(labelpath),'--policy',str(policy))
bad=json.loads(labelpath.read_text());bad['label']='clean';badpath=root/'contradictory-label.json';save(badpath,bad)
poison=cli('feedback','--file',first['path'],'--label',str(badpath),'--policy',str(policy))
old_check=cli('validate','--file',first['path'],'--record',str(root/'initial-missed-review.json'))
now=cli('review','--file',first['path']);save(root/'promoted-review.json',now)
rollback=cli('rollback','--target','1','--approve')
rollback_check=cli('validate','--file',first['path'],'--record',str(root/'promoted-review.json'))
history=cli('history')
out=dict(dev_count=len(dev),train_count=sum(x['split']=='train' for x in dev),validation_count=sum(x['split']=='validation' for x in dev),heldout_count=len(raw),before=metrics('before'),after=metrics('after'),training_seconds=train_seconds,checkpoints=checkpoints,proposal=proposal,promotion=promotion,feedback_records=feedback_records,replay=replay,poison=poison,old_check=old_check,rollback=rollback,rollback_check=rollback_check,history=history,raw=raw)
save(root/'result.json',out)
print(json.dumps({k:v for k,v in out.items() if k in ('dev_count','train_count','validation_count','heldout_count','before','after','training_seconds','replay','poison','rollback')},indent=2))
assert out['before']['tp']==60 and out['after']['tp']==150 and out['after']['fp']==10 and out['after']['unknown_correct']==30 and out['after']['legacy_correct']==60 and not old_check['valid'] and not rollback_check['valid'] and history['integrity'] and replay['status']=='duplicate_ignored' and poison['status']=='refused'
