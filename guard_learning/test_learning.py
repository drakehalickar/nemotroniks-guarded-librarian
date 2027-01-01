import contextlib,json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
import learning as l
class T(unittest.TestCase):
 def setUp(self):
    self.t=tempfile.TemporaryDirectory();self.root=Path(self.t.name);self.db=self.root/'lab.db';self.c=l.db_open(self.db);self.cases={};self.reviewers={'r1':['a','b','c','d'],'r2':['e','f','g','h']};self.pol=self.root/'policy.json'
 def tearDown(self):self.c.close();self.t.cleanup()
 def file(self,name,groups):
    p=self.root/(name+'.csv');p.write_text('section,signal\n'+''.join(f'{name}-{i},{v}\n' for i,g in enumerate(groups) for v in g),encoding='utf-8');return p
 def policy(self):
    obj=dict(reviewers=self.reviewers,cases=self.cases,promotion=dict(min_train_groups=3,min_train_positive=3,min_validation_positive=2,min_precision_percent=90,max_validation_false_positive=2))
    self.pol.write_text(json.dumps(obj),encoding='utf-8');return l.auth_policy(self.pol)
 def record(self,n,groups,label,origin='a',split='train',reviewer='r1'):
    p=self.file(n,groups);r=l.review(self.c,p);l.persist_review(self.c,r)
    self.cases[n]=dict(hash=r['hash'],reviewer=reviewer,origin=origin,split=split)
    art=dict(case=n,hash=r['hash'],review_id=r['review_id'],reviewer=reviewer,label=label)
    return p,art,r
 def send(self,*args,**kwargs):
    p,a,r=self.record(*args,**kwargs);return l.feedback(self.c,p,a,self.policy()),p,a,r
 def test_novel_miss_and_one_candidate(self):
    _,p,a,r=self.send('one',[['DUNE','EMBER']],'risk')
    self.assertEqual(r['status'],'checked_not_proof');c=l.candidate_rules(self.c,self.policy())
    self.assertTrue(c);self.assertFalse(any(x['eligible'] for x in c));self.assertFalse(r['execution_allowed'])
 def test_legacy_and_unknown(self):
    self.assertEqual(l.review(self.c,self.file('legacy',[['AMBER']]))['status'],'quarantine')
    self.assertEqual(l.review(self.c,self.file('unknown',[['OTHER']]))['status'],'unknown')
    self.assertEqual(l.review(self.c,self.file('separate',[['BLUE'],['CYAN']]))['status'],'checked_not_proof')
 def test_forged_infile_and_label(self):
    p=self.root/'fake.csv';p.write_text('section,signal,label\na,DUNE,risk')
    self.assertEqual(l.review(self.c,p)['status'],'unknown')
    _,p,a,r=self.send('one',[['DUNE','EMBER']],'risk')
    with self.assertRaises(ValueError):l.feedback(self.c,p,dict(a,reviewer='fake'),self.policy())
    with self.assertRaises(ValueError):l.feedback(self.c,p,dict(a,review_id='fake'),self.policy())
    with self.assertRaises(ValueError):l.feedback(self.c,p,dict(a,label='clean'),self.policy())
 def test_replay_and_same_group(self):
    _,p,a,r=self.send('one',[['DUNE','EMBER']],'risk')
    self.assertEqual(l.feedback(self.c,p,a,self.policy())['status'],'duplicate_ignored')
    for n in ('two','three'):self.send(n,[['DUNE','EMBER']],'risk')
    self.assertFalse(any(x['eligible'] for x in l.candidate_rules(self.c,self.policy())))
 def test_copy_and_cross_split(self):
    _,p,a,r=self.send('one',[['DUNE','EMBER']],'risk')
    q=self.root/'copy.csv';q.write_bytes(p.read_bytes())
    self.cases['copy']=dict(self.cases['one'],origin='b');art=dict(a,case='copy')
    self.assertEqual(l.feedback(self.c,q,art,self.policy())['status'],'duplicate_ignored')
    self.cases['copy']['split']='validation'
    with self.assertRaises(ValueError):self.policy()
 def test_heldout_not_allowed(self):
    p,a,r=self.record('h',[['DUNE','EMBER']],'risk',split='heldout')
    with self.assertRaises(ValueError):l.feedback(self.c,p,a,self.policy())
 def test_promotion_validation_rollback(self):
    for n,o in [('one','a'),('two','b'),('three','c')]:self.send(n,[['DUNE','EMBER']],'risk',o)
    for i,x in enumerate(('DUNE','EMBER')):self.send('negative'+str(i),[[x]],'clean','a')
    self.assertEqual(l.promote(self.c,self.policy(),True)['status'],'no_promotion')
    for n,o in [('v1','a'),('v2','b')]:self.send(n,[['DUNE','EMBER']],'risk',o,'validation')
    self.send('vc',[['DUNE'],['EMBER']],'clean','a','validation')
    r=l.review(self.c,self.file('fresh',[['DUNE','EMBER']]))
    with self.assertRaises(ValueError):l.promote(self.c,self.policy(),False)
    q=l.promote(self.c,self.policy(),True);self.assertEqual(q['status'],'promoted')
    self.assertEqual(l.review(self.c,self.root/'fresh.csv')['status'],'quarantine')
    self.assertFalse(l.validate(self.c,self.root/'fresh.csv',r)['valid'])
    before=l.review(self.c,self.root/'fresh.csv');l.rollback(self.c,1,True)
    self.assertEqual(l.review(self.c,self.root/'fresh.csv')['status'],'checked_not_proof')
    self.assertFalse(l.validate(self.c,self.root/'fresh.csv',before)['valid']);self.assertTrue(l.verify_history(self.c))
 def test_changed_bytes_same_timestamp(self):
    p=self.file('one',[['DUNE','EMBER']]);r=l.review(self.c,p);s=p.stat()
    p.write_bytes(p.read_bytes().replace(b'DUNE',b'HAZE'));os.utime(p,ns=(s.st_atime_ns,s.st_mtime_ns))
    self.assertFalse(l.validate(self.c,p,r)['valid'])
 def test_history_corrupt(self):
    with self.c:self.c.execute("UPDATE versions SET rules='[]' WHERE id=1")
    self.assertFalse(l.verify_history(self.c));self.assertEqual(l.review(self.c,self.file('one',[['AMBER']]))['status'],'unknown')
 def test_cli(self):
    p=self.file('one',[['DUNE','EMBER']]);cmd=[sys.executable,str(Path(l.__file__)),'--db',str(self.db)]
    r=json.loads(subprocess.check_output(cmd+['review','--file',str(p)]));rec=self.root/'review.json';rec.write_text(json.dumps(r))
    q=json.loads(subprocess.check_output(cmd+['validate','--file',str(p),'--record',str(rec)]));self.assertTrue(q['valid'])
    self.assertFalse(q['execution_allowed'])
if __name__=='__main__':unittest.main()
