import contextlib, hashlib, json,sqlite3,subprocess,sys,tempfile,unittest,shutil
from pathlib import Path
import guard,resolution,guarded_cycle as g,authority,secrets
class R(unittest.TestCase):
 def setUp(self):
    self.t=tempfile.TemporaryDirectory();self.root=Path(self.t.name);self.bundle=self.root/'bundle';self.bundle.mkdir();self.ws=self.root/'work';self.scope='scope-a'
    self.mp=self.root/'manifest.json';self.gp=self.root/'guard.json';self.op=self.root/'operator.json'
    self.ap=self.root/'authority.json';self.seq=0;self.auths={}
    self.save(self.ap,{'epoch':1,'keys':{'operator-key':{'secret_hex':secrets.token_hex(32),'scopes':['scope-a','scope-b'],'revoked':False}}})
    self.gpol=guard.policy({'version':'P1','rules':[]});self.save(self.gp,self.gpol)
    self.put('a.txt','FACT valve rate = 10 Hz');self.put('b.txt','FACT valve rate = 20 Hz')
 def tearDown(self):self.t.cleanup()
 def save(self,p,x):p.write_text(json.dumps(x),encoding='utf-8')
 def put(self,n,t):(self.bundle/n).write_text(t,encoding='utf-8')
 def setup_policy(self,names,records=(),head=None,revoked_names=(),revoked_ids=(),explicit_scope=None):
    m=guard.bundle_manifest({'members':names,'edges':[]});self.save(self.mp,m);r=guard.review(self.bundle,m,self.gpol)
    refs=[]
    for n in names:
        raw=(self.bundle/n).read_bytes();val=raw.decode().split('=',1)[1].strip()
        refs.append({'name':n,'hash':guard.digest(raw),'line':1,'value':val})
    knowledge={'rules':[dict(name=e['name'],hash=e['hash'],group=e['name'],keys=['valve rate']) for e in refs],'resolutions':list(records),'resolution_heads':{'valve rate':head['id']} if head else {},'revoked_names':list(revoked_names),'revoked_resolution_ids':list(revoked_ids)}
    obj=dict(scope=explicit_scope or self.scope,review_id=r['review_id'],knowledge=knowledge,sources={})
    self.sign_policy(obj)
    return r,refs
 def sign_policy(self,obj):
    obj={k:v for k,v in obj.items() if k!='authorization'};self.seq+=1;a=authority.load(self.ap)
    for r in obj['knowledge'].get('resolutions',[]):
        if r['id'] not in self.auths:self.auths[r['id']]=authority.sign(a,'resolution-v1','operator-key',r['scope'],self.seq,r)
    obj['knowledge']['resolution_auth']={r['id']:self.auths[r['id']] for r in obj['knowledge'].get('resolutions',[])}
    obj['authorization']=authority.sign(a,'scope-policy-v1','operator-key',obj['scope'],self.seq,obj)
    self.save(self.op,obj)
 def record(self,r,refs,value='10 Hz',parent=None):
    return resolution.make_record(self.scope,r['review_id'],guard.ident(r['context']['policy']),'valve rate',value,refs,parent['id'] if parent else None)
 def cli(self,*args):
    cmd=[sys.executable,str(Path(g.__file__)),'--workspace',str(self.ws),'--scope',self.scope,'--bundle',str(self.bundle),'--manifest',str(self.mp),'--guard-policy',str(self.gp),'--operator-policy',str(self.op),'--authority',str(self.ap)]
    return json.loads(subprocess.check_output(cmd+list(args)))
 def refresh_answer(self):
    self.cli('refresh');return self.cli('answer','valve rate')
 def base(self):
    r,e=self.setup_policy(['a.txt','b.txt'])
    self.assertEqual(self.refresh_answer()['status'],'conflict')
    r1=self.record(r,e);self.setup_policy(['a.txt','b.txt'],[r1],r1)
    ans=self.refresh_answer();self.assertEqual(ans['status'],'resolved');self.assertEqual(ans['value'],'10 Hz');self.assertEqual(len(ans['conflicting_evidence']),1);self.assertFalse(ans['execution_allowed'])
    return r1
 def test_resolution_exact_and_replay(self):
    r1=self.base()
    self.put('b.txt','FACT valve rate = 30 Hz')
    # New operator context but old head record: key and selected value unchanged, refs differ.
    self.setup_policy(['a.txt','b.txt'],[r1],r1)
    self.assertFalse(self.cli('answer','valve rate')['definitive'])
    ans=self.refresh_answer();self.assertEqual(ans['status'],'not_checked');self.assertFalse(ans['definitive'])
 def test_supersession_ancestor_revoked(self):
    r1=self.base();self.put('c.txt','FACT valve rate = 30 Hz')
    r,e=self.setup_policy(['a.txt','b.txt','c.txt']);r2=self.record(r,e,'30 Hz',r1)
    self.setup_policy(['a.txt','b.txt','c.txt'],[r1,r2],r2)
    a=self.refresh_answer();self.assertEqual(a['status'],'resolved');self.assertEqual(a['value'],'30 Hz');self.assertEqual(a['resolution']['chain'],[r2['id'],r1['id']])
    self.setup_policy(['a.txt','b.txt','c.txt'],[r1,r2],r2,revoked_names=['a.txt'])
    a=self.refresh_answer();self.assertEqual(a['status'],'not_checked');self.assertFalse(a['definitive'])
 def test_new_exact_head_still_fails_on_revoked_ancestor(self):
    r1=self.base();self.put('c.txt','FACT valve rate = 30 Hz')
    r,e=self.setup_policy(['a.txt','b.txt','c.txt']);r2=self.record(r,e,'30 Hz',r1)
    self.setup_policy(['a.txt','b.txt','c.txt'],[r1,r2],r2)
    self.assertEqual(self.refresh_answer()['status'],'resolved')
    # R3 exactly matches current active evidence B+C, but R1 used revoked A.
    r,e=self.setup_policy(['a.txt','b.txt','c.txt'],revoked_names=['a.txt'])
    r3=self.record(r,[x for x in e if x['name']!='a.txt'],'30 Hz',r2)
    self.setup_policy(['a.txt','b.txt','c.txt'],[r1,r2,r3],r3,revoked_names=['a.txt'])
    out=self.refresh_answer();self.assertEqual(out['status'],'not_checked');self.assertFalse(out['definitive'])
 def test_only_bundle_membership_changes(self):
    r1=self.base();self.put('note.txt','ordinary non-claim data')
    m=guard.bundle_manifest({'members':['a.txt','b.txt','note.txt'],'edges':[]});self.save(self.mp,m)
    r=guard.review(self.bundle,m,self.gpol);o=json.loads(self.op.read_text());o['review_id']=r['review_id'];self.sign_policy(o)
    self.assertEqual(self.refresh_answer()['status'],'not_checked')
 def test_superseded_head_never_revives(self):
    r1=self.base();r,e=self.setup_policy(['a.txt','b.txt'])
    r2=self.record(r,e,'20 Hz',r1);self.setup_policy(['a.txt','b.txt'],[r1,r2],r2)
    self.assertEqual(self.refresh_answer()['value'],'20 Hz')
    # Older operator artifact reloaded; ledger retains R2.
    self.setup_policy(['a.txt','b.txt'],[r1],r1)
    self.assertEqual(self.refresh_answer()['status'],'not_checked')
 def test_revoked_resolution_stays_revoked(self):
    r1=self.base();self.setup_policy(['a.txt','b.txt'],[r1],r1,revoked_ids=[r1['id']])
    self.assertEqual(self.refresh_answer()['status'],'not_checked')
    self.setup_policy(['a.txt','b.txt'],[r1],r1)
    self.assertEqual(self.refresh_answer()['status'],'not_checked')
 def test_revoked_parent_id_blocks_child(self):
    r1=self.base();r,e=self.setup_policy(['a.txt','b.txt']);r2=self.record(r,e,'20 Hz',r1)
    self.setup_policy(['a.txt','b.txt'],[r1,r2],r2);self.assertEqual(self.refresh_answer()['status'],'resolved')
    self.setup_policy(['a.txt','b.txt'],[r1,r2],r2,revoked_ids=[r1['id']])
    self.assertEqual(self.refresh_answer()['status'],'not_checked')
 def test_guard_policy_version_and_membership(self):
    r1=self.base();self.gpol=guard.policy({'version':'P2','rules':[]});self.save(self.gp,self.gpol)
    self.setup_policy(['a.txt','b.txt'],[r1],r1)
    self.assertEqual(self.refresh_answer()['status'],'not_checked')
    self.put('c.txt','FACT valve rate = 30 Hz')
    self.setup_policy(['a.txt','b.txt','c.txt'],[r1],r1)
    self.assertEqual(self.refresh_answer()['status'],'not_checked')
 def test_no_fallthrough_single_remaining(self):
    r1=self.base();self.setup_policy(['a.txt','b.txt'],[r1],r1,revoked_names=['b.txt'])
    self.assertEqual(self.refresh_answer()['status'],'not_checked')
 def test_missing_ancestor(self):
    r,e=self.setup_policy(['a.txt','b.txt']);r2=resolution.make_record(self.scope,r['review_id'],guard.ident(r['context']['policy']),'valve rate','20 Hz',e,'a'*64)
    self.setup_policy(['a.txt','b.txt'],[r2],r2)
    self.assertEqual(self.refresh_answer()['status'],'not_checked')
 def test_chosen_approval_removed(self):
    r1=self.base();self.setup_policy(['a.txt','b.txt'],[r1],r1)
    o=json.loads(self.op.read_text());o['knowledge']['rules']=[x for x in o['knowledge']['rules'] if x['name']!='a.txt'];self.sign_policy(o)
    self.assertEqual(self.refresh_answer()['status'],'not_checked')
 def test_tampered_record(self):
    r1=self.base();r1['value']='20 Hz' # no recalculation of record ID
    self.setup_policy(['a.txt','b.txt'],[r1],r1)
    self.assertEqual(self.refresh_answer()['status'],'not_checked')
 def test_cross_scope_resolution_refused(self):
    r1=self.base();self.scope='scope-b'
    self.setup_policy(['a.txt','b.txt'],[r1],r1)
    self.assertEqual(self.refresh_answer()['status'],'not_checked')
 def test_guard_policy_hash_same_version(self):
    r1=self.base();self.gpol=guard.policy({'version':'P1','rules':[['MARKER_GREEN']]});self.save(self.gp,self.gpol)
    self.setup_policy(['a.txt','b.txt'],[r1],r1)
    self.assertEqual(self.refresh_answer()['status'],'not_checked')
 def test_operator_envelope_tamper(self):
    self.base();o=json.loads(self.op.read_text());o['knowledge']['rules'][0]['group']='changed';self.save(self.op,o)
    self.assertFalse(self.cli('answer','valve rate')['definitive'])
    self.assertEqual(self.cli('refresh')['status'],'not_checked')
 def test_record_mac_tamper_even_signed_policy(self):
    r1=self.base();self.auths[r1['id']]['mac']='0'*64
    self.setup_policy(['a.txt','b.txt'],[r1],r1)
    self.assertEqual(self.refresh_answer()['status'],'not_checked')
 def test_revoked_key_and_policy_change(self):
    self.base()
    k=json.loads(self.ap.read_text());k['epoch']=2;k['keys']['operator-key']['revoked']=True;self.save(self.ap,k)
    self.assertEqual(self.cli('answer','valve rate')['status'],'not_checked')
    self.assertEqual(self.cli('refresh')['status'],'not_checked')
 def test_sequence_replay_and_db_rollback(self):
    r1=self.base();old=self.op.read_bytes();archive=self.root/'old-db';archive.mkdir()
    scope_db=self.ws/self.scope
    for n in ('guard.db','staging.db','index.db'):shutil.copyfile(scope_db/n,archive/n)
    r,e=self.setup_policy(['a.txt','b.txt']);r2=self.record(r,e,'20 Hz',r1);self.setup_policy(['a.txt','b.txt'],[r1,r2],r2);self.assertEqual(self.refresh_answer()['value'],'20 Hz')
    self.op.write_bytes(old)
    self.assertEqual(self.cli('answer','valve rate')['status'],'not_checked')
    self.assertEqual(self.cli('refresh')['status'],'not_checked')
    # Even rollback of all three local DBs is caught by independent anchor.
    for n in ('guard.db','staging.db','index.db'):shutil.copyfile(archive/n,scope_db/n)
    self.assertEqual(self.cli('answer','valve rate')['status'],'not_checked')
    self.assertEqual(self.cli('refresh')['status'],'not_checked')
 def test_same_sequence_different_signed_policy(self):
    self.base();o=json.loads(self.op.read_text());oldseq=o.pop('authorization')['sequence'];o['knowledge']['aliases']={'v':['valve rate']}
    a=authority.load(self.ap);o['authorization']=authority.sign(a,'scope-policy-v1','operator-key',self.scope,oldseq,o);self.save(self.op,o)
    self.assertEqual(self.cli('refresh')['status'],'not_checked')
 def test_ledger_mac_tamper_at_read(self):
    self.base()
    with contextlib.closing(sqlite3.connect(self.ws/self.scope/'guard.db')) as c:
        with c:c.execute("UPDATE resolution_auth SET envelope='{}'")
    self.assertEqual(self.cli('answer','valve rate')['status'],'not_checked')
 def test_ledger_deleted_record_at_read(self):
    self.base()
    with contextlib.closing(sqlite3.connect(self.ws/self.scope/'guard.db')) as c:
        with c:c.execute("DELETE FROM resolution_auth");c.execute("DELETE FROM resolution_ledger")
    self.assertEqual(self.cli('answer','valve rate')['status'],'not_checked')
 def test_anchor_tamper_and_missing(self):
    self.base();p=self.ap.parent/('anchor-'+self.scope+'.json');a=json.loads(p.read_text());a['payload']['sequence']=1;self.save(p,a)
    self.assertEqual(self.cli('answer','valve rate')['status'],'not_checked')
    p.unlink();self.assertEqual(self.cli('refresh')['status'],'not_checked')
 def test_authenticated_scope_is_not_downgradable(self):
    self.base();o=json.loads(self.op.read_text());o.pop('authorization');o['knowledge']={'rules':o['knowledge']['rules']};self.save(self.op,o)
    cmd=[sys.executable,str(Path(g.__file__)),'--workspace',str(self.ws),'--scope',self.scope,'--bundle',str(self.bundle),'--manifest',str(self.mp),'--guard-policy',str(self.gp),'--operator-policy',str(self.op),'refresh']
    self.assertEqual(json.loads(subprocess.check_output(cmd))['status'],'not_checked')
 def test_binding_prevents_unsigned_pre_enrollment_db_rollback(self):
    # Simulate archive DBs from a time when the scope had no authority yet:
    # erase test archive DBs, but keep the independent binding/anchor files.
    self.base();scope=self.ws/self.scope
    for name in ('guard.db','staging.db','index.db'):(scope/name).unlink()
    o=json.loads(self.op.read_text());o.pop('authorization');o['knowledge']={'rules':o['knowledge']['rules']};self.save(self.op,o)
    cmd=[sys.executable,str(Path(g.__file__)),'--workspace',str(self.ws),'--scope',self.scope,'--bundle',str(self.bundle),'--manifest',str(self.mp),'--guard-policy',str(self.gp),'--operator-policy',str(self.op),'refresh']
    self.assertEqual(json.loads(subprocess.check_output(cmd))['status'],'not_checked')
 def test_parent_sequence_must_increase(self):
    r1=self.base();r,e=self.setup_policy(['a.txt','b.txt']);r2=self.record(r,e,'20 Hz',r1)
    self.auths[r2['id']]=authority.sign(authority.load(self.ap),'resolution-v1','operator-key',self.scope,self.auths[r1['id']]['sequence'],r2)
    self.setup_policy(['a.txt','b.txt'],[r1,r2],r2)
    self.assertEqual(self.refresh_answer()['status'],'not_checked')
 def test_wrong_scope_key_even_valid_hmac(self):
    self.base();keys=json.loads(self.ap.read_text());keys['keys']['other-key']={'secret_hex':secrets.token_hex(32),'scopes':['scope-b'],'revoked':False};self.save(self.ap,keys)
    a=authority.load(self.ap);raw=json.loads(self.op.read_text());raw.pop('authorization')
    body={'key_id':'other-key','scope':self.scope,'sequence':self.seq+1,'authority_digest':a['digest'],'epoch':a['epoch'],'payload_digest':authority.digest(raw)}
    raw['authorization']=dict(body,mac=authority.mac(a['keys']['other-key']['secret'],'scope-policy-v1',body));self.save(self.op,raw)
    self.assertEqual(self.cli('refresh')['status'],'not_checked')
if __name__=='__main__':unittest.main()
