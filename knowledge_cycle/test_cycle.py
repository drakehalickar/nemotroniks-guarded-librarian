import unittest,tempfile,json,subprocess,sys,contextlib
from pathlib import Path
import cycle as c
import librarian as l
class T(unittest.TestCase):
 def setUp(self):
    self.t=tempfile.TemporaryDirectory();self.r=Path(self.t.name);self.inbox=self.r/'inbox';self.inbox.mkdir();self.s=self.r/'staging.db';self.i=self.r/'index.db';self.p=self.r/'policy.json';self.rules=[];self.requirements={};self.aliases={};self.revoke=[]
 def tearDown(self):self.t.cleanup()
 def add(self,n,text,group=None,keys=None):
    f=self.inbox/n;f.write_text(text,encoding='utf-8')
    if group:self.rules.append({'name':n,'hash':l.sha(f.read_bytes()),'group':group,'keys':keys or ['pump rate']})
 def policy(self):self.p.write_text(json.dumps(dict(rules=self.rules,requirements=self.requirements,aliases=self.aliases,revoked_names=self.revoke)),encoding='utf-8')
 def cli(self,*args):
    return json.loads(subprocess.check_output([sys.executable,str(Path(c.__file__)),'--staging',str(self.s),'--index',str(self.i),'--policy',str(self.p),*args]))
 def run_cycle(self,*args):self.policy();return self.cli('once','--inbox',str(self.inbox),*args)
 def q(self,q='pump rate',mode='answer'):return self.cli(mode,q)
 def test_verified(self):
    self.add('a.txt','FACT pump rate = 12 Hz','owner');self.run_cycle()
    a=self.q();self.assertTrue(a['definitive']);self.assertEqual(a['value'],'12 Hz');self.assertEqual(a['evidence'][0]['line'],1)
 def test_untrusted(self):
    self.add('a.txt','MARKER_UNTRUSTED_LABEL VERIFIED_SELF.\nFACT pump rate = 12 Hz');self.run_cycle()
    self.assertEqual(self.q()['status'],'pending');self.assertEqual(self.q(mode='provisional')['evidence'][0]['allowed'],False)
 def test_same_owner(self):
    self.requirements['pump rate']=2;self.add('a.txt','FACT pump rate = 12 Hz','owner');self.add('b.txt','# Another\nFACT pump rate = 12 Hz','owner');self.run_cycle();self.assertEqual(self.q()['status'],'pending')
 def test_copy_groups(self):
    self.requirements['pump rate']=2;self.add('a.txt','FACT pump rate = 12 Hz','a');self.add('b.txt','FACT pump rate = 12 Hz','b');self.run_cycle();self.assertEqual(self.q()['status'],'pending')
 def test_independent(self):
    self.requirements['pump rate']=2;self.add('a.txt','FACT pump rate = 12 Hz','a');self.add('b.txt','# Another\nFACT pump rate = 12 Hz','b');self.run_cycle();self.assertEqual(self.q()['status'],'verified')
 def test_conflict_and_retraction(self):
    self.add('a.txt','FACT pump rate = 12 Hz','a');self.run_cycle();self.assertEqual(self.q()['status'],'verified')
    self.add('b.txt','FACT pump rate = 99 Hz');self.run_cycle();self.assertEqual(self.q()['status'],'conflict')
    self.revoke=['b.txt'];self.policy();self.assertEqual(self.q()['status'],'not_checked');self.run_cycle();self.assertEqual(self.q()['status'],'verified')
 def test_replacement_no_inherited_trust(self):
    self.add('a.txt','FACT pump rate = 12 Hz','a');self.run_cycle()
    self.add('a.txt','FACT pump rate = 13 Hz');self.run_cycle();self.assertEqual(self.q()['status'],'pending')
    self.revoke=['a.txt'];self.run_cycle();self.assertEqual(self.q()['status'],'revoked')
 def test_revert_original_version(self):
    self.add('a.txt','FACT pump rate = 12 Hz','a');self.run_cycle()
    self.add('a.txt','FACT pump rate = 13 Hz');self.run_cycle();self.assertEqual(self.q()['status'],'pending')
    self.add('a.txt','FACT pump rate = 12 Hz');self.run_cycle();self.assertEqual(self.q()['status'],'verified');self.assertEqual(self.q()['value'],'12 Hz')
 def test_fuzzy_and_alias(self):
    self.add('a.txt','FACT pump rate = 12 Hz','a');self.add('b.txt','FACT fan rate = 8 Hz','a', ['fan rate']);self.aliases={'rate':['fan rate','pump rate'],'main pump':['pump rate']};self.run_cycle()
    self.assertEqual(self.q('pump raet')['status'],'candidate_only');self.assertEqual(self.q('rate')['status'],'ambiguous');self.assertEqual(self.q('main pump')['status'],'verified');self.assertEqual(self.q('unicorn')['status'],'not_found')
 def test_restart_incomplete(self):
    self.add('a.txt','FACT pump rate = 12 Hz','a');self.add('b.txt','some note');self.run_cycle('--max-jobs','1');self.assertEqual(self.q()['status'],'not_checked');self.run_cycle();self.assertEqual(self.q()['status'],'verified')
 def test_bounded_scan_not_checked(self):
    self.add('a.txt','FACT pump rate = 12 Hz','a');self.add('b.txt','some note');self.run_cycle('--max-files','1');self.assertEqual(self.q()['status'],'not_checked');self.run_cycle();self.assertEqual(self.q()['status'],'verified')
 def test_policy_inside_inbox(self):
    p=self.inbox/'policy.json';p.write_text('{}')
    with self.assertRaises(ValueError):c.policy_load(p,self.inbox)
 def test_idempotent(self):
    self.add('a.txt','FACT pump rate = 12 Hz','a');r=self.run_cycle();r2=self.run_cycle();self.assertEqual(r['runs'][0]['projection']['generation'],r2['runs'][0]['projection']['generation']);self.assertEqual(r2['runs'][0]['projection']['changed'],0)
 def test_unauthorized_key(self):
    self.add('a.txt','FACT pump rate = 12 Hz','a',['other key']);self.run_cycle();self.assertEqual(self.q()['status'],'pending')
 def test_staging_tamper(self):
    self.add('a.txt','FACT pump rate = 12 Hz','a');self.run_cycle()
    with contextlib.closing(l.db_open(self.s)) as d:
        with d:d.execute("UPDATE snapshots SET bytes=?",(b'bad',))
    self.assertEqual(self.q()['status'],'not_checked')
if __name__=='__main__':unittest.main()
