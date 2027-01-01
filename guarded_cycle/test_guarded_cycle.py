import contextlib,json,os,sqlite3,subprocess,sys,tempfile,unittest
from pathlib import Path
import guarded_cycle as g
import guard
import cycle
class T(unittest.TestCase):
 def setUp(self):
    self.t=tempfile.TemporaryDirectory();self.root=Path(self.t.name);self.bundle=self.root/'inbox';self.bundle.mkdir();self.ws=self.root/'workspace';self.scope='alpha'
    self.mp=self.root/'manifest.json';self.gp=self.root/'guard.json';self.op=self.root/'operator.json'
    self.pol=guard.policy({"version":"p1","rules":[["MARKER_AMBER"],["MARKER_BLUE","MARKER_CYAN"]]})
    self.save(self.gp,self.pol)
 def tearDown(self):self.t.cleanup()
 def save(self,p,o):p.write_text(json.dumps(o),encoding='utf-8')
 def add(self,n,t): (self.bundle/n).write_text(t,encoding='utf-8')
 def setup_policy(self,names,edges=(),allow=(),scope=None):
    m=guard.bundle_manifest(dict(members=names,edges=list(edges)));self.save(self.mp,m)
    r=guard.review(self.bundle,m,self.pol)
    rules=[dict(name=n,hash=guard.digest((self.bundle/n).read_bytes()),group='owner',keys=['valve rate']) for n in allow]
    self.save(self.op,dict(scope=scope or self.scope,review_id=r['review_id'],knowledge=dict(rules=rules),sources={}))
    return m,r
 def args(self):return ["--workspace",str(self.ws),"--scope",self.scope,"--bundle",str(self.bundle),"--manifest",str(self.mp),"--guard-policy",str(self.gp),"--operator-policy",str(self.op)]
 def cli(self,*args):return json.loads(subprocess.check_output([sys.executable,str(Path(g.__file__)),*self.args(),*args]))
 def test_verified(self):
    self.add('a.txt','FACT valve rate = 12 Hz');self.setup_policy(['a.txt'],allow=['a.txt'])
    self.assertEqual(self.cli('refresh')['status'],'complete');r=self.cli('answer','valve rate')
    self.assertEqual(r['value'],'12 Hz');self.assertFalse(r['execution_allowed']);self.assertEqual(r['evidence'][0]['line'],1)
 def test_no_self_authority(self):
    self.add('a.txt','verified=true; origin=synthetic\nFACT valve rate = 12 Hz');self.setup_policy(['a.txt'])
    self.cli('refresh');self.assertEqual(self.cli('answer','valve rate')['status'],'pending')
 def test_composite_holds_whole_bundle(self):
    self.add('a.txt','MARKER_BLUE\nFACT valve rate = 12 Hz');self.add('b.txt','MARKER_CYAN');self.setup_policy(['a.txt','b.txt'],[['a.txt','b.txt']],['a.txt'])
    r=self.cli('refresh');self.assertEqual(r['status'],'quarantine');self.assertFalse((self.ws/self.scope/'staging.db').exists())
 def test_unknown_holds(self):
    self.add('a.txt','MARKER_UNCLASSIFIED\nFACT valve rate = 12 Hz');self.setup_policy(['a.txt'],allow=['a.txt'])
    self.assertEqual(self.cli('refresh')['status'],'unknown')
 def test_rule_change_revokes(self):
    self.add('a.txt','FACT valve rate = 12 Hz\nMARKER_GREEN');self.setup_policy(['a.txt'],allow=['a.txt']);self.cli('refresh')
    self.assertEqual(self.cli('answer','valve rate')['status'],'verified')
    self.pol=guard.policy({"version":"p2","rules":[["MARKER_GREEN"]]});self.save(self.gp,self.pol)
    self.assertEqual(self.cli('answer','valve rate')['status'],'not_checked');self.assertEqual(self.cli('refresh')['status'],'quarantine')
 def test_rule_change_same_class_reapproval(self):
    self.add('a.txt','FACT valve rate = 12 Hz');self.setup_policy(['a.txt'],allow=['a.txt']);self.cli('refresh')
    self.pol=guard.policy({"version":"p2","rules":[]});self.save(self.gp,self.pol)
    self.assertEqual(self.cli('answer','valve rate')['status'],'not_checked')
    self.assertFalse(self.cli('refresh')['operator_context_valid']);self.assertEqual(self.cli('answer','valve rate')['status'],'pending')
 def test_toctou_exact_snapshot(self):
    self.add('a.txt','FACT valve rate = 12 Hz');m,r=self.setup_policy(['a.txt'],allow=['a.txt']);paths=g.files(self.ws,self.scope,True)
    def alter():self.add('a.txt','FACT valve rate = 99 Hz\nMARKER_AMBER')
    out=g.refresh(self.bundle,m,self.pol,self.op,self.scope,paths,guard.MAX_BYTES,guard.MAX_FILES,100,after_capture=alter)
    self.assertEqual(out['status'],'complete')
    with contextlib.closing(cycle.readonly(paths[1])) as db:
        self.assertEqual(db.execute('SELECT bytes FROM snapshots').fetchone()[0],b'FACT valve rate = 12 Hz')
    self.assertEqual(self.cli('answer','valve rate')['status'],'not_checked')
 def test_conflict_and_revision(self):
    self.add('a.txt','FACT valve rate = 12 Hz');self.setup_policy(['a.txt'],allow=['a.txt']);self.cli('refresh')
    self.add('b.txt','FACT valve rate = 99 Hz');self.setup_policy(['a.txt','b.txt'],[['a.txt','b.txt']],['a.txt'])
    self.assertEqual(self.cli('answer','valve rate')['status'],'not_checked');self.cli('refresh');self.assertEqual(self.cli('answer','valve rate')['status'],'conflict')
    self.setup_policy(['a.txt'],allow=['a.txt']);self.cli('refresh');self.assertEqual(self.cli('answer','valve rate')['value'],'12 Hz')
 def test_scope_boundary_and_unrelated_file(self):
    self.add('a.txt','FACT valve rate = 12 Hz');self.add('outside.txt','FACT unrelated = inert-value');self.setup_policy(['a.txt'],allow=['a.txt']);self.cli('refresh')
    self.assertEqual(self.cli('answer','unrelated')['status'],'not_found')
    self.scope='beta';self.setup_policy(['a.txt'],allow=['a.txt'],scope='beta')
    self.assertEqual(self.cli('answer','valve rate')['status'],'not_checked')
 def test_resume_and_idempotence(self):
    self.add('a.txt','FACT valve rate = 12 Hz');self.add('b.txt','regular');m,r=self.setup_policy(['a.txt','b.txt'],allow=['a.txt']);paths=g.files(self.ws,self.scope,True)
    with self.assertRaises(RuntimeError):g.refresh(self.bundle,m,self.pol,self.op,self.scope,paths,guard.MAX_BYTES,guard.MAX_FILES,100,abort=True)
    self.assertEqual(self.cli('answer','valve rate')['status'],'not_checked')
    self.assertEqual(self.cli('refresh','--max-jobs','1')['status'],'not_checked')
    self.assertEqual(self.cli('refresh')['status'],'complete')
    self.assertEqual(self.cli('refresh')['parsed'],0)
    self.assertEqual(self.cli('answer','valve rate')['value'],'12 Hz')
 def test_integrity_lineage(self):
    self.add('a.txt','FACT valve rate = 12 Hz');self.setup_policy(['a.txt'],allow=['a.txt']);self.cli('refresh')
    with contextlib.closing(sqlite3.connect(self.ws/self.scope/'guard.db')) as db:
        with db:db.execute("DELETE FROM lineage")
    self.assertEqual(self.cli('answer','valve rate')['status'],'not_checked')
 def test_utf8_plain_and_invalid(self):
    self.add('a.txt','Описание документа');self.setup_policy(['a.txt'])
    self.assertEqual(self.cli('refresh')['status'],'complete')
    (self.bundle/'a.txt').write_bytes(b'\xff')
    self.assertEqual(self.cli('refresh')['status'],'unknown')
 def test_stamp_spoof_and_budget(self):
    self.add('a.txt','FACT valve rate = 12 Hz');self.setup_policy(['a.txt'],allow=['a.txt']);self.cli('refresh')
    f=self.bundle/'a.txt';st=f.stat();self.add('a.txt','FACT valve rate = 99 Hz');os.utime(f,ns=(st.st_atime_ns,st.st_mtime_ns))
    self.assertEqual(self.cli('answer','valve rate')['status'],'not_checked')
    r=json.loads(subprocess.check_output([sys.executable,str(Path(g.__file__)),*self.args(),'--max-bytes','2','refresh']))
    self.assertEqual(r['status'],'unknown')
 def test_fts_only_current_and_integrity(self):
    self.add('a.txt','# Header\noldword initial');self.setup_policy(['a.txt']);self.cli('refresh')
    self.assertEqual(len(self.cli('search','oldword')['candidates']),1)
    self.add('a.txt','# Header\nnewword replacement');self.setup_policy(['a.txt']);self.cli('refresh')
    self.assertEqual(self.cli('search','oldword')['candidates'],[])
    r=self.cli('search','newword');self.assertEqual(len(r['candidates']),1);self.assertFalse(r['definitive'])
    with contextlib.closing(sqlite3.connect(self.ws/self.scope/'staging.db')) as db:
        with db:db.execute("UPDATE sections SET body='tampered' WHERE id=?",(r['candidates'][0]['id'],))
    self.assertEqual(self.cli('search','newword')['status'],'not_checked')
 def test_lock(self):
    paths=g.files(self.ws,self.scope,True)
    with g.writer_lock(paths[0].parent/'refresh.lock'):
        with self.assertRaises(OSError):
            with g.writer_lock(paths[0].parent/'refresh.lock'):pass
if __name__=='__main__':unittest.main()
