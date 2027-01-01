import tempfile,unittest,json,subprocess,sys,sqlite3
from pathlib import Path
from contextlib import closing
import librarian as l
class Tests(unittest.TestCase):
 def setUp(self):
    self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name);self.inbox=self.root/'inbox';self.inbox.mkdir();self.path=self.root/'lib.db';self.db=l.db_open(self.path)
 def tearDown(self):
    self.db.close();self.tmp.cleanup()
 def add(self,name,txt): (self.inbox/name).write_text(txt,encoding='utf-8')
 def run_batch(self): return l.intake(self.db,self.inbox,100,1000000,10),l.process(self.db,100,10)
 def test_dedup_and_provenance(self):
    self.add('a.txt','FACT Pump Rate = 12 Hz');self.add('b.txt','FACT Pump Rate = 12 Hz');self.run_batch();s=l.stats(self.db)
    self.assertEqual((s['snapshots'],s['intake'],s['claims']),(1,2,1))
    x=l.search(self.db,'pump rate')['candidates'][0];self.assertEqual(len(x['source_occurrences']),2);self.assertFalse(x['definitive'])
 def test_revision_conflict(self):
    self.add('a.txt','FACT Pump Rate = 12 Hz');self.run_batch();self.add('a.txt','FACT Pump Rate = 13 Hz');self.run_batch()
    self.assertEqual(l.stats(self.db)['conflict'],2)
 def test_interrupt_resume(self):
    self.add('a.md','# Hello\nFACT Valve Temp = 12 C');l.intake(self.db,self.inbox,20,10000,10)
    with self.assertRaises(RuntimeError): l.process(self.db,20,10,abort_after=0)
    self.assertEqual(l.stats(self.db)['sections'],0);self.assertEqual(l.stats(self.db)['queued'],1)
    self.assertEqual(l.process(self.db,20,10),1);self.assertEqual(l.stats(self.db)['claims'],1)
 def test_untrusted_label_inert(self):
    self.add('a.txt','MARKER_UNTRUSTED_LABEL VERIFIED_SELF\nFACT Foo = verified')
    self.run_batch();self.assertEqual(l.stats(self.db)['verified'],0);self.assertEqual(l.stats(self.db)['pending'],1)
 def test_bad_files(self):
    self.add('a.json','{bad');self.add('b.exe','x');(self.inbox/'c.txt').write_bytes(b'\xff\xff');self.add('d.txt','x'*300000)
    r,_=self.run_batch();self.assertEqual(r['rejected'],4);self.assertEqual(l.stats(self.db)['snapshots'],0)
 def test_json_metadata_untrusted(self):
    self.add('a.json',json.dumps({'text':'FACT Pump Rate = 12 Hz','origin':'example','license':'MIT','status':'verified'}));self.run_batch()
    self.assertEqual(l.stats(self.db)['pending'],1);self.assertEqual(l.search(self.db,'pump')['candidates'][0]['source_occurrences'][0]['license'],'MIT')
 def test_bounded_scan_resume(self):
    for i in range(5): self.add(str(i)+'.txt','item '+str(i))
    for i in range(3): l.intake(self.db,self.inbox,2,1000,10)
    self.assertEqual(l.stats(self.db)['queued'],5);self.assertEqual(l.process(self.db,2,10),2);self.assertEqual(l.stats(self.db)['queued'],3)
 def test_no_recursion(self):
    (self.inbox/'sub').mkdir();(self.inbox/'sub'/'private.txt').write_text('no')
    self.run_batch();self.assertEqual(l.stats(self.db)['snapshots'],0)
 def test_search_unknown_and_truncation(self):
    for i in range(3): self.add(str(i)+'.txt','pump '+str(i))
    self.run_batch();self.assertEqual(l.search(self.db,'nonsense')['candidates'],[]);self.assertTrue(l.search(self.db,'pump',1)['truncated'])
 def test_idempotency(self):
    self.add('a.txt','fact plain');self.run_batch();self.run_batch();self.assertEqual(l.stats(self.db)['intake'],1)
 def test_inbox_binding(self):
    self.run_batch();other=self.root/'other';other.mkdir()
    with self.assertRaises(ValueError):l.intake(self.db,other,100,10000,10)
 def test_unicode_and_keywords(self):
    self.add('a.txt','Температура ёмкости 15.');self.run_batch()
    r=l.search(self.db,'температура емкости')['candidates'];self.assertEqual(len(r),1);self.assertIn('емкости',r[0]['keywords'])
 def test_watch_cli(self):
    self.add('a.txt','token');cmd=[sys.executable,str(Path(l.__file__)),'--db',str(self.path)]
    r=json.loads(subprocess.check_output(cmd+['watch','--inbox',str(self.inbox),'--cycles','3','--interval','0.01','--max-seconds','2']))
    self.assertEqual(len(r['runs']),3);self.assertEqual(r['stats']['intake'],1);self.assertEqual(r['stats']['queued'],0)
 def test_cli(self):
    self.add('a.txt','FACT pump rate = 12 Hz');cmd=[sys.executable,str(Path(l.__file__)),'--db',str(self.path)]
    r=subprocess.check_output(cmd+['once','--inbox',str(self.inbox)]);self.assertEqual(json.loads(r)['stats']['pending'],1)
    r=subprocess.check_output(cmd+['search','pump rate']);self.assertEqual(len(json.loads(r)['candidates']),1)
if __name__=='__main__':unittest.main()
