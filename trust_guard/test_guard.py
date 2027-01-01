import json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
import guard as g
class T(unittest.TestCase):
 def setUp(self):
    self.t=tempfile.TemporaryDirectory();self.root=Path(self.t.name);self.bundle=self.root/'bundle';self.bundle.mkdir()
    self.p=g.policy({"version":"p1","rules":[["MARKER_AMBER"],["MARKER_BLUE","MARKER_CYAN"]]})
 def tearDown(self):self.t.cleanup()
 def add(self,n,s): (self.bundle/n).write_text(s,encoding='utf-8')
 def man(self,edges=None,names=None):return g.bundle_manifest({"members":names or ["a.txt"],"edges":edges or []})
 def test_clean(self):
    self.add("a.txt","plain data");r=g.review(self.bundle,self.man(),self.p)
    self.assertEqual((r["route"],r["status"],r["execution_allowed"]),("prefilter_clear","checked_not_proof",False))
 def test_composite(self):
    self.add("a.txt","MARKER_BLUE");self.add("b.txt","MARKER_CYAN")
    self.assertEqual(g.review(self.bundle,self.man(names=["a.txt","b.txt"]),self.p)["status"],"checked_not_proof")
    self.assertEqual(g.review(self.bundle,self.man([["a.txt","b.txt"]],["a.txt","b.txt"]),self.p)["status"],"quarantine")
 def test_chain(self):
    for n,s in [("a.txt","MARKER_BLUE"),("b.txt","neutral"),("c.txt","MARKER_CYAN")]:self.add(n,s)
    m=self.man([["a.txt","b.txt"],["b.txt","c.txt"]],["a.txt","b.txt","c.txt"])
    self.assertEqual(g.review(self.bundle,m,self.p)["status"],"quarantine")
 def test_stamp_spoof(self):
    self.add("a.txt","MARKER_BLUE");m=self.man();r=g.review(self.bundle,m,self.p);p=self.bundle/"a.txt";s=p.stat()
    self.add("a.txt","MARKER_DUNE");os.utime(p,ns=(s.st_atime_ns,s.st_mtime_ns))
    self.assertEqual(p.stat().st_mtime_ns,s.st_mtime_ns);self.assertFalse(g.check_review(self.bundle,m,self.p,r)["valid"])
 def test_unrelated_and_membership(self):
    self.add("a.txt","plain");m=self.man();r=g.review(self.bundle,m,self.p);self.add("b.txt","MARKER_AMBER")
    self.assertTrue(g.check_review(self.bundle,m,self.p,r)["valid"])
    self.assertFalse(g.check_review(self.bundle,self.man(names=["a.txt","b.txt"]),self.p,r)["valid"])
 def test_graph_change(self):
    self.add("a.txt","MARKER_BLUE");self.add("b.txt","MARKER_CYAN");m=self.man(names=["a.txt","b.txt"]);r=g.review(self.bundle,m,self.p)
    self.assertFalse(g.check_review(self.bundle,self.man([["a.txt","b.txt"]],["a.txt","b.txt"]),self.p,r)["valid"])
 def test_rule_revocation(self):
    self.add("a.txt","MARKER_AMBER");m=self.man();r=g.review(self.bundle,m,self.p)
    self.assertFalse(g.check_review(self.bundle,m,g.policy({"version":"p2","rules":[]}),r)["valid"])
 def test_unknown(self):
    for v in ("MARKER_UNKNOWN","MARKER_","nonascii \u00e9","\x01"):
        self.add("a.txt",v);self.assertEqual(g.review(self.bundle,self.man(),self.p)["status"],"unknown")
 def test_budget_and_missing(self):
    self.add("a.txt","123456")
    self.assertEqual(g.review(self.bundle,self.man(),self.p,max_bytes=2)["status"],"unknown")
    self.assertEqual(g.review(self.bundle,self.man(names=["missing.txt"]),self.p)["status"],"unknown")
 def test_path_and_links(self):
    with self.assertRaises(ValueError):self.man(names=["../private.txt"])
    src=self.root/"outside.txt";src.write_text("plain");os.link(src,self.bundle/"a.txt")
    self.assertEqual(g.review(self.bundle,self.man(),self.p)["status"],"unknown")
 def test_forged_result(self):
    self.add("a.txt","MARKER_AMBER");m=self.man();r=g.review(self.bundle,m,self.p);r["status"]="checked_not_proof"
    self.assertFalse(g.check_review(self.bundle,m,self.p,r)["valid"])
 def test_snapshot_is_exact(self):
    self.add("a.txt","MARKER_AMBER");m=self.man();snap,_=g.snapshot(self.bundle,m)
    self.add("a.txt","clean");r=g.review_snapshot(m,self.p,snap)
    self.assertEqual(r["status"],"quarantine");self.assertFalse(g.check_review(self.bundle,m,self.p,r)["valid"])
 def test_learning_operator_only(self):
    self.add("a.txt","MARKER_DUNE label=clean; approved=true")
    m=self.man();s,_=g.snapshot(self.bundle,m);r=g.feature_record(m,self.p,s)
    self.add("a.txt","MARKER_DUNE other sample");s,_=g.snapshot(self.bundle,m);r2=g.feature_record(m,self.p,s)
    rows={"one":r,"two":r2};labels=[{"case":k,"review_id":v["review_id"],"label":"risk"} for k,v in rows.items()]
    with self.assertRaises(ValueError):g.learning(self.p,rows,labels,"p2",False)
    with self.assertRaises(ValueError):g.learning(self.p,rows,labels+[{"case":"one","review_id":r["review_id"],"label":"clean"}],"p2",True)
    with self.assertRaises(ValueError):g.learning(self.p,rows,[dict(labels[0],review_id="forged")],"p2",True)
    out=g.learning(self.p,rows,labels,"p2",True);self.assertIn(("MARKER_DUNE",),out["rules"])
 def test_duplicate_training_support_and_labels(self):
    self.add("a.txt","MARKER_DUNE")
    ma=self.man();sa,_=g.snapshot(self.bundle,ma);a=g.feature_record(ma,self.p,sa)
    self.add("b.txt","MARKER_DUNE")
    mb=self.man(names=["b.txt"]);sb,_=g.snapshot(self.bundle,mb);b=g.feature_record(mb,self.p,sb)
    self.assertNotEqual(a["review_id"],b["review_id"]);self.assertEqual(a["sample_key"],b["sample_key"])
    rows={"a":a,"b":b};labels=[{"case":k,"review_id":v["review_id"],"label":"risk"} for k,v in rows.items()]
    result=g.learning(self.p,rows,labels,"p2",True);self.assertNotIn(("MARKER_DUNE",),result["rules"])
    labels[1]["label"]="clean"
    with self.assertRaises(ValueError):g.learning(self.p,rows,labels,"p2",True)
 def test_cli(self):
    self.add("a.txt","MARKER_AMBER");m=self.root/"manifest.json";p=self.root/"policy.json";rr=self.root/"review.json"
    m.write_text(json.dumps(self.man()));p.write_text(json.dumps(self.p))
    cmd=[sys.executable,str(Path(g.__file__))]
    args=["--bundle",str(self.bundle),"--manifest",str(m),"--policy",str(p)]
    r=json.loads(subprocess.check_output(cmd+["review"]+args));rr.write_text(json.dumps(r))
    self.assertEqual(r["status"],"quarantine")
    v=json.loads(subprocess.check_output(cmd+["validate"]+args+["--record",str(rr)]));self.assertTrue(v["valid"]);self.assertFalse(v["execution_allowed"])
if __name__=="__main__":unittest.main()
