"""Inert CSV learning laboratory. No file execution, real threat signatures or network."""
import argparse, csv, hashlib, io, json, os, re, sqlite3, stat, time
from pathlib import Path
from contextlib import closing
from itertools import combinations
MARKERS={"AMBER","BLUE","CYAN","DUNE","EMBER","FROST","GREEN","HAZE"}
LEGACY=[["AMBER"],["BLUE","CYAN"]]
MAX_BYTES=65536
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True)
def sha(b):return hashlib.sha256(b).hexdigest()
def ident(x):return sha(canon(x).encode())
def read_exact(path,limit=MAX_BYTES):
    p=Path(path).absolute()
    for q in [p,*p.parents]:
        st=q.lstat()
        if stat.S_ISLNK(st.st_mode) or getattr(st,"st_file_attributes",0)&1024:raise ValueError("linked path")
    st=p.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_size>limit:raise ValueError("file budget/type")
    with p.open("rb") as f:
        if not os.path.samestat(st,os.fstat(f.fileno())):raise ValueError("changed file")
        b=f.read(limit+1)
        aft=os.fstat(f.fileno())
    if len(b)!=st.st_size or aft.st_mtime_ns!=st.st_mtime_ns or len(b)>limit:raise ValueError("unstable file")
    return b
def load(path,max_bytes=MAX_BYTES):return json.loads(read_exact(path,max_bytes).decode("utf-8"))
def parse(blob):
    txt=blob.decode("utf-8-sig")
    if any((ord(c)<32 and c not in "\n\r\t") or 127<=ord(c)<=159 for c in txt):raise ValueError("control character")
    rd=csv.DictReader(io.StringIO(txt),strict=True)
    if rd.fieldnames!=["section","signal"]:raise ValueError("inert CSV schema required")
    groups={};count=0
    for row in rd:
        count+=1
        if count>512 or None in row or set(row)!={"section","signal"} or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}",row["section"] or "") or row["signal"] not in MARKERS:raise ValueError("unknown CSV data")
        groups.setdefault(row["section"],set()).add(row["signal"])
    if not count or len(groups)>64:raise ValueError("empty or section budget")
    return sorted(sorted(x) for x in groups.values())
def classify(groups,rules):
    hits=[r for r in rules if any(set(r)<=set(g) for g in groups)]
    return ("quarantine" if hits else "checked_not_proof",hits)
SCHEMA="""
CREATE TABLE IF NOT EXISTS versions(id INTEGER PRIMARY KEY,parent INTEGER,kind TEXT,rules TEXT,context TEXT,record_hash TEXT);
CREATE TABLE IF NOT EXISTS current(id INTEGER PRIMARY KEY CHECK(id=1),version INTEGER);
CREATE TABLE IF NOT EXISTS reviews(hash TEXT,version INTEGER,review_id TEXT UNIQUE,features TEXT,status TEXT,PRIMARY KEY(hash,version));
CREATE TABLE IF NOT EXISTS feedback(case_id TEXT PRIMARY KEY,hash TEXT UNIQUE,reviewer TEXT,origin TEXT,split TEXT,label TEXT,features TEXT,review_id TEXT,policy_digest TEXT);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,kind TEXT,detail TEXT);
"""
def db_open(path,write=True):
    if write:
        c=sqlite3.connect(path);c.row_factory=sqlite3.Row;c.execute("PRAGMA max_page_count=16384");c.executescript(SCHEMA)
        if not c.execute("SELECT 1 FROM current").fetchone():
            with c:
                ctx={"baseline":"operator-defined inert legacy rules"}
                record={"id":1,"parent":None,"kind":"baseline","rules":LEGACY,"context":ctx}
                c.execute("INSERT INTO versions VALUES(1,NULL,'baseline',?,?,?)",(canon(LEGACY),canon(ctx),ident(record)))
                c.execute("INSERT INTO current VALUES(1,1)")
        return c
    c=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True);c.row_factory=sqlite3.Row;return c
def version(c):
    r=c.execute("SELECT v.* FROM current c JOIN versions v ON c.version=v.id").fetchone()
    return dict(id=r["id"],rules=json.loads(r["rules"]),record_hash=r["record_hash"])
def verify_history(c):
    prior=None
    for r in c.execute("SELECT * FROM versions ORDER BY id"):
        record=dict(id=r["id"],parent=r["parent"],kind=r["kind"],rules=json.loads(r["rules"]),context=json.loads(r["context"]))
        if prior is not None:record["parent_hash"]=prior["record_hash"]
        if r["parent"]!=(prior["id"] if prior else None) or ident(record)!=r["record_hash"]:return False
        prior=r
    return bool(prior and version(c)["id"]==prior["id"])
def review(c,path):
    v=version(c)
    if not verify_history(c):return dict(status="unknown",execution_allowed=False,reason="rule history integrity",review_id=None)
    try:b=read_exact(path);h=sha(b);groups=parse(b)
    except (ValueError,OSError,UnicodeError,csv.Error) as e:return dict(status="unknown",execution_allowed=False,reason=str(e),review_id=None)
    status,hits=classify(groups,v["rules"])
    ctx=dict(hash=h,version=v["id"],policy_hash=v["record_hash"],schema="inert-csv-1")
    return dict(status=status,hits=hits,hash=h,version=v["id"],review_id=ident(ctx),context=ctx,features=groups,execution_allowed=False)
def persist_review(c,r):
    if not r["review_id"]:return
    if c.execute("SELECT count(*) FROM reviews").fetchone()[0]>=5000 and not c.execute("SELECT 1 FROM reviews WHERE review_id=?",(r["review_id"],)).fetchone():raise ValueError("review budget")
    with c:c.execute("INSERT OR IGNORE INTO reviews VALUES(?,?,?,?,?)",(r["hash"],r["version"],r["review_id"],canon(r["features"]),r["status"]))
def validate(c,path,record):
    fresh=review(c,path)
    return dict(valid=bool(fresh["review_id"] and fresh["review_id"]==record.get("review_id") and ident(record.get("context"))==fresh["review_id"] and record.get("status")==fresh["status"] and record.get("hits")==fresh["hits"] and record.get("features")==fresh["features"] and record.get("hash")==fresh["hash"] and record.get("version")==fresh["version"] and record.get("execution_allowed") is False),current=fresh,execution_allowed=False)
def auth_policy(path):
    obj=load(path,MAX_BYTES*4)
    if not isinstance(obj,dict) or set(obj)!={"reviewers","cases","promotion"}:raise ValueError("operator policy")
    reviewers=obj["reviewers"];cases=obj["cases"];prom=obj["promotion"]
    if not isinstance(reviewers,dict) or not isinstance(cases,dict) or len(cases)>1000:raise ValueError("policy shape/budget")
    if prom!={"min_train_groups":3,"min_train_positive":3,"min_validation_positive":2,"min_precision_percent":90,"max_validation_false_positive":2}:raise ValueError("unsupported promotion policy")
    split_hashes={}
    for case,a in cases.items():
        if set(a)!={"hash","reviewer","origin","split"} or not re.fullmatch("[0-9a-f]{64}",a["hash"]) or a["reviewer"] not in reviewers or a["origin"] not in reviewers[a["reviewer"]] or a["split"] not in ("train","validation","heldout"):raise ValueError("bad authorized case")
        if a["hash"] in split_hashes and split_hashes[a["hash"]]!=a["split"]:raise ValueError("cross-split content overlap")
        split_hashes[a["hash"]]=a["split"]
    return obj,ident(obj)
def feedback(c,path,artifact,auth):
    obj,pd=auth
    if not isinstance(artifact,dict) or set(artifact)!={"case","hash","review_id","reviewer","label"} or artifact["label"] not in ("risk","clean"):raise ValueError("invalid external label")
    a=obj["cases"].get(artifact["case"])
    if not a or a["split"]=="heldout" or a["hash"]!=artifact["hash"] or a["reviewer"]!=artifact["reviewer"]:raise ValueError("unauthorized label/split")
    b=read_exact(path);h=sha(b)
    if h!=a["hash"]:raise ValueError("content hash mismatch")
    recorded=c.execute("SELECT * FROM reviews WHERE review_id=? AND hash=?",(artifact["review_id"],h)).fetchone()
    if not recorded or canon(parse(b))!=recorded["features"]:raise ValueError("no exact prior review")
    old=c.execute("SELECT * FROM feedback WHERE hash=? OR case_id=?",(h,artifact["case"])).fetchone()
    if old:
        if old["hash"]!=h or old["label"]!=artifact["label"] or old["split"]!=a["split"]:raise ValueError("conflicting/reassigned feedback")
        return dict(status="duplicate_ignored",execution_allowed=False)
    if c.execute("SELECT count(*) FROM feedback").fetchone()[0]>=1000:raise ValueError("feedback budget")
    with c:
        c.execute("INSERT INTO feedback VALUES(?,?,?,?,?,?,?,?,?)",(artifact["case"],h,artifact["reviewer"],a["origin"],a["split"],artifact["label"],recorded["features"],artifact["review_id"],pd))
        c.execute("INSERT INTO events(kind,detail) VALUES('feedback',?)",(canon({"case":artifact["case"],"hash":h,"review_id":artifact["review_id"],"reviewer":artifact["reviewer"],"origin":a["origin"],"split":a["split"]}),))
    return dict(status="accepted",split=a["split"],execution_allowed=False)
def eligible_rows(c,auth,split):
    obj,pd=auth
    rows=[]
    for r in c.execute("SELECT * FROM feedback WHERE split=?",(split,)):
        a=obj["cases"].get(r["case_id"])
        if a and all(a[k]==r[k] for k in ("hash","reviewer","origin","split")):
            rows.append(dict(r)|{"groups":json.loads(r["features"])})
    return rows
def candidate_rules(c,auth):
    v=version(c);train=eligible_rows(c,auth,"train");current=v["rules"]
    residual=[r for r in train if r["label"]=="risk" and classify(r["groups"],current)[0]!="quarantine"]
    patterns=sorted({tuple(p) for r in residual for g in r["groups"] for n in (1,2) for p in combinations(sorted(g),n)})
    candidates=[]
    for rule in patterns:
        if list(rule) in current:continue
        hits=[r for r in residual if classify(r["groups"],[list(rule)])[0]=="quarantine"]
        neg=[r for r in train if r["label"]=="clean" and classify(r["groups"],[list(rule)])[0]=="quarantine"]
        groups={x["origin"] for x in hits}
        candidates.append(dict(rule=list(rule),positives=len(hits),independent_groups=len(groups),negative_hits=len(neg),support=[{"case":r["case_id"],"hash":r["hash"],"origin":r["origin"],"review_id":r["review_id"]} for r in hits],eligible=len(hits)>=3 and len(groups)>=3 and not neg))
    return sorted(candidates,key=lambda r:(not r["eligible"],-r["positives"],r["rule"]))
def metrics(rows,rules):
    y=[(r["label"],classify(r["groups"],rules)[0]=="quarantine") for r in rows]
    tp=sum(a=="risk" and b for a,b in y);fp=sum(a=="clean" and b for a,b in y);fn=sum(a=="risk" and not b for a,b in y);tn=sum(a=="clean" and not b for a,b in y)
    return dict(tp=tp,fp=fp,fn=fn,tn=tn,precision=tp/(tp+fp) if tp+fp else 0,recall=tp/(tp+fn) if tp+fn else 0)
def propose(c,auth):
    v=version(c);val=eligible_rows(c,auth,"validation")
    current=v["rules"];base=metrics(val,current);accepted=[];rejected=[]
    # Greedy bounded deterministic selection on validation; test never available.
    for candidate in candidate_rules(c,auth):
        rule=candidate["rule"]
        if not candidate["eligible"]:continue
        if any(set(r)<=set(rule) for r in current+[x["rule"] for x in accepted]):continue
        prior=current+[x["rule"] for x in accepted]
        trial=prior+[rule];m=metrics(val,trial);old=metrics(val,prior)
        candidate_val=[r for r in val if r["label"]=="risk" and classify(r["groups"],prior)[0]!="quarantine" and classify(r["groups"],[rule])[0]=="quarantine"]
        if len(candidate_val)>=2 and len({r["origin"] for r in candidate_val})>=2 and m["precision"]>=.9 and m["fp"]<=2 and m["recall"]>=old["recall"] and m["tp"]>=old["tp"]:
            accepted.append(candidate|{"validation":m,"validation_support":[r["case_id"] for r in candidate_val]})
        else:rejected.append(candidate|{"validation":m,"reason":"validation bound"})
    return dict(base=base,accepted=accepted,rejected=rejected,validation_count=len(val),proposed_rules=current+[x["rule"] for x in accepted],operator_policy_digest=auth[1])
def append_version(c,kind,rules,ctx):
    if not verify_history(c):raise ValueError("rule history integrity")
    parent=version(c);n=c.execute("SELECT coalesce(max(id),0)+1 FROM versions").fetchone()[0]
    if n>100:raise ValueError("version budget")
    record=dict(id=n,parent=parent["id"],kind=kind,rules=rules,context=ctx,parent_hash=parent["record_hash"])
    with c:
        c.execute("INSERT INTO versions VALUES(?,?,?,?,?,?)",(n,parent["id"],kind,canon(rules),canon(ctx),ident(record)))
        c.execute("UPDATE current SET version=? WHERE id=1",(n,))
        c.execute("INSERT INTO events(kind,detail) VALUES(?,?)",(kind,canon(record)))
    return version(c)
def promote(c,auth,approve=False):
    if not approve:raise ValueError("explicit operator promotion approval required")
    p=propose(c,auth)
    if not p["accepted"]:return dict(status="no_promotion",proposal=p,execution_allowed=False)
    return dict(status="promoted",version=append_version(c,"promotion",p["proposed_rules"],p),proposal=p,execution_allowed=False)
def rollback(c,target,approve=False):
    if not approve:raise ValueError("explicit rollback approval required")
    r=c.execute("SELECT rules,record_hash FROM versions WHERE id=?",(target,)).fetchone()
    if not r:raise ValueError("unknown version")
    return append_version(c,"rollback",json.loads(r["rules"]),{"target":target,"target_hash":r["record_hash"]})
def main():
    p=argparse.ArgumentParser();p.add_argument("--db",required=True);sub=p.add_subparsers(dest="cmd",required=True)
    x=sub.add_parser("review");x.add_argument("--file",required=True)
    x=sub.add_parser("validate");x.add_argument("--file",required=True);x.add_argument("--record",required=True)
    x=sub.add_parser("feedback");x.add_argument("--file",required=True);x.add_argument("--label",required=True);x.add_argument("--policy",required=True)
    for name in ("propose","promote"):
        x=sub.add_parser(name);x.add_argument("--policy",required=True)
        if name=="promote":x.add_argument("--approve",action="store_true")
    x=sub.add_parser("rollback");x.add_argument("--target",type=int,required=True);x.add_argument("--approve",action="store_true")
    sub.add_parser("history")
    a=p.parse_args()
    try:
        with closing(db_open(a.db,a.cmd not in ("validate","history","propose"))) as c:
            if a.cmd=="review":out=review(c,a.file);persist_review(c,out)
            elif a.cmd=="validate":out=validate(c,a.file,load(a.record))
            elif a.cmd=="feedback":out=feedback(c,a.file,load(a.label),auth_policy(a.policy))
            elif a.cmd=="propose":out=propose(c,auth_policy(a.policy))
            elif a.cmd=="promote":out=promote(c,auth_policy(a.policy),a.approve)
            elif a.cmd=="rollback":out=rollback(c,a.target,a.approve)
            else:out={"current":version(c),"integrity":verify_history(c),"history":[dict(r) for r in c.execute("SELECT * FROM versions ORDER BY id")]}
    except (ValueError,TypeError,KeyError,AttributeError,OSError,sqlite3.Error,UnicodeError,csv.Error) as e:out={"status":"refused","reason":str(e),"execution_allowed":False}
    print(json.dumps(out,ensure_ascii=True,indent=2))
if __name__=="__main__":main()
