"""Guard → exact snapshot intake → provenance cycle → read-only answer.
No document execution, model, network, or OS settings. Explicit synthetic bundles only.
"""
import argparse, contextlib, hashlib, json, os, re, sqlite3, stat, time
from pathlib import Path
import guard, librarian as lib, cycle, resolution, authority

SCHEMA="""
CREATE TABLE IF NOT EXISTS current(id INTEGER PRIMARY KEY CHECK(id=1),state TEXT,review_id TEXT,policy_digest TEXT,scan TEXT);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,state TEXT,review_id TEXT,policy_digest TEXT,created TEXT,review TEXT);
CREATE TABLE IF NOT EXISTS lineage(review_id TEXT,name TEXT,hash TEXT,intake_id INTEGER,PRIMARY KEY(review_id,name));
CREATE TABLE IF NOT EXISTS resolution_ledger(id TEXT PRIMARY KEY,record TEXT);
CREATE TABLE IF NOT EXISTS resolution_revocations(id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS resolution_auth(id TEXT PRIMARY KEY,envelope TEXT);
CREATE TABLE IF NOT EXISTS authority_enrollment(id INTEGER PRIMARY KEY CHECK(id=1));
"""
def checked_path(p,kind="dir",must=True):
    p=Path(p).absolute()
    # reject existing reparse point at any path segment, not an OS sandbox.
    for q in reversed([p,*p.parents]):
        try:s=q.lstat()
        except FileNotFoundError:
            if q==p and must:raise
            continue
        if stat.S_ISLNK(s.st_mode) or getattr(s,"st_file_attributes",0)&1024:raise ValueError("path link")
        if q!=p and not stat.S_ISDIR(s.st_mode):raise ValueError("parent not directory")
    if p.exists():
        s=p.lstat()
        if kind=="dir" and not stat.S_ISDIR(s.st_mode):raise ValueError("directory required")
        if kind=="file" and (not stat.S_ISREG(s.st_mode) or s.st_nlink!=1):raise ValueError("regular file required")
    return p
def files(workspace,scope,create=False):
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,39}",scope):raise ValueError("invalid scope")
    ws=checked_path(workspace,must=not create)
    if create:ws.mkdir(parents=True,exist_ok=True)
    d=checked_path(ws/scope,must=False)
    if create:d.mkdir(exist_ok=True)
    result=[checked_path(d/n,"file",False) for n in ("guard.db","staging.db","index.db")]
    for n in ("guard.db","staging.db","index.db"):
        for suffix in ("-journal","-wal","-shm"):checked_path(d/(n+suffix),"file",False)
    return result
@contextlib.contextmanager
def writer_lock(path):
    path=checked_path(path,"file",False)
    with path.open("a+b") as handle:
        if os.name=="nt":
            import msvcrt
            handle.seek(0)
            msvcrt.locking(handle.fileno(),msvcrt.LK_NBLCK,1)
            try:yield
            finally:
                handle.seek(0);msvcrt.locking(handle.fileno(),msvcrt.LK_UNLCK,1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
            try:yield
            finally:fcntl.flock(handle.fileno(),fcntl.LOCK_UN)
def audit_open(p):
    c=sqlite3.connect(p,timeout=2);c.row_factory=sqlite3.Row;c.executescript(SCHEMA);return c
def set_state(db,state,review,pd,scan=None):
    rid=review.get("review_id")
    with db:
        db.execute("INSERT INTO current VALUES(1,?,?,?,?) ON CONFLICT(id) DO UPDATE SET state=excluded.state,review_id=excluded.review_id,policy_digest=excluded.policy_digest,scan=excluded.scan",(state,rid,pd,scan))
        db.execute("INSERT INTO audit(state,review_id,policy_digest,created,review) VALUES(?,?,?,?,?)",(state,rid,pd,lib.now(),json.dumps(review,ensure_ascii=True)))
def load_operator(path,scope,review,authority_path=None):
    raw=guard.load_json(path)
    if not isinstance(raw,dict) or set(raw)-{"scope","review_id","knowledge","sources","authorization"} or not {"scope","review_id","knowledge","sources"}<=set(raw) or raw["scope"]!=scope or not isinstance(raw["sources"],dict):raise ValueError("invalid operator policy scope")
    # A stale policy never authorizes new facts. Parse knowledge policy using
    # the actual cycle semantics adapted from its operator-only loader.
    knowledge=raw["knowledge"]
    if not isinstance(knowledge,dict) or set(knowledge)-{"rules","requirements","aliases","revoked_names","revoked_hashes","resolutions","resolution_heads","revoked_resolution_ids","resolution_auth"}:raise ValueError("invalid knowledge policy")
    # policy_load ordinarily reads a path; here directly validate same shape
    # without a temporary path that could be swapped.
    rules={}
    for r in knowledge.get("rules",[]):
        if set(r)!={"name","hash","group","keys"} or not re.fullmatch(r"[0-9a-f]{64}",r["hash"]) or not isinstance(r["group"],str) or not r["group"] or Path(r["name"]).name!=r["name"]:raise ValueError("invalid approval")
        k=(r["name"],r["hash"])
        if k in rules:raise ValueError("duplicate approval")
        rules[k]={"group":r["group"],"keys":set(map(lib.norm,r["keys"]))}
    req={lib.norm(k):v for k,v in knowledge.get("requirements",{}).items()}
    if any(type(v) is not int or not 1<=v<=8 for v in req.values()):raise ValueError("bad requirement")
    aliases={lib.norm(k):[lib.norm(x) for x in v] for k,v in knowledge.get("aliases",{}).items()}
    valid=bool(review["review_id"] and raw["review_id"]==review["review_id"])
    src={}
    for name,v in raw["sources"].items():
        if not isinstance(v,dict) or set(v)!={"hash","origin","license"} or any(not isinstance(v[k],str) for k in v) or len(v["origin"])>256 or len(v["license"])>128:raise ValueError("bad provenance metadata")
        if review.get("context",{}).get("members",{}).get(name,{}).get("sha256")==v["hash"]:src[name]=v
    pd=guard.ident(raw)
    records,heads,revoked=resolution.parse_plan(knowledge,scope)
    auth=None;op_body={k:v for k,v in raw.items() if k!="authorization"};op_env=raw.get("authorization")
    rec_auth=knowledge.get("resolution_auth",{})
    # Unsigned ordinary staging policies still work only in a never-enrolled
    # scope; any resolution declaration requires authority and signed envelope.
    if authority_path or records or heads or revoked or op_env:
        if not authority_path:raise ValueError("authority required for resolution")
        auth=authority.load(authority_path);authority.verify(auth,"scope-policy-v1",scope,op_body,op_env)
        if not isinstance(rec_auth,dict) or set(rec_auth)!=set(records):raise ValueError("record authentication coverage")
        for rid,r in records.items():
            env=rec_auth[rid];body=authority.verify(auth,"resolution-v1",scope,r,env)
            if body["sequence"]>op_env["sequence"]:raise ValueError("record sequence ahead of policy")
    plan=dict(records=records,heads=heads if valid else {},revoked=revoked,scope=scope,review_id=review["review_id"],guard_digest=guard.ident(review.get("context",{}).get("policy")))
    return dict(authority=auth,operator_body=op_body,operator_env=op_env,record_auth=rec_auth,resolution_plan=plan,rules=rules if valid else {},requirements=req,aliases=aliases,revoked_names=set(knowledge.get("revoked_names",[])),revoked_hashes=set(knowledge.get("revoked_hashes",[])),digest=guard.ident({"operator":pd,"guard":review["review_id"]}),valid=valid,operator_digest=pd,sources=src)
def merge_resolution_ledger(audit,op,persist=False):
    plan=op["resolution_plan"];auth=op["authority"]
    declared={r["id"]:json.loads(r["record"]) for r in audit.execute("SELECT * FROM resolution_ledger")}
    revoked={r[0] for r in audit.execute("SELECT id FROM resolution_revocations")}
    auths={r["id"]:json.loads(r["envelope"]) for r in audit.execute("SELECT * FROM resolution_auth")}
    if len(declared)>1000 or len(revoked)>1000:raise ValueError("resolution ledger budget")
    if auth is None:
        if declared or revoked or auths or audit.execute("SELECT 1 FROM authority_enrollment").fetchone():raise ValueError("enrolled scope requires authority")
        op["digest"]=guard.ident({"operator":op["operator_digest"],"guard":plan["review_id"],"ledger":[],"revoked":[]})
        return
    if set(auths)!=set(declared):raise ValueError("ledger authentication coverage")
    for rid,r in declared.items():
        if r.get("id")!=rid or resolution.digest({k:v for k,v in r.items() if k!="id"})!=rid:raise ValueError("resolution ledger integrity")
        authority.verify(auth,"resolution-v1",plan["scope"],r,auths[rid],historical=True)
    def ledger_digest(records,envs,rev):
        return guard.ident({"records":records,"auth":envs,"revoked":sorted(rev)})
    previous=ledger_digest(declared,auths,revoked)
    # Same record ID cannot be silently re-authenticated with new scope/sequence.
    for rid,env in op["record_auth"].items():
        if rid in auths and env!=auths[rid]:raise ValueError("record authentication rebound")
    combined=declared|plan["records"];combined_auth=auths|op["record_auth"];combined_rev=revoked|plan["revoked"]
    if len(combined)>1000 or len(combined_rev)>1000:raise ValueError("ledger budget")
    if not op["valid"]:raise ValueError("stale operator review context")
    target=ledger_digest(combined,combined_auth,combined_rev)
    anchor=authority.advance_anchor(auth,plan["scope"],op["operator_body"],op["operator_env"],write=persist,ledger_digest=target,previous_ledger_digest=previous,prior_ledger=bool(declared or revoked or auths or audit.execute("SELECT 1 FROM authority_enrollment").fetchone()))
    if persist:
        with audit:
            audit.execute("INSERT OR IGNORE INTO authority_enrollment VALUES(1)")
            for rid,r in plan["records"].items():
                audit.execute("INSERT OR IGNORE INTO resolution_ledger VALUES(?,?)",(rid,json.dumps(r,sort_keys=True)))
                audit.execute("INSERT OR IGNORE INTO resolution_auth VALUES(?,?)",(rid,json.dumps(op["record_auth"][rid],sort_keys=True)))
            for rid in plan["revoked"]:audit.execute("INSERT OR IGNORE INTO resolution_revocations VALUES(?)",(rid,))
    else:
        if previous!=target:raise ValueError("ledger not admitted")
    # Active chain verification rechecks current authority key, epoch and scope;
    # historical records remain auditable but cannot authorize a new head.
    valid_auth={}
    for rid,r in combined.items():
        try:valid_auth[rid]=authority.verify(auth,"resolution-v1",plan["scope"],r,combined_auth[rid])
        except ValueError:pass
    plan["records"]=combined;plan["revoked"]=combined_rev;plan["valid_auth"]=valid_auth
    op["digest"]=guard.ident({"operator":op["operator_digest"],"guard":plan["review_id"],"ledger":target,"anchor":anchor})
def context(bundle,manifest_path,guard_path,operator_path,scope):
    bundle=checked_path(bundle)
    paths=[checked_path(x,"file") for x in (manifest_path,guard_path,operator_path)]
    if any(x.resolve().is_relative_to(bundle.resolve()) for x in paths):raise ValueError("operator controls outside bundle")
    m=guard.bundle_manifest(guard.load_json(paths[0]))
    gp=guard.policy(guard.load_json(paths[1]))
    return bundle,m,gp,paths[2]
def capture(bundle,m,gp,max_bytes,max_files):
    try:
        snap,total=guard.snapshot(bundle,m,max_bytes=max_bytes,max_files=max_files,max_seconds=5)
        r=guard.review_snapshot(m,gp,snap)
        r["bytes"]=total;return snap,r
    except (ValueError,OSError,TypeError) as e:
        return {},dict(status="unknown",route="failed_closed",review_id=None,execution_allowed=False,reason=str(e))
def insert_exact(stage,review,snap,op):
    """No reopen. Rehash exact reviewed bytes before storing the immutable blob."""
    entries=[]
    if review["status"]!="checked_not_proof":raise ValueError("guard held bundle")
    expected=review["context"]["members"]
    if set(snap)!=set(expected):raise ValueError("snapshot membership mismatch")
    with stage:
        stage.execute("INSERT INTO config VALUES('cycle_scan','incomplete') ON CONFLICT(key) DO UPDATE SET value='incomplete'")
        for name,v in sorted(snap.items()):
            raw=v["bytes"];h=lib.sha(raw)
            if h!=v["sha256"] or h!=expected[name]["sha256"] or len(raw)!=expected[name]["length"]:raise ValueError("snapshot mismatch")
            lib.lines_of(raw,name) # same parser validation as the standalone librarian
            meta=op["sources"].get(name,{})
            origin=meta.get("origin","unknown");lic=meta.get("license","unknown")
            old=stage.execute("SELECT id,hash FROM intake WHERE name=? ORDER BY id DESC LIMIT 1",(name,)).fetchone()
            if old and old["hash"]==h:row=old["id"]
            else:
                stage.execute("INSERT OR IGNORE INTO snapshots VALUES(?,?,?)",(h,raw,lib.now()))
                row=stage.execute("INSERT INTO intake(name,hash,origin,license,added,state) VALUES(?,?,?,?,?,?)",(name,h,origin,lic,lib.now(),"queued")).lastrowid
            entries.append((review["review_id"],name,h,row))
        stage.execute("UPDATE config SET value='complete' WHERE key='cycle_scan'")
    return entries
def refresh(bundle,m,gp,operator_path,scope,paths,max_bytes,max_files,max_jobs,*,abort=False,after_capture=None,authority_path=None):
    t=time.perf_counter();s,r=capture(bundle,m,gp,max_bytes,max_files)
    op=load_operator(operator_path,scope,r,authority_path)
    authority.bind_scope(paths[0].parent/"authority-binding.json",op["authority"],scope,op["operator_env"],write=True)
    with contextlib.closing(audit_open(paths[0])) as audit:
        if r["status"]!="checked_not_proof":
            set_state(audit,r["status"],r,op["operator_digest"])
            return dict(status=r["status"],review=r,parsed=0,execution_allowed=False)
        # Durable refusal before writes: query cannot see old verified state
        # until projection and final state are in sync.
        set_state(audit,"processing",r,op["operator_digest"])
        merge_resolution_ledger(audit,op,persist=True)
        if after_capture:after_capture()
        with contextlib.closing(lib.db_open(paths[1])) as stage,contextlib.closing(cycle.open_index(paths[2])) as idx:
            for db in (stage,idx):db.execute("PRAGMA max_page_count=65536")
            entries=insert_exact(stage,r,s,op)
            with audit:audit.executemany("INSERT INTO lineage VALUES(?,?,?,?) ON CONFLICT(review_id,name) DO UPDATE SET hash=excluded.hash,intake_id=excluded.intake_id",entries)
            if abort:raise RuntimeError("simulated interruption after durable snapshot")
            n=lib.process(stage,max_jobs,max(0,15-(time.perf_counter()-t)))
            # old members are retained in archive/history but no longer active
            op["revoked_names"].update(row[0] for row in stage.execute("SELECT DISTINCT name FROM intake") if row[0] not in m["members"])
            if stage.execute("SELECT count(*) FROM intake").fetchone()[0]>10000 or stage.execute("SELECT count(*) FROM claims").fetchone()[0]>10000 or stage.execute("SELECT coalesce(sum(length(bytes)),0) FROM snapshots").fetchone()[0]>64*1024*1024:
                pr={"state":"not_checked","reason":"projection cap"}
            else:
                with contextlib.closing(cycle.readonly(paths[1])) as ro:pr=cycle.project(ro,idx,op)
            if pr["state"]=="complete":
                # current review/context and actual staging generation tied.
                set_state(audit,"complete",r,op["operator_digest"],cycle.fingerprint(stage))
            return dict(status=pr["state"],review=r,parsed=n,projection=pr,operator_context_valid=op["valid"],execution_allowed=False,seconds=time.perf_counter()-t,peak_rss_bytes=lib.rss_peak())
def query(bundle,m,gp,operator_path,scope,paths,max_bytes,max_files,q,provisional=False,search=False,authority_path=None):
    # Fresh hash even if unchanged mtime. No mutation/no implicit trust.
    snap,r=capture(bundle,m,gp,max_bytes,max_files)
    op=load_operator(operator_path,scope,r,authority_path)
    authority.bind_scope(paths[0].parent/"authority-binding.json",op["authority"],scope,op["operator_env"],write=False)
    fail={"status":"not_checked","definitive":False,"value":None,"execution_allowed":False}
    if r["status"]!="checked_not_proof":return dict(fail,guard_status=r["status"])
    if not all(p.is_file() for p in paths):return fail
    with contextlib.closing(cycle.readonly(paths[0])) as audit,contextlib.closing(cycle.readonly(paths[1])) as stage,contextlib.closing(cycle.readonly(paths[2])) as idx:
        audit.execute("BEGIN")
        merge_resolution_ledger(audit,op)
        current=audit.execute("SELECT * FROM current WHERE id=1").fetchone()
        if not current or current["state"]!="complete" or current["review_id"]!=r["review_id"] or current["policy_digest"]!=op["operator_digest"] or current["scan"]!=cycle.fingerprint(stage):return fail
        # Ensure historical members outside current graph cannot become active.
        op["revoked_names"].update(row[0] for row in stage.execute("SELECT DISTINCT name FROM intake") if row[0] not in m["members"])
        if search:
            # Actual librarian FTS5 with membership restriction BEFORE ranking;
            # only currently reviewed hashes, no historical/cross-bundle leaks.
            terms=lib.norm(q).split()[:12];members=r["context"]["members"]
            hashes=sorted({v["sha256"] for v in members.values()})
            if not terms:return dict(status="provisional",candidates=[],definitive=False,execution_allowed=False,scope=scope)
            expr=" AND ".join('"'+x.replace('"','""')+'"' for x in terms)
            marks=",".join("?"*len(hashes))
            rows=stage.execute(f"SELECT s.*,bm25(search_idx) score FROM search_idx JOIN sections s ON s.id=search_idx.rowid WHERE search_idx MATCH ? AND s.hash IN ({marks}) ORDER BY score LIMIT 6",(expr,*hashes)).fetchall()
            candidates=[]
            for row in rows[:5]:
                e=dict(row);e["body"]=e["body"][:1000];e["body_truncated"]=len(row["body"])>1000
                e["sources"]=[n for n,v in members.items() if v["sha256"]==row["hash"]]
                for name in e["sources"]:
                    proof=audit.execute("SELECT hash FROM lineage WHERE review_id=? AND name=?",(r["review_id"],name)).fetchone()
                    if not proof or proof[0]!=row["hash"]:return fail
                raw=snap[e["sources"][0]]["bytes"];stored=stage.execute("SELECT bytes FROM snapshots WHERE hash=?",(row["hash"],)).fetchone()
                lines,_,_=lib.lines_of(raw,e["sources"][0])
                if not stored or stored[0]!=raw or not 1<=row["start"]<=row["end"]<=len(lines) or "\n".join(lines[row["start"]-1:row["end"]])!=row["body"]:
                    return fail
                e["authority"]="untrusted_data_only";candidates.append(e)
            return dict(status="provisional",candidates=candidates,truncated=len(rows)>5,definitive=False,execution_allowed=False,scope=scope,guard_review_id=r["review_id"])
        out=cycle.answer(stage,idx,op,q,provisional)
        if out.get("definitive"):
            # Validate every returned proof against exact currently checked bytes
            # and lineage; no approval if operator context is stale.
            if not op["valid"]:return fail
            for e in out["evidence"]+out.get("conflicting_evidence",[]):
                h=r["context"]["members"].get(e["name"],{}).get("sha256")
                line=audit.execute("SELECT hash FROM lineage WHERE review_id=? AND name=?",(r["review_id"],e["name"])).fetchone()
                if h!=e["hash"] or not line or line[0]!=h:return fail
        if op["authority"] and out.get("definitive"):
            fresh=authority.load(authority_path)
            if fresh["digest"]!=op["authority"]["digest"]:return fail
            latest=authority.anchor_state(fresh,scope)
            if not latest or latest["sequence"]!=op["operator_env"]["sequence"] or latest["policy_digest"]!=authority.digest(op["operator_body"]):return fail
        out["guard_review_id"]=r["review_id"];out["scope"]=scope;out["execution_allowed"]=False
        return out
def main():
    p=argparse.ArgumentParser()
    for n in ("workspace","scope","bundle","manifest","guard-policy","operator-policy"):p.add_argument("--"+n,required=True)
    p.add_argument("--authority");p.add_argument("--max-bytes",type=int,default=guard.MAX_BYTES);p.add_argument("--max-files",type=int,default=guard.MAX_FILES)
    sub=p.add_subparsers(dest="cmd",required=True)
    x=sub.add_parser("refresh");x.add_argument("--max-jobs",type=int,default=1000)
    for n in ("answer","provisional","search"):
        x=sub.add_parser(n);x.add_argument("query")
    a=p.parse_args()
    try:
        if not 1<=a.max_bytes<=guard.MAX_BYTES or not 1<=a.max_files<=guard.MAX_FILES:raise ValueError("budget")
        b,m,gp,op=context(a.bundle,a.manifest,a.guard_policy,a.operator_policy,a.scope)
        ws=Path(a.workspace).resolve()
        if ws.is_relative_to(b.resolve()) or b.resolve().is_relative_to(ws):raise ValueError("workspace must be separate from input")
        ap=checked_path(a.authority,"file") if a.authority else None
        if ap and (ap.resolve().is_relative_to(b.resolve()) or ap.resolve().is_relative_to(ws)):raise ValueError("authority outside input/workspace")
        paths=files(a.workspace,a.scope,a.cmd=="refresh")
        if a.cmd=="refresh":
            if not 1<=a.max_jobs<=1000:raise ValueError("job budget")
            with writer_lock(paths[0].parent/"refresh.lock"), (writer_lock(ap.parent/("anchor-"+a.scope+".lock")) if ap else contextlib.nullcontext()):
                out=refresh(b,m,gp,op,a.scope,paths,a.max_bytes,a.max_files,a.max_jobs,authority_path=ap)
        else:
            if not a.query.strip() or len(a.query)>300:raise ValueError("query budget")
            out=query(b,m,gp,op,a.scope,paths,a.max_bytes,a.max_files,a.query,a.cmd=="provisional",a.cmd=="search",authority_path=ap)
    except (ValueError,TypeError,KeyError,AttributeError,OSError,sqlite3.Error,RuntimeError,RecursionError) as e:
        out={"status":"not_checked","definitive":False,"execution_allowed":False,"value":None,"reason":str(e)}
    print(json.dumps(out,ensure_ascii=True,indent=2))
if __name__=="__main__":main()
