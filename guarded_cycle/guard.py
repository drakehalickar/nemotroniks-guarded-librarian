"""Synthetic marker-review laboratory. No execution, network or malware signatures."""
import argparse, hashlib, itertools, json, os, re, stat, time
from pathlib import Path

MAX_FILES=64
MAX_BYTES=1024*1024
MAX_FILE=128*1024
MARKERS={f"MARKER_{x}" for x in ("AMBER","BLUE","CYAN","DUNE","EMBER","FROST","GREEN","HAZE")}
MARKER_RE=re.compile(r"\bMARKER_[A-Z0-9_]{1,40}\b")
RULES=[(x,) for x in MARKERS]+list(itertools.combinations(sorted(MARKERS),2))
def digest(b):return hashlib.sha256(b).hexdigest()
def canonical(o):return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def ident(o):return digest(canonical(o))
def load_json(path,max_bytes=MAX_FILE):
    p=Path(path); st=p.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or getattr(st,"st_file_attributes",0)&1024:raise ValueError("regular input required")
    with p.open("rb") as f:
        raw=f.read(max_bytes+1)
        if not os.path.samestat(st,os.fstat(f.fileno())):raise ValueError("changed input")
    if len(raw)>max_bytes:raise ValueError("metadata budget")
    return json.loads(raw.decode("utf-8"))
def policy(obj):
    if not isinstance(obj,dict) or set(obj)!={"version","rules"} or not isinstance(obj["rules"],list) or len(obj["rules"])>36 or not isinstance(obj["version"],str) or not obj["version"] or len(obj["version"])>80:raise ValueError("invalid operator policy")
    approved=[]
    for r in obj["rules"]:
        if not isinstance(r,list) or len(r) not in (1,2) or any(not isinstance(x,str) or x not in MARKERS for x in r) or len(set(r))!=len(r):raise ValueError("invalid inert rule")
        approved.append(sorted(r))
    return {"version":obj["version"],"rules":sorted({tuple(x) for x in approved})}
def bundle_manifest(obj):
    if not isinstance(obj,dict) or set(obj)!={"members","edges"}:raise ValueError("invalid bundle manifest")
    names=obj["members"]
    if not isinstance(names,list) or not 1<=len(names)<=MAX_FILES or not all(isinstance(x,str) for x in names) or len(set(names))!=len(names):raise ValueError("member budget/duplicate")
    for n in names:
        if not isinstance(n,str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,60}\.txt",n):raise ValueError("only explicit simple .txt names")
    edges=[]
    if not isinstance(obj["edges"],list) or len(obj["edges"])>256:raise ValueError("edge budget")
    for e in obj["edges"]:
        if not isinstance(e,list) or len(e)!=2 or e[0] not in names or e[1] not in names or e[0]==e[1]:raise ValueError("invalid dependency")
        edges.append(sorted(e))
    return {"members":sorted(names),"edges":sorted({tuple(x) for x in edges})}
def snapshot(root,manifest,max_bytes=MAX_BYTES,max_files=MAX_FILES,max_seconds=5):
    start=time.perf_counter();root=Path(root)
    st=root.lstat()
    if not stat.S_ISDIR(st.st_mode) or getattr(st,"st_file_attributes",0)&1024:raise ValueError("bundle must be regular directory")
    root=root.resolve(strict=True)
    if len(manifest["members"])>max_files:raise ValueError("member budget")
    result={};total=0
    for n in manifest["members"]:
        if time.perf_counter()-start>=max_seconds:raise ValueError("time budget")
        p=root/n;st=p.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or getattr(st,"st_file_attributes",0)&1024:raise ValueError("linked/nonregular member")
        if st.st_size>MAX_FILE or st.st_size+total>max_bytes:raise ValueError("byte budget")
        with p.open("rb") as f:
            opened=os.fstat(f.fileno())
            if not os.path.samestat(st,opened):raise ValueError("changed member")
            raw=f.read(min(MAX_FILE+1,max_bytes-total+1))
            after=os.fstat(f.fileno())
        if len(raw)!=st.st_size or st.st_mtime_ns!=after.st_mtime_ns or after.st_size!=st.st_size or len(raw)+total>max_bytes:raise ValueError("unstable member")
        total+=len(raw)
        result[n]={"sha256":digest(raw),"bytes":raw}
    return result,total
def groups(manifest):
    adj={n:set() for n in manifest["members"]}
    for a,b in manifest["edges"]:adj[a].add(b);adj[b].add(a)
    out=[]
    while adj:
        todo=[next(iter(adj))];seen=set()
        while todo:
            a=todo.pop()
            if a in seen:continue
            seen.add(a);todo.extend(adj[a]-seen)
        out.append(sorted(seen))
        for a in seen:del adj[a]
    return sorted(out)
def review_snapshot(manifest,pol,snap,*,force_deep=False):
    # exact snapshot bytes used by both passes; no re-opening during review.
    marks={};unknown=[]
    routed=False
    for n,v in snap.items():
        b=v["bytes"]
        if b"MARKER_" in b or b"\x00" in b or any(i>=128 or (i<32 and i not in (9,10,13)) for i in b):routed=True
        # ascii plain text controls only; Unicode/invalid is unknown, not clean.
    if force_deep:routed=True
    if routed:
        for n,v in snap.items():
            try:
                text=v["bytes"].decode("utf-8-sig")
                if any((ord(c)<32 and c not in "\t\n\r") or 127<=ord(c)<=159 for c in text):raise ValueError()
            except (UnicodeError,ValueError):unknown.append(n);continue
            found=set(MARKER_RE.findall(text))
            if found-MARKERS or text.count("MARKER_")!=len(MARKER_RE.findall(text)):unknown.append(n)
            marks[n]=found & MARKERS
    else:
        marks={n:set() for n in snap}
    hits=[]
    for group in groups(manifest):
        present=set().union(*(marks.get(n,set()) for n in group))
        for rule in pol["rules"]:
            if set(rule)<=present:
                hits.append({"rule":list(rule),"members":{n:sorted(set(rule)&marks.get(n,set())) for n in group if set(rule)&marks.get(n,set())}})
    status="quarantine" if hits else "unknown" if unknown else "checked_not_proof"
    body={"policy":pol,"manifest":manifest,"members":{n:{"sha256":v["sha256"],"length":len(v["bytes"])} for n,v in sorted(snap.items())}}
    return {"status":status,"route":"deep" if routed else "prefilter_clear","hits":hits,"unknown_members":unknown,"authority":"none","execution_allowed":False,"context":body,"review_id":ident(body)}
def review(root,manifest,pol,**limits):
    t=time.perf_counter()
    try:
        snap,total=snapshot(root,manifest,**limits);r=review_snapshot(manifest,pol,snap);r["bytes"]=total
    except (OSError,ValueError,TypeError,UnicodeError) as exc:
        r={"status":"unknown","route":"failed_closed","reason":str(exc),"authority":"none","execution_allowed":False,"review_id":None}
    r["seconds"]=time.perf_counter()-t
    return r
def check_review(root,manifest,pol,record,**limits):
    if not isinstance(record,dict):return {"status":"stale_or_invalid","valid":False,"execution_allowed":False}
    current=review(root,manifest,pol,**limits)
    # Validity means same reviewed context and same result, never permission.
    match=bool(current["review_id"] and record.get("review_id")==current["review_id"] and ident(record.get("context"))==current["review_id"] and all(canonical(record.get(k))==canonical(current[k]) for k in ("status","hits","unknown_members","route","authority","execution_allowed")))
    return {"status":"same_review_context" if match else "stale_or_invalid","valid":match,"current":current,"execution_allowed":False}
def learning(old,records,verified,new_version,approved):
    """Only operator label manifest; sample refs hash-bound. Development cases only.
    Candidate rules must hit >=2 risk dev and zero clean dev; explicit approval
    required for rule version. No document labels are parsed."""
    if not approved or not isinstance(new_version,str) or new_version==old["version"]:raise ValueError("explicit operator rule approval/version required")
    if not isinstance(verified,list) or not 1<=len(verified)<=100:raise ValueError("label budget")
    seen={}; labeled=[]
    for item in verified:
        if set(item)!={"case","review_id","label"} or item["label"] not in ("risk","clean"):raise ValueError("invalid operator label")
        case=item["case"];row=records.get(case)
        if not row or row["review_id"]!=item["review_id"]:raise ValueError("label not bound to reviewed snapshot")
        key=row["sample_key"]
        if key in seen and seen[key]!=item["label"]:raise ValueError("conflicting labels")
        if key in seen:continue
        seen[key]=item["label"];labeled.append((row["groups"],item["label"]))
    prior=set(tuple(r) for r in old["rules"])
    candidates=[]
    for rule in sorted(RULES):
        if rule in prior:continue
        hits=[label for parts,label in labeled if any(set(rule)<=set(part) for part in parts)]
        if hits.count("risk")>=2 and hits.count("clean")==0:
            candidates.append(rule)
    # Do not add redundant supersets of accepted single marker rules.
    new=prior|set(candidates)
    new={r for r in new if len(r)==1 or not any((x,) in new for x in r)}
    return policy({"version":new_version,"rules":[list(r) for r in sorted(new)]})
def feature_record(manifest,pol,snap):
    r=review_snapshot(manifest,pol,snap)
    marks={n:set(MARKER_RE.findall(v["bytes"].decode("ascii")))&MARKERS for n,v in snap.items()}
    parts=groups(manifest)
    r["groups"]=[sorted(set().union(*(marks[n] for n in group))) for group in parts]
    # Renaming a byte-identical sample or rearranging links within the same
    # connected component does not manufacture additional training support.
    r["sample_key"]=ident(sorted(sorted({snap[n]["sha256"] for n in group}) for group in parts))
    return r
def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest="cmd",required=True)
    for name in ("review","validate"):
        s=sub.add_parser(name);s.add_argument("--bundle",required=True);s.add_argument("--manifest",required=True);s.add_argument("--policy",required=True);s.add_argument("--max-bytes",type=int,default=MAX_BYTES);s.add_argument("--max-files",type=int,default=MAX_FILES);s.add_argument("--max-seconds",type=float,default=5)
        if name=="validate":s.add_argument("--record",required=True)
    s=sub.add_parser("learn");s.add_argument("--policy",required=True);s.add_argument("--development",required=True);s.add_argument("--labels",required=True);s.add_argument("--version",required=True);s.add_argument("--approve",action="store_true")
    a=p.parse_args()
    try:
        if a.cmd=="learn":
            old=policy(load_json(a.policy));dev=load_json(a.development); labels=load_json(a.labels)
            # Recompute features from actual explicit development bundles; never
            # trust feature fields or claims embedded in documents.
            if not isinstance(dev,dict) or len(dev)>100:raise ValueError("development budget")
            records={}
            for case,d in dev.items():
                if set(d)!={"bundle","manifest"}:raise ValueError("development record")
                m=bundle_manifest(load_json(d["manifest"]));snap,_=snapshot(d["bundle"],m)
                records[case]=feature_record(m,old,snap)
            out=learning(old,records,labels,a.version,a.approve)
        else:
            if not 1<=a.max_bytes<=MAX_BYTES or not 1<=a.max_files<=MAX_FILES or not 0<a.max_seconds<=30:raise ValueError("invalid budget")
            pol=policy(load_json(a.policy));m=bundle_manifest(load_json(a.manifest))
            limits=dict(max_bytes=a.max_bytes,max_files=a.max_files,max_seconds=a.max_seconds)
            out=review(a.bundle,m,pol,**limits) if a.cmd=="review" else check_review(a.bundle,m,pol,load_json(a.record),**limits)
    except (OSError,TypeError,ValueError,KeyError,AttributeError,UnicodeError) as exc:
        out={"status":"unknown","reason":str(exc),"authority":"none","execution_allowed":False}
    print(json.dumps(out,ensure_ascii=True,indent=2))
if __name__=="__main__":main()
