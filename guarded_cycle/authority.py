"""Local HMAC authority laboratory; shared secrets, NOT public signatures.
Trust root and anchor are protected by the local operator/OS boundary.
"""
import hashlib,hmac,json,os,re,tempfile
from pathlib import Path
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def digest(x):return hashlib.sha256(canonical(x)).hexdigest()
def mac(secret,domain,body):return hmac.new(secret,domain.encode()+b"\0"+canonical(body),hashlib.sha256).hexdigest()
def load(path):
    p=Path(path)
    if p.stat().st_size>65536:raise ValueError("authority budget")
    x=json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(x,dict) or set(x)!={"epoch","keys"} or type(x["epoch"]) is not int or x["epoch"]<1 or not isinstance(x["keys"],dict) or not 1<=len(x["keys"])<=16:raise ValueError("authority format")
    keys={};pub={}
    for kid,k in x["keys"].items():
        if not re.fullmatch(r"[a-z0-9-]{1,40}",kid) or set(k)!={"secret_hex","scopes","revoked"} or type(k["revoked"]) is not bool or not isinstance(k["scopes"],list) or not 1<=len(k["scopes"])<=100 or not all(isinstance(s,str) and re.fullmatch(r"[a-z][a-z0-9-]{0,39}",s) for s in k["scopes"]):raise ValueError("authority key format")
        sec=bytes.fromhex(k["secret_hex"])
        if len(sec)!=32:raise ValueError("authority key length")
        keys[kid]=dict(secret=sec,scopes=set(k["scopes"]),revoked=k["revoked"])
        pub[kid]=dict(commitment=hashlib.sha256(sec).hexdigest(),scopes=sorted(set(k["scopes"])),revoked=k["revoked"])
    return dict(epoch=x["epoch"],keys=keys,digest=digest(dict(epoch=x["epoch"],keys=pub)),path=p.resolve())
def identify(auth,kid,scope,*,historical=False):
    k=auth["keys"].get(kid)
    if not k or (not historical and (k["revoked"] or scope not in k["scopes"])):raise ValueError("authority key not authorized")
    return k["secret"]
def sign(auth,domain,kid,scope,sequence,payload):
    # operator/test helper, no signing endpoint on guarded CLI
    if type(sequence) is not int or sequence<1:raise ValueError("sequence")
    body=dict(key_id=kid,scope=scope,sequence=sequence,authority_digest=auth["digest"],epoch=auth["epoch"],payload_digest=digest(payload))
    return dict(body,mac=mac(identify(auth,kid,scope),domain,body))
def verify(auth,domain,scope,payload,envelope,*,historical=False):
    if not isinstance(envelope,dict) or set(envelope)!={"key_id","scope","sequence","authority_digest","epoch","payload_digest","mac"}:raise ValueError("missing authentication")
    body={k:v for k,v in envelope.items() if k!="mac"}
    if body["scope"]!=scope or body["payload_digest"]!=digest(payload) or type(body["sequence"]) is not int or body["sequence"]<1 or type(body["epoch"]) is not int or (not historical and (body["authority_digest"]!=auth["digest"] or body["epoch"]!=auth["epoch"])):raise ValueError("auth context mismatch")
    key=identify(auth,body["key_id"],scope,historical=historical)
    tag=mac(key,domain,body)
    if not isinstance(envelope["mac"],str) or not hmac.compare_digest(tag,envelope["mac"]):raise ValueError("authentication failed")
    return body
def anchor_path(auth,scope):return auth["path"].parent/("anchor-"+scope+".json")
def anchor_state(auth,scope):
    p=anchor_path(auth,scope)
    if not p.exists():return None
    if p.is_symlink() or getattr(p.lstat(),"st_file_attributes",0)&1024 or p.stat().st_nlink!=1 or p.stat().st_size>8192:raise ValueError("invalid anchor")
    x=json.loads(p.read_text(encoding="utf-8"))
    if set(x)!={"payload","envelope"}:raise ValueError("anchor format")
    data=x["payload"];body=verify(auth,"anchor-v1",scope,data,x["envelope"],historical=True)
    if data["sequence"]!=body["sequence"] or data["scope"]!=scope:raise ValueError("anchor sequence binding")
    return data
def advance_anchor(auth,scope,operator_body,operator_env,*,write,ledger_digest,previous_ledger_digest,prior_ledger=False):
    payload=dict(scope=scope,sequence=operator_env["sequence"],policy_digest=digest(operator_body),authority_digest=auth["digest"],epoch=auth["epoch"],ledger_digest=ledger_digest)
    prior=anchor_state(auth,scope)
    if prior:
        if payload["sequence"]<prior["sequence"] or payload["epoch"]<prior["epoch"] or (payload["sequence"]==prior["sequence"] and payload!=prior):raise ValueError("authority replay or rollback")
        if payload==prior:
            if not write and previous_ledger_digest!=ledger_digest:raise ValueError("ledger rollback or tamper")
            return payload
        if previous_ledger_digest!=prior.get("ledger_digest"):raise ValueError("old ledger rollback or tamper")
    elif prior_ledger:raise ValueError("missing monotonic anchor")
    if not write:raise ValueError("operator sequence not admitted")
    env=sign(auth,"anchor-v1",operator_env["key_id"],scope,payload["sequence"],payload)
    p=anchor_path(auth,scope)
    # Atomic replace with OS flush; no hardware-backed monotonicity. Same
    # authority-root files must be protected from rollback by operator.
    fd,n=tempfile.mkstemp(prefix=".anchor-",dir=p.parent)
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as f:
            json.dump(dict(payload=payload,envelope=env),f);f.flush();os.fsync(f.fileno())
        os.replace(n,p)
    finally:
        if os.path.exists(n):os.unlink(n)
    return payload
def bind_scope(path,auth,scope,env,*,write):
    """Durable authority enrollment outside the three archive DBs.
    Reject omission/different root after DB-only rollback. Still OS-trusted.
    """
    p=Path(path)
    if p.exists():
        if auth is None:raise ValueError("authority binding requires trust root")
        if p.is_symlink() or getattr(p.lstat(),"st_file_attributes",0)&1024 or p.stat().st_nlink!=1 or p.stat().st_size>8192:raise ValueError("binding file")
        record=json.loads(p.read_text(encoding="utf-8"))
        payload=record["payload"];verify(auth,"scope-binding-v1",scope,payload,record["envelope"],historical=True)
        if payload!=dict(scope=scope,authority_path_hash=hashlib.sha256(str(auth["path"]).encode()).hexdigest()):raise ValueError("different authority root")
    elif auth is not None:
        if not write:raise ValueError("authority binding not admitted")
        payload=dict(scope=scope,authority_path_hash=hashlib.sha256(str(auth["path"]).encode()).hexdigest())
        record=dict(payload=payload,envelope=sign(auth,"scope-binding-v1",env["key_id"],scope,env["sequence"],payload))
        fd,n=tempfile.mkstemp(prefix=".binding-",dir=p.parent)
        try:
            with os.fdopen(fd,"w",encoding="utf-8") as f:
                json.dump(record,f);f.flush();os.fsync(f.fileno())
            os.replace(n,p)
        finally:
            if os.path.exists(n):os.unlink(n)
