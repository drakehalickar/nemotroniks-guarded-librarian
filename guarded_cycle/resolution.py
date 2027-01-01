"""Local operator-declared conflict resolution prototype, not signed authorization."""
import json,hashlib,re
def digest(x):return hashlib.sha256(json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()).hexdigest()
def refs(evidence):
    return sorted([{"name":e["name"],"hash":e["hash"],"line":e["line"],"value":e["value"]} for e in evidence],key=lambda e:(e["name"],e["hash"],e["line"],e["value"]))
def refset(rows):return {json.dumps(x,sort_keys=True,ensure_ascii=True) for x in rows}
def make_record(scope,review_id,guard_digest,key,value,evidence,supersedes=None):
    body=dict(scope=scope,review_id=review_id,guard_digest=guard_digest,key=key,value=value,refs=refs(evidence),supersedes=supersedes)
    return dict(body,id=digest(body))
def parse_plan(knowledge,scope):
    records={};heads=knowledge.get("resolution_heads",{});revoked=knowledge.get("revoked_resolution_ids",[])
    if not isinstance(heads,dict) or not isinstance(revoked,list) or len(heads)>100 or len(revoked)>100:raise ValueError("resolution plan budget")
    if not isinstance(knowledge.get("resolutions",[]),list) or len(knowledge.get("resolutions",[]))>100:raise ValueError("resolution record budget")
    for r in knowledge.get("resolutions",[]):
        if not isinstance(r,dict) or set(r)!={"id","scope","review_id","guard_digest","key","value","refs","supersedes"} or r["scope"]!=scope:raise ValueError("invalid resolution")
        body={k:v for k,v in r.items() if k!="id"}
        if digest(body)!=r["id"] or r["id"] in records:raise ValueError("resolution fingerprint")
        if any(not isinstance(r[k],str) or not 1<=len(r[k])<=300 for k in ("key","value")):raise ValueError("resolution claim")
        for k in ("review_id","guard_digest"):
            if not isinstance(r[k],str) or not re.fullmatch("[0-9a-f]{64}",r[k]):raise ValueError("resolution context")
        if r["supersedes"] is not None and not re.fullmatch("[0-9a-f]{64}",r["supersedes"]):raise ValueError("resolution parent")
        if not isinstance(r["refs"],list) or not 2<=len(r["refs"])<=128:raise ValueError("resolution refs")
        for e in r["refs"]:
            if set(e)!={"name","hash","line","value"} or not re.fullmatch("[0-9a-f]{64}",e["hash"]) or type(e["line"]) is not int or e["line"]<1 or not isinstance(e["name"],str) or not isinstance(e["value"],str):raise ValueError("resolution reference")
        if len(refset(r["refs"]))!=len(r["refs"]):raise ValueError("duplicate reference")
        records[r["id"]]=r
    if any(not isinstance(k,str) or not isinstance(v,str) or v not in records or records[v]["key"]!=k for k,v in heads.items()):raise ValueError("explicit head must be supplied in current plan")
    if any(not isinstance(x,str) or not re.fullmatch("[0-9a-f]{64}",x) for x in revoked):raise ValueError("revocation id")
    return records,heads,set(revoked)
def choose(policy,key,evidence,independent_count):
    """Return a selected value only after all head and ancestor checks.
    Ancestors may have earlier bundle membership, but their exact evidence
    must still be active and authorized under the current rule context.
    """
    plan=policy.get("resolution_plan",{})
    head=plan.get("heads",{}).get(key)
    if not head:return None
    records=plan.get("records",{});revoked=plan.get("revoked",set())
    if not policy.get("valid") or head in revoked:return None
    if any(r["supersedes"]==head for r in records.values()):return None # never reactivate a superseded head
    current=refset(refs(evidence));chain=[];seen=set();rid=head;prior_sequence=None
    while rid is not None:
        if rid in seen or rid in revoked or len(chain)>=16:return None
        seen.add(rid);r=records.get(rid)
        auth=plan.get("valid_auth",{}).get(rid)
        if not auth or (prior_sequence is not None and auth["sequence"]>=prior_sequence):return None
        prior_sequence=auth["sequence"]
        if not r or digest({k:v for k,v in r.items() if k!="id"})!=rid or r["scope"]!=plan["scope"] or r["key"]!=key or r["guard_digest"]!=plan["guard_digest"]:return None
        expected=refset(r["refs"])
        if not expected<=current:return None # revoked/missing ancestor evidence
        if rid==head and (expected!=current or r["review_id"]!=plan["review_id"]):return None
        selection=[e for e in evidence if e["value"]==r["value"] and refset(refs([e]))<=expected]
        if independent_count(selection,policy["requirements"].get(key,1))<policy["requirements"].get(key,1):return None
        chain.append(rid);rid=r["supersedes"]
    return {"value":records[head]["value"],"id":head,"chain":chain,"authority":"local HMAC-authenticated operator resolution; not objective truth or public signature"}
