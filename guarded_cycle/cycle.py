import argparse, contextlib, hashlib, json, sqlite3, re, time, os, difflib
from pathlib import Path
import librarian as lib
import resolution
def readonly(path):
    c=sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True);c.row_factory=sqlite3.Row;return c
def policy_load(path,inbox=None):
    p=Path(path).resolve()
    if inbox and p.is_relative_to(Path(inbox).resolve()):raise ValueError('operator policy must be outside inbox')
    raw=p.read_bytes()
    if len(raw)>1024*1024:raise ValueError('policy too large')
    obj=json.loads(raw)
    if set(obj)-{'rules','requirements','aliases','revoked_names','revoked_hashes'}:raise ValueError('unknown policy field')
    rules={}
    for r in obj.get('rules',[]):
        if set(r)!={'name','hash','group','keys'} or not re.fullmatch('[0-9a-f]{64}',r['hash']) or not r['group'] or Path(r['name']).name!=r['name']:raise ValueError('invalid source allowlist')
        pair=(r['name'],r['hash'])
        if pair in rules:raise ValueError('duplicate allowlist entry')
        rules[pair]={'group':r['group'],'keys':set(map(lib.norm,r['keys']))}
    req={lib.norm(k):v for k,v in obj.get('requirements',{}).items()}
    if any(not isinstance(v,int) or not 1<=v<=8 for v in req.values()):raise ValueError('bad requirement')
    aliases={lib.norm(k):[lib.norm(x) for x in v] for k,v in obj.get('aliases',{}).items()}
    return dict(rules=rules,requirements=req,aliases=aliases,revoked_names=set(obj.get('revoked_names',[])),revoked_hashes=set(obj.get('revoked_hashes',[])),digest=lib.sha(raw))
SCHEMA="""
CREATE TABLE IF NOT EXISTS meta(id INTEGER PRIMARY KEY CHECK(id=1),generation INTEGER,stage TEXT,policy TEXT);
CREATE TABLE IF NOT EXISTS facts(key TEXT PRIMARY KEY,status TEXT NOT NULL,val TEXT,evidence TEXT NOT NULL,revision INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY,key TEXT,status TEXT,val TEXT,evidence TEXT,revision INTEGER);
CREATE INDEX IF NOT EXISTS history_key ON history(key,revision);
CREATE TABLE IF NOT EXISTS aliases(alias TEXT,key TEXT,PRIMARY KEY(alias,key));
"""
def open_index(path):
    c=sqlite3.connect(path);c.row_factory=sqlite3.Row;c.executescript(SCHEMA);return c
def fingerprint(stage):
    return json.dumps(list(stage.execute("SELECT count(*),coalesce(max(id),0),sum(state='queued') FROM intake").fetchone())+[stage.execute('SELECT count(*) FROM claims').fetchone()[0], (stage.execute("SELECT value FROM config WHERE key='cycle_scan'").fetchone() or ['incomplete'])[0]])
def claim_at(blob,name,line):
    lines,_,_=lib.lines_of(blob,name.lower())
    if not 1<=line<=len(lines):return None
    m=re.fullmatch(r'FACT\s+([^:=]{1,100})\s*=\s*(.{1,200})',lines[line-1])
    return (lib.norm(m[1]),m[2].strip(),lines[line-1]) if m else None
def independent_count(evidence,required):
    # Bipartite matching: no two votes share group or content hash.
    origins={}
    for e in evidence:
        if e['allowed']:origins.setdefault(e['hash'],set()).add(e['source_group'])
    choices={}
    for h,groups in origins.items():
        if len(groups)==1:choices.setdefault(next(iter(groups)),[]).append(h)
    match={}
    def assign(g,seen):
        for h in choices[g]:
            if h in seen:continue
            seen.add(h)
            if h not in match or assign(match[h],seen):match[h]=g;return True
        return False
    for g in sorted(choices):
        assign(g,set())
        if len(match)>=required:break
    return len(match)
def project(stage,index,policy):
    stage.execute('BEGIN')
    fp=fingerprint(stage)
    old=index.execute('SELECT * FROM meta WHERE id=1').fetchone()
    if json.loads(fp)[2] not in (0,None) or json.loads(fp)[4]!='complete':return {'state':'not_checked','queued':json.loads(fp)[2]}
    if old and old['stage']==fp and old['policy']==policy['digest']:return {'state':'complete','generation':old['generation'],'changed':0}
    gen=(old['generation']+1) if old else 1
    # Only latest revision of each exact filename active; no automatic trust inheritance.
    # All active claims retain evidence even when their declarations are untrusted.
    active=stage.execute("""SELECT i.name,i.hash,i.origin,i.license,i.added,c.key,c.val,c.line,s.bytes
      FROM intake i JOIN (SELECT name,max(id) id FROM intake GROUP BY name) latest ON latest.id=i.id
      JOIN claims c ON c.hash=i.hash JOIN snapshots s ON s.hash=i.hash WHERE i.state='processed'""")
    per={}; rows_seen=0
    for row in active:
        rows_seen+=1
        if rows_seen>20000:return {'state':'not_checked','reason':'active evidence cap'}
        if row['name'] in policy['revoked_names'] or row['hash'] in policy['revoked_hashes']:continue
        if lib.sha(row['bytes'])!=row['hash']:raise ValueError('snapshot hash mismatch')
        parsed=claim_at(row['bytes'],row['name'],row['line'])
        if not parsed or parsed[:2]!=(row['key'],row['val']):raise ValueError('source span mismatch')
        rule=policy['rules'].get((row['name'],row['hash']))
        trusted=bool(rule and row['key'] in rule['keys'])
        evidence=dict(name=row['name'],hash=row['hash'],line=row['line'],text=parsed[2],value=row['val'],source_group=rule['group'] if trusted else None,allowed=trusted,origin_declared=row['origin'],license_declared=row['license'])
        per.setdefault(row['key'],[]).append(evidence)
    prior={r['key']:dict(r) for r in index.execute('SELECT * FROM facts')}
    changed=0
    with index:
        for key in sorted(set(per)|set(prior)):
            evidence=sorted(per.get(key,[]),key=lambda e:(e['name'],e['hash'],e['line']))
            values={e['value'] for e in evidence}
            required=policy['requirements'].get(key,1)
            independent=independent_count(evidence,required)
            head=policy.get('resolution_plan',{}).get('heads',{}).get(key)
            if not values:status='revoked';value=None
            elif head:
                selected=resolution.choose(policy,key,evidence,independent_count)
                # An invalid explicit head cannot silently fall through to a
                # normal answer just because one side was revoked.
                status='resolved' if selected and len(values)>1 else 'not_checked'
                value=selected['value'] if status=='resolved' else None
            elif len(values)>1:status='conflict';value=None
            elif independent>=required:status='verified';value=next(iter(values))
            else:status='pending';value=None
            ev=json.dumps(evidence,ensure_ascii=False,sort_keys=True)
            record=(status,value,ev)
            before=prior.get(key)
            if before and record==(before['status'],before['val'],before['evidence']):continue
            index.execute('INSERT INTO facts VALUES(?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET status=excluded.status,val=excluded.val,evidence=excluded.evidence,revision=excluded.revision',(key,*record,gen))
            index.execute('INSERT INTO history(key,status,val,evidence,revision) VALUES(?,?,?,?,?)',(key,*record,gen));changed+=1
        index.execute('DELETE FROM aliases')
        index.executemany('INSERT OR IGNORE INTO aliases VALUES(?,?)',[(a,k) for a,ks in policy['aliases'].items() for k in ks])
        index.execute('INSERT INTO meta VALUES(1,?,?,?) ON CONFLICT(id) DO UPDATE SET generation=excluded.generation,stage=excluded.stage,policy=excluded.policy',(gen,fp,policy['digest']))
    return {'state':'complete','generation':gen,'changed':changed,'statuses':dict(index.execute('SELECT status,count(*) FROM facts GROUP BY status').fetchall())}
def answer(stage,index,policy,query,provisional=False):
    # Read-only connections held open for a stable view. Refuse stale projection.
    stage.execute('BEGIN');index.execute('BEGIN')
    meta=index.execute('SELECT * FROM meta WHERE id=1').fetchone()
    fp=fingerprint(stage)
    if not meta or meta['stage']!=fp or meta['policy']!=policy['digest'] or json.loads(fp)[2] not in (0,None) or json.loads(fp)[4]!='complete':
        return {'status':'not_checked','definitive':False,'value':None}
    key=lib.norm(query)
    aliases=[x[0] for x in index.execute('SELECT key FROM aliases WHERE alias=?',(key,))]
    if index.execute('SELECT 1 FROM facts WHERE key=?',(key,)).fetchone():aliases=list(set(aliases+[key]))
    if len(aliases)>1:return {'status':'ambiguous','candidates':sorted(aliases),'definitive':False,'value':None}
    if not aliases:
        # bounded fuzzy suggestion; never promotes or autochooses.
        allkeys=[x[0] for x in index.execute('SELECT key FROM facts ORDER BY key LIMIT 10001')]
        if len(allkeys)>10000:return {'status':'unknown','definitive':False,'value':None,'fuzzy_budget_exceeded':True}
        suggestions=difflib.get_close_matches(key,allkeys,n=4,cutoff=.82) if len(key)>=7 else []
        return {'status':'candidate_only' if suggestions else 'not_found','candidates':suggestions,'definitive':False,'value':None}
    r=index.execute('SELECT * FROM facts WHERE key=?',(aliases[0],)).fetchone()
    if not r:return {'status':'not_found','definitive':False,'value':None}
    evidence=json.loads(r['evidence'])
    if r['status'] in ('verified','resolved'):
        # independently re-resolve exact span/hash in staging and policy before answering
        for e in evidence:
            blob=stage.execute('SELECT bytes FROM snapshots WHERE hash=?',(e['hash'],)).fetchone()
            if not blob or lib.sha(blob[0])!=e['hash'] or claim_at(blob[0],e['name'],e['line'])!=(r['key'],e['value'],e['text']):
                return {'status':'not_checked','definitive':False,'value':None,'reason':'evidence integrity'}
        # Verify current active membership and exact approval; never trust an index flag alone.
        for e in evidence:
            current=stage.execute("SELECT hash,state FROM intake WHERE name=? ORDER BY id DESC LIMIT 1",(e['name'],)).fetchone()
            rule=policy['rules'].get((e['name'],e['hash']))
            allowed=bool(rule and r['key'] in rule['keys'])
            if not current or current['hash']!=e['hash'] or current['state']!='processed' or e['name'] in policy['revoked_names'] or e['hash'] in policy['revoked_hashes'] or e['allowed']!=allowed or e['source_group']!=(rule['group'] if allowed else None) or (r['status']=='verified' and e['value']!=r['val']):
                return {'status':'not_checked','definitive':False,'value':None,'reason':'approval or active membership'}
        # Closure against all current active staging claims for this key.
        active=stage.execute("SELECT i.name,i.hash,c.line FROM claims c JOIN intake i ON c.hash=i.hash WHERE c.key=? AND i.state='processed' AND i.id=(SELECT max(j.id) FROM intake j WHERE j.name=i.name)",(r['key'],))
        actual={(x['name'],x['hash'],x['line']) for x in active if x['name'] not in policy['revoked_names'] and x['hash'] not in policy['revoked_hashes']}
        if actual!={(e['name'],e['hash'],e['line']) for e in evidence}:
            return {'status':'not_checked','definitive':False,'value':None,'reason':'evidence closure'}
        if r['status']=='resolved':
            selected=resolution.choose(policy,r['key'],evidence,independent_count)
            if not selected or selected['value']!=r['val']:
                return {'status':'not_checked','definitive':False,'value':None,'reason':'resolution closure'}
            return {'status':'resolved','value':r['val'],'key':r['key'],'definitive':True,'evidence':[e for e in evidence if e['allowed'] and e['value']==r['val']],'conflicting_evidence':[e for e in evidence if e['value']!=r['val']],'resolution':selected,'generation':meta['generation'],'scope':'operator-selected conflict outcome; not objective truth'}
        if policy.get('resolution_plan',{}).get('heads',{}).get(r['key']) or independent_count(evidence,policy['requirements'].get(r['key'],1))<policy['requirements'].get(r['key'],1):
            return {'status':'not_checked','definitive':False,'value':None,'reason':'independent evidence'}
        return {'status':'verified','value':r['val'],'key':r['key'],'definitive':True,'evidence':[e for e in evidence if e['allowed']],'generation':meta['generation'],'scope':'operator-approved exact evidence, not objective truth'}
    return {'status':r['status'],'value':None,'key':r['key'],'definitive':False,'evidence':evidence if provisional else [],'generation':meta['generation']}
def main():
    p=argparse.ArgumentParser();p.add_argument('--staging',required=True);p.add_argument('--index',required=True);p.add_argument('--policy',required=True)
    sub=p.add_subparsers(dest='cmd',required=True)
    for c in ('once','watch'):
        x=sub.add_parser(c);x.add_argument('--inbox',required=True);x.add_argument('--max-files',type=int,default=1000);x.add_argument('--max-bytes',type=int,default=8388608);x.add_argument('--max-jobs',type=int,default=1000);x.add_argument('--max-seconds',type=float,default=30);x.add_argument('--cycles',type=int,default=1);x.add_argument('--interval',type=float,default=1)
    for c in ('answer','provisional','search'):
        x=sub.add_parser(c);x.add_argument('query')
    a=p.parse_args();policy=policy_load(a.policy,getattr(a,'inbox',None))
    if a.cmd in ('once','watch'):
        if not(1<=a.max_files<=10000 and 1<=a.max_jobs<=10000 and 1<=a.max_bytes<=64*1024*1024 and 0<a.max_seconds<=600 and 1<=a.cycles<=100 and 0<=a.interval<=60):p.error('budget')
        start=time.perf_counter();results=[];mf=a.max_files;mb=a.max_bytes;mj=a.max_jobs
        with contextlib.closing(lib.db_open(a.staging)) as stage,contextlib.closing(open_index(a.index)) as idx:
            for d in (stage,idx): d.execute('PRAGMA max_page_count=262144') # ~1GiB at default 4KiB
            for i in range(a.cycles if a.cmd=='watch' else 1):
                rem=a.max_seconds-(time.perf_counter()-start)
                if rem<=0 or mf<=0 or mb<=0:break
                with stage:stage.execute("INSERT INTO config VALUES('cycle_scan','incomplete') ON CONFLICT(key) DO UPDATE SET value='incomplete'")
                intake=lib.intake(stage,a.inbox,mf,mb,rem);mf-=intake['scanned'];mb-=intake['bytes_read']
                if not intake['limit_hit']:
                    with stage:stage.execute("UPDATE config SET value='complete' WHERE key='cycle_scan'")
                n=lib.process(stage,mj,max(0,a.max_seconds-(time.perf_counter()-start)));mj-=n
                # cap projection work; if over budget do not publish a partial answer map
                if stage.execute('SELECT count(*) FROM intake').fetchone()[0]>10000 or stage.execute('SELECT coalesce(sum(length(bytes)),0) FROM snapshots').fetchone()[0]>64*1024*1024 or stage.execute('SELECT count(*) FROM claims').fetchone()[0]>10000: proj={'state':'not_checked','reason':'projection corpus cap'}
                elif time.perf_counter()-start>=a.max_seconds:proj={'state':'not_checked','reason':'time budget'}
                else:
                    with contextlib.closing(readonly(a.staging)) as ro:proj=project(ro,idx,policy)
                results.append({'intake':intake,'processed':n,'projection':proj})
                if a.cmd=='watch' and i+1<a.cycles:time.sleep(max(0,min(a.interval,a.max_seconds-(time.perf_counter()-start))))
            out={'runs':results,'seconds':time.perf_counter()-start,'peak_rss_bytes':lib.rss_peak()}
    else:
        try:
            with contextlib.closing(readonly(a.staging)) as stage,contextlib.closing(readonly(a.index)) as idx:
                out=lib.search(stage,a.query) if a.cmd=='search' else answer(stage,idx,policy,a.query,a.cmd=='provisional')
        except (sqlite3.OperationalError,ValueError):out={'status':'not_checked','definitive':False,'value':None}
    print(json.dumps(out,ensure_ascii=True,indent=2))
if __name__=='__main__':main()
