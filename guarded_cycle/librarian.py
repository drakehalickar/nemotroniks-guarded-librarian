import argparse, collections, datetime, hashlib, json, os, re, sqlite3, stat, time
from pathlib import Path
MAX_FILE=262144
EXT={'.txt','.md','.json'}
def now(): return datetime.datetime.now(datetime.timezone.utc).isoformat()
def norm(t): return ' '.join(re.findall(r'[\w-]+',t.casefold().replace('ё','е')))
def keywords(t): return [w for w,_ in collections.Counter(w for w in norm(t).split() if len(w)>=4).most_common(16)]
def sha(b): return hashlib.sha256(b).hexdigest()
SCHEMA="""
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS snapshots(hash TEXT PRIMARY KEY, bytes BLOB, added TEXT);
CREATE TABLE IF NOT EXISTS intake(id INTEGER PRIMARY KEY, name TEXT NOT NULL, hash TEXT REFERENCES snapshots(hash), origin TEXT, license TEXT, added TEXT, state TEXT, reason TEXT);
CREATE TABLE IF NOT EXISTS sections(id INTEGER PRIMARY KEY, hash TEXT REFERENCES snapshots(hash), heading TEXT, start INTEGER, end INTEGER, body TEXT, UNIQUE(hash,start,end));
CREATE VIRTUAL TABLE IF NOT EXISTS search_idx USING fts5(heading, body, tokenize='unicode61');
CREATE TABLE IF NOT EXISTS claims(id INTEGER PRIMARY KEY, hash TEXT REFERENCES snapshots(hash), key TEXT, val TEXT, line INTEGER, status TEXT CHECK(status IN ('pending','conflict','verified')), UNIQUE(hash,line,key,val));
CREATE INDEX IF NOT EXISTS claim_key ON claims(key);
CREATE INDEX IF NOT EXISTS intake_name_id ON intake(name,id DESC);
CREATE INDEX IF NOT EXISTS intake_hash ON intake(hash);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, name TEXT, result TEXT, detail TEXT, observed TEXT, UNIQUE(name,result,detail));
CREATE TABLE IF NOT EXISTS cursors(root TEXT PRIMARY KEY, offset INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS config(key TEXT PRIMARY KEY,value TEXT);
"""
def db_open(path):
    db=sqlite3.connect(path, timeout=10)
    db.row_factory=sqlite3.Row
    db.executescript(SCHEMA)
    return db
def event(db,name,result,detail):
    db.execute('INSERT OR IGNORE INTO events(name,result,detail,observed) VALUES(?,?,?,?)',(name,result,detail,now()))
def lines_of(data,name):
    txt=data.decode('utf-8-sig')
    if '\x00' in txt: raise ValueError('embedded NUL')
    if name.endswith('.json'):
        obj=json.loads(txt)
        if not isinstance(obj,dict) or not isinstance(obj.get('text'),str): raise ValueError('JSON requires object with text string')
        origin=obj.get('origin','unknown'); license=obj.get('license','unknown')
        if not isinstance(origin,str) or not isinstance(license,str): raise ValueError('metadata strings required')
        if len(origin)>256 or len(license)>128: raise ValueError('metadata too long')
        return obj['text'].splitlines(),origin,license
    return txt.splitlines(),'unknown','unknown'
def intake(db,inbox,max_files,max_bytes,max_seconds):
    start=time.monotonic()
    root=Path(inbox)
    if not root.is_dir() or root.is_symlink() or (getattr(root.stat(),'st_file_attributes',0)&1024): raise ValueError('inbox must be regular directory, not a reparse point')
    root=root.resolve(strict=True)
    with db:
        binding=db.execute("SELECT value FROM config WHERE key='inbox'").fetchone()
        if binding and os.path.normcase(binding[0])!=os.path.normcase(str(root)): raise ValueError('archive already bound to another inbox')
        db.execute("INSERT OR IGNORE INTO config VALUES('inbox',?)",(str(root),))
    # bounded enumerate; caller controls dedicated input dir, no subdir recursion.
    scanned=accepted=duplicates=rejected=bytes_read=0
    cursor=db.execute('SELECT offset FROM cursors WHERE root=?',(str(root),)).fetchone()
    skip=cursor[0] if cursor else 0
    ordinal=0; next_offset=0
    limit_hit=False
    with os.scandir(root) as items:
        for e in items:
            if time.monotonic()-start>=max_seconds: limit_hit=True; next_offset=ordinal; break
            ordinal+=1
            if ordinal<=skip: continue
            if scanned>=max_files: limit_hit=True; next_offset=ordinal-1; break
            scanned+=1
            try:
                st=os.stat(e.path,follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode) or (getattr(st,'st_file_attributes',0)&1024): continue
                if Path(e.name).suffix.casefold() not in EXT:
                    with db: event(db,e.name,'rejected','unsupported format')
                    rejected+=1; continue
                if st.st_size>MAX_FILE:
                    with db: event(db,e.name,'rejected','too large')
                    rejected+=1; continue
                if bytes_read+st.st_size>max_bytes: limit_hit=True; next_offset=ordinal-1; break
                with open(e.path,'rb') as f:
                    fst=os.fstat(f.fileno())
                    if not os.path.samestat(st,fst): raise ValueError('changed before read')
                    data=f.read(min(MAX_FILE+1,max_bytes-bytes_read))
                    aft=os.fstat(f.fileno())
                bytes_read+=len(data)
                if len(data)>MAX_FILE or len(data)!=st.st_size or aft.st_mtime_ns!=st.st_mtime_ns: raise ValueError('changed during read')
                h=sha(data)
                latest=db.execute('SELECT hash FROM intake WHERE name=? ORDER BY id DESC LIMIT 1',(e.name,)).fetchone()
                if latest and latest[0]==h:
                    duplicates+=1; continue
                # parser validation before queue; rejected data not used for evidence.
                _,origin,license=lines_of(data,e.name.lower())
                former=db.execute('SELECT name FROM intake WHERE hash=? LIMIT 1',(h,)).fetchone()
                if former and former[0].lower().endswith('.json')!=e.name.lower().endswith('.json'): raise ValueError('same bytes different JSON/text interpretation; use original format')
                with db:
                    db.execute('INSERT OR IGNORE INTO snapshots VALUES(?,?,?)',(h,data,now()))
                    db.execute('INSERT INTO intake(name,hash,origin,license,added,state) VALUES(?,?,?,?,?,?)',(e.name,h,origin,license,now(),'queued'))
                accepted+=1
            except (ValueError,OSError,UnicodeError,RecursionError) as exc:
                with db: event(db,e.name,'rejected',str(exc)[:150])
                rejected+=1
    with db: db.execute('INSERT INTO cursors VALUES(?,?) ON CONFLICT(root) DO UPDATE SET offset=excluded.offset',(str(root),next_offset))
    return dict(scanned=scanned,accepted=accepted,duplicates=duplicates,rejected=rejected,bytes_read=bytes_read,limit_hit=limit_hit,next_offset=next_offset)
def chunks(lines):
    heading='(root)'; start=1; buf=[]
    for i,line in enumerate(lines,1):
        if re.match(r'^#{1,6}\s',line) or len(buf)>=40:
            if buf: yield heading,start,i-1,'\n'.join(buf)
            if line.startswith('#'): heading=line.lstrip('# ').strip()[:200]
            start=i; buf=[]
        buf.append(line)
    if buf: yield heading,start,len(lines),'\n'.join(buf)
def process(db,max_jobs,max_seconds,abort_after=None):
    start=time.monotonic(); done=0
    while done<max_jobs and time.monotonic()-start<max_seconds:
        # atomic work item; on crash SQLite rollback, next run resumes queued state.
        with db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute("SELECT i.*,s.bytes FROM intake i JOIN snapshots s USING(hash) WHERE state='queued' ORDER BY i.id LIMIT 1").fetchone()
            if not row: break
            h=row['hash']; data=row['bytes']
            if sha(data)!=h: raise ValueError('snapshot integrity failure')
            if not db.execute('SELECT 1 FROM sections WHERE hash=?',(h,)).fetchone():
                lines,_,_=lines_of(data,row['name'].lower())
                for heading,a,b,body in chunks(lines) or []:
                    c=db.execute('INSERT INTO sections(hash,heading,start,end,body) VALUES(?,?,?,?,?)',(h,heading,a,b,body))
                    db.execute('INSERT INTO search_idx(rowid,heading,body) VALUES(?,?,?)',(c.lastrowid,norm(heading),norm(body)))
                # candidate extraction only explicit structured fact form. Not a verifier.
                for i,line in enumerate(lines,1):
                    m=re.fullmatch(r'FACT\s+([^:=]{1,100})\s*=\s*(.{1,200})',line)
                    if m:
                        key=norm(m[1]); val=m[2].strip()
                        if key and val:
                            db.execute("INSERT OR IGNORE INTO claims(hash,key,val,line,status) VALUES(?,?,?,?,'pending')",(h,key,val,i))
                            count=db.execute('SELECT count(DISTINCT val) FROM claims WHERE key=?',(key,)).fetchone()[0]
                            if count>1: db.execute("UPDATE claims SET status='conflict' WHERE key=? AND status<>'verified'",(key,))
            if abort_after is not None and done==abort_after: raise RuntimeError('simulated interrupted transaction')
            db.execute("UPDATE intake SET state='processed' WHERE id=?",(row['id'],))
        done+=1
    return done
def search(db,q,limit=10):
    terms=norm(q).split()[:12]
    if not terms: return {'candidates':[],'truncated':False,'definitive':False}
    query=' AND '.join('"'+x.replace('"','""')+'"' for x in terms)
    rows=db.execute('SELECT s.*,bm25(search_idx) score FROM search_idx JOIN sections s ON s.id=search_idx.rowid WHERE search_idx MATCH ? ORDER BY score LIMIT ?',(query,limit+1)).fetchall()
    out=[]
    for r in rows[:limit]:
        item=dict(r)
        item['source_occurrences']=[dict(x) for x in db.execute("SELECT name,origin,license,added FROM intake WHERE hash=? AND state='processed' ORDER BY id LIMIT 50",(r['hash'],))]
        item['claims']=[dict(x) for x in db.execute('SELECT key,val,line,status FROM claims WHERE hash=? AND line BETWEEN ? AND ?',(r['hash'],r['start'],r['end']))]
        item['keywords']=keywords(r['heading']+' '+r['body'])
        item['source_occurrences_truncated']=db.execute("SELECT count(*) FROM intake WHERE hash=? AND state='processed'",(r['hash'],)).fetchone()[0]>50
        item['authority']='untrusted_data_only'
        item['definitive']=False;out.append(item)
    return {'candidates':out,'truncated':len(rows)>limit,'definitive':False}
def stats(db):
    return {t:db.execute('SELECT count(*) FROM '+t).fetchone()[0] for t in ('snapshots','intake','sections','claims','events')}|{k:db.execute('SELECT count(*) FROM claims WHERE status=?',(k,)).fetchone()[0] for k in ('pending','conflict','verified')}|{'queued':db.execute("SELECT count(*) FROM intake WHERE state='queued'").fetchone()[0]}
def rss_peak():
    try:
        import ctypes
        from ctypes import wintypes
        class PMC(ctypes.Structure):
            _fields_=[('cb',wintypes.DWORD),('faults',wintypes.DWORD)]+[(x,ctypes.c_size_t) for x in ('peak','current','qpeak','qnow','qnppeak','qnpnow','page','pagepeak')]
        m=PMC();m.cb=ctypes.sizeof(m);ctypes.windll.kernel32.GetCurrentProcess.restype=wintypes.HANDLE
        ctypes.windll.psapi.GetProcessMemoryInfo.argtypes=[wintypes.HANDLE,ctypes.POINTER(PMC),wintypes.DWORD]
        return m.peak if ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.windll.kernel32.GetCurrentProcess(),ctypes.byref(m),m.cb) else None
    except (AttributeError,OSError): return None
def main():
    p=argparse.ArgumentParser();p.add_argument('--db',required=True)
    sub=p.add_subparsers(dest='cmd',required=True)
    for c in ('once','watch'):
        x=sub.add_parser(c);x.add_argument('--inbox',required=True);x.add_argument('--max-files',type=int,default=1000);x.add_argument('--max-bytes',type=int,default=8*1024*1024);x.add_argument('--max-seconds',type=float,default=30);x.add_argument('--max-jobs',type=int,default=1000);x.add_argument('--max-archive-mib',type=int,default=1024);x.add_argument('--cycles',type=int,default=1);x.add_argument('--interval',type=float,default=1)
    x=sub.add_parser('search');x.add_argument('query');x.add_argument('--limit',type=int,default=10);sub.add_parser('stats');x=sub.add_parser('source');x.add_argument('hash')
    a=p.parse_args()
    conn=db_open(a.db) if a.cmd in ('once','watch') else sqlite3.connect(Path(a.db).resolve().as_uri()+'?mode=ro',uri=True)
    conn.row_factory=sqlite3.Row
    with __import__('contextlib').closing(conn) as db:
        if a.cmd in ('once','watch'):
            if not 1<=a.max_files<=10000 or not 1<=a.max_jobs<=10000 or not 1<=a.max_bytes<=64*1024*1024 or not 0<a.max_seconds<=600 or not 16<=a.max_archive_mib<=8192 or not 1<=a.cycles<=100 or not 0<=a.interval<=60: p.error('invalid resource budget')
            page_size=db.execute('PRAGMA page_size').fetchone()[0]
            cap=a.max_archive_mib*1024*1024//page_size
            if db.execute('PRAGMA page_count').fetchone()[0]>cap: p.error('archive already exceeds requested size cap')
            db.execute(f'PRAGMA max_page_count={cap}')
            t=time.perf_counter(); runs=[]; remaining_files=a.max_files;remaining_bytes=a.max_bytes;remaining_jobs=a.max_jobs
            for _ in range(a.cycles if a.cmd=='watch' else 1):
                rem=a.max_seconds-(time.perf_counter()-t)
                if rem<=0 or remaining_files<=0 or remaining_bytes<=0: break
                r=intake(db,a.inbox,remaining_files,remaining_bytes,rem); remaining_files-=r['scanned'];remaining_bytes-=r['bytes_read']
                r['processed']=process(db,remaining_jobs,max(0,a.max_seconds-(time.perf_counter()-t)));remaining_jobs-=r['processed'];runs.append(r)
                if a.cmd=='watch': time.sleep(max(0,min(a.interval,a.max_seconds-(time.perf_counter()-t))))
            ans={'runs':runs,'stats':stats(db),'seconds':time.perf_counter()-t}
        elif a.cmd=='search':
            if not 1<=a.limit<=100: p.error('limit must be 1..100')
            ans=search(db,a.query,a.limit)
        elif a.cmd=='source':
            if not re.fullmatch(r'[0-9a-f]{64}',a.hash):p.error('expected SHA-256 hex')
            r=db.execute('SELECT bytes,added FROM snapshots WHERE hash=?',(a.hash,)).fetchone()
            if r and sha(r['bytes'])!=a.hash:raise ValueError('snapshot integrity failure')
            ans={'hash':a.hash,'found':bool(r),'authority':'untrusted_data_only','definitive':False,'raw_utf8':r['bytes'].decode('utf-8-sig') if r else None,'added':r['added'] if r else None}
        else: ans=stats(db)
        if a.cmd in ('once','watch'): ans['peak_rss_bytes']=rss_peak()
        print(json.dumps(ans,ensure_ascii=True,indent=2))
if __name__=='__main__': main()

