"""Run the isolated test suites and synthetic benchmarks; no network."""
import argparse, json, os, subprocess, sys, time
from pathlib import Path
ROOT=Path(__file__).resolve().parent
LABS=('librarian','knowledge_cycle','trust_guard','guarded_cycle','guard_learning')
def main():
    p=argparse.ArgumentParser();p.add_argument('--output',required=True);p.add_argument('--tests-only',action='store_true');a=p.parse_args()
    out=Path(a.output).resolve();out.mkdir()
    summary={}
    env=os.environ.copy();env['PYTHONDONTWRITEBYTECODE']='1';env['PYTHONIOENCODING']='utf-8'
    def run(lab,label,args):
        t=time.perf_counter()
        cmd=[sys.executable,'-B',*args]
        r=subprocess.run(cmd,cwd=ROOT/lab,env=env,text=True,encoding='utf-8',stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        (out/(lab+'-'+label+'.log')).write_text(r.stdout,encoding='utf-8')
        if r.returncode:raise RuntimeError(f'{lab}/{label} failed; inspect {lab}-{label}.log')
        print(f'{lab} {label}: ok',flush=True)
        return {'seconds':time.perf_counter()-t,'success':True}
    for lab in LABS:
        s=summary[lab]={}
        s['tests']=run(lab,'tests',['-m','unittest','-v'])
        if not a.tests_only:
            d=out/lab
            s['benchmark']=run(lab,'benchmark',['benchmark.py','--run',str(d)])
            if lab in ('trust_guard','guard_learning'):s['timing']=run(lab,'timing',['timing.py','--run',str(d)])
            if lab=='guarded_cycle':
                s['audit']=run(lab,'audit',['audit_run.py','--run',str(d)])
                s['authority']=run(lab,'authority',['benchmark_authority.py','--output',str(d/'authority-trace.json')])
    (out/'summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
if __name__=='__main__':main()
