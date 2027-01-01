"""Actual CLI trace; ephemeral synthetic keys are not retained or exported."""
import argparse,json,shutil
from pathlib import Path
from test_resolution import R
p=argparse.ArgumentParser();p.add_argument("--output",required=True);a=p.parse_args()
t=R("test_sequence_replay_and_db_rollback");t.setUp()
try:
    result={}
    r1=t.base();result['r1']=t.cli('answer','valve rate')
    old=t.op.read_bytes();backup=t.root/'archive';backup.mkdir()
    for n in ('guard.db','staging.db','index.db'):shutil.copyfile(t.ws/t.scope/n,backup/n)
    r,e=t.setup_policy(['a.txt','b.txt']);r2=t.record(r,e,'20 Hz',r1)
    t.setup_policy(['a.txt','b.txt'],[r1,r2],r2);result['r2']=t.refresh_answer()
    latest=t.op.read_bytes()
    t.op.write_bytes(old);result['old_policy_replay']=t.cli('refresh')
    for n in ('guard.db','staging.db','index.db'):shutil.copyfile(backup/n,t.ws/t.scope/n)
    result['old_policy_and_archive_rollback']=t.cli('answer','valve rate')
    result['old_policy_and_archive_refresh']=t.cli('refresh')
    # Restore signed current policy but ledger was rolled back, so cannot answer.
    t.op.write_bytes(latest);result['current_policy_old_ledger']=t.cli('answer','valve rate')
    # No keys/authority files/raw operator envelope in output.
    assert result['r1']['status']=='resolved' and result['r2']['status']=='resolved'
    assert all(result[k]['status']=='not_checked' for k in result if k not in ('r1','r2'))
    clean={k:{'status':v['status'],'value':v.get('value'),'reason':v.get('reason'),'execution_allowed':v.get('execution_allowed',False)} for k,v in result.items()}
    Path(a.output).write_text(json.dumps(clean,indent=2),encoding='utf-8');print(json.dumps(clean,indent=2))
finally:t.tearDown()
