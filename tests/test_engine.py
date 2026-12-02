from copy import deepcopy
from datetime import timedelta
import json
import pytest
from stillgrant.core import evaluate,compare,stamp,validate_policy
from stillgrant.demo import policy,snapshot,benchmark,run_demo
from stillgrant.evidence import verify,public_report,bundle
from stillgrant.cli import main


def result(s,subject='engineer-a',resource='lab/alpha'):
    return next(x for x in evaluate(policy(),s)['findings'] if x['subject']==subject and x['resource']==resource)

@pytest.mark.parametrize('role',[None,'read','triage','write','maintain','admin'])
def test_residual(role):
    s=snapshot(True); s['github']['lab/alpha']['data']={'lab-a':role} if role else {}
    assert result(s)['status']==('FAIL' if role else 'PASS')

@pytest.mark.parametrize('case',['missing','error','stale','future','malformed','bad_role','uppercase'])
def test_unknown_never_passes(case):
    s=snapshot(True); o=s['github']['lab/alpha']
    if case=='missing': del s['github']['lab/alpha']
    elif case=='error': o['status']='unknown'
    elif case=='stale': o['collected_at']=(stamp(s['evaluated_at'])-timedelta(hours=25)).isoformat()
    elif case=='future': o['collected_at']=(stamp(s['evaluated_at'])+timedelta(seconds=1)).isoformat()
    elif case=='malformed': o['data']=[]
    elif case=='bad_role': o['data']={'lab-a':['read']}
    else: o['data']={'LAB-A':'read'}
    assert result(s)['status']=='UNKNOWN'

@pytest.mark.parametrize('enabled,sessions,expected',[(True,0,'FAIL'),(False,1,'FAIL'),(False,0,'PASS'),(False,-1,'UNKNOWN'),('false',0,'UNKNOWN')])
def test_identity(enabled,sessions,expected):
    s=snapshot(True); s['keycloak']['a']['data']={'enabled':enabled,'sessions':sessions}
    assert result(s,resource='identity')['status']==expected

def test_device_retirement_not_claimed():
    assert result(snapshot(True),resource='device-retirement')['status']=='UNKNOWN'

def test_exact_role():
    s=snapshot(True); s['github']['lab/alpha']['data']['lab-b']='admin'
    assert result(s,'engineer-b')['status']=='FAIL'

def test_policy_rejects_departed_approval():
    p=policy(); p['people'][0]['allowed']={'lab/alpha':'read'}
    with pytest.raises(ValueError):validate_policy(p)

def test_duplicate_mapping():
    p=policy(); p['people'][1]['github']='LAB-A'
    with pytest.raises(ValueError):validate_policy(p)

def test_bundles(tmp_path):
    before,after=run_demo(tmp_path)
    assert before['counts']=={'PASS':7,'FAIL':4,'UNKNOWN':1}
    assert after['counts']=={'PASS':11,'FAIL':0,'UNKNOWN':1}
    assert all(t['status']=='resolved' for t in compare(before,after)['transitions'])
    assert verify(tmp_path/'after')[0]==after
    public=json.dumps(public_report(after))
    assert 'engineer-a' not in public and 'lab/alpha' not in public and 'observed' not in public
    (tmp_path/'after'/'report.json').write_text('{}')
    with pytest.raises(ValueError,match='Integrity mismatch'):verify(tmp_path/'after')

def test_compare_unknown_not_resolved():
    s=snapshot(); after=snapshot(True,(stamp(s['evaluated_at'])+timedelta(seconds=1)).isoformat()); after['github']={}
    t=compare(evaluate(policy(),s),evaluate(policy(),after))['transitions']
    assert t[0]['status']=='unverified'

def test_comparison_refuses_reused_evidence(tmp_path):
    s=snapshot(); a=deepcopy(s); a['evaluated_at']=(stamp(s['evaluated_at'])+timedelta(seconds=1)).isoformat()
    bundle(tmp_path/'before',policy(),s);bundle(tmp_path/'after',policy(),a)
    assert main(['compare',str(tmp_path/'before'),str(tmp_path/'after')])==1

def test_benchmark():
    b=benchmark(); assert b['cases']==b['matches']==24 and b['unknown_preserved']==18
