"""Explicitly synthetic scenario and labeled benchmark; no live-data claims."""
from copy import deepcopy
from datetime import datetime,timezone,timedelta
from .core import evaluate,now
from .collectors import check
from .evidence import bundle


def policy():
    return {'repositories':['lab/alpha','lab/beta'],'people':[{'id':'engineer-a','github':'lab-a','keycloak_id':'a','state':'departed','allowed':{}},{'id':'engineer-b','github':'lab-b','keycloak_id':'b','state':'active','allowed':{'lab/alpha':'write'}}],'endpoint_id':'lab-mac','max_age_hours':24}


def snapshot(after=False,ts=None):
    ts=ts or now()
    def obs(data): return {'status':'ok','collected_at':ts,'data':data,'reason':None}
    return {'mode':'synthetic','evaluated_at':ts,'github':{'lab/alpha':obs({'lab-b':'write'} if after else {'lab-a':'read','lab-b':'admin'}),'lab/beta':obs({})},'keycloak':{'a':obs({'enabled':False,'sessions':0 if after else 1}),'b':obs({'enabled':True,'sessions':1})},'endpoint':obs({k:check('PASS' if after or k!='firewall' else 'FAIL','Synthetic endpoint fixture') for k in ('gatekeeper','sip','filevault','firewall','patch')})}


def run_demo(out):
    from pathlib import Path
    out=Path(out); t=datetime.now(timezone.utc)
    return bundle(out/'before',policy(),snapshot(ts=t.isoformat())),bundle(out/'after',policy(),snapshot(True,(t+timedelta(microseconds=1)).isoformat()))


def benchmark():
    # Independently labeled Cartesian matrix: grant presence x source health x freshness.
    rows=[]; t=datetime.now(timezone.utc)
    for role in (None,'read','triage','write','maintain','admin'):
        for health in ('ok','unknown'):
            for stale in (False,True):
                s=snapshot(True,t.isoformat()); item=s['github']['lab/alpha']; item['status']=health
                item['data']={'lab-b':'write'}|({'lab-a':role} if role else {})
                if stale: item['collected_at']=(t-timedelta(hours=25)).isoformat()
                expected='UNKNOWN' if health!='ok' or stale else 'FAIL' if role else 'PASS'
                actual=next(f['status'] for f in evaluate(policy(),s)['findings'] if f['subject']=='engineer-a' and f['resource']=='lab/alpha')
                rows.append({'role':role,'health':health,'stale':stale,'expected':expected,'actual':actual,'match':expected==actual})
    known=[r for r in rows if r['expected']!='UNKNOWN']; positives=[r for r in known if r['expected']=='FAIL']; negatives=[r for r in known if r['expected']=='PASS']; unknown=[r for r in rows if r['expected']=='UNKNOWN']
    return {'mode':'synthetic','method':'labeled controlled matrix, not empirical field accuracy','cases':len(rows),'matches':sum(r['match'] for r in rows),'residual_detected':sum(r['actual']=='FAIL' for r in positives),'residual_total':len(positives),'false_positives':sum(r['actual']=='FAIL' for r in negatives),'negative_total':len(negatives),'unknown_preserved':sum(r['actual']=='UNKNOWN' for r in unknown),'unknown_total':len(unknown),'rows':rows}
