"""Pure policy reconciliation; never infer absence from incomplete evidence."""
from datetime import datetime, timezone
import re


def now():
    return datetime.now(timezone.utc).isoformat()


def stamp(value):
    dt = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if dt.tzinfo is None:
        raise ValueError('Timestamp must contain a timezone')
    return dt


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate_policy(policy):
    require(isinstance(policy, dict), 'Policy must be an object')
    repos = policy['repositories']
    people = policy['people']
    require(isinstance(repos, list), 'Repositories must be a list')
    require(all(isinstance(r, str) and re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', r) and not any(x in ('.','..') for x in r.split('/')) for r in repos), 'Invalid repository')
    require(len(set(r.lower() for r in repos)) == len(repos), 'Duplicate repository')
    require(isinstance(people, list), 'People must be a list')
    identity_only = policy.get('identity_only', False)
    require(type(identity_only) is bool, 'identity_only must be boolean')
    if identity_only:
        require(bool(people) and not repos, 'Identity-only scope requires people and no repositories')
    else:
        require(bool(repos) == bool(people), 'Select both repositories and people, or neither for endpoint-only scope')
    for p in people:
        require(isinstance(p, dict) and all(isinstance(p.get(k), str) and p[k] for k in ('id','github','keycloak_id','state')), 'Invalid identity mapping')
        require(p['state'] in ('active','departed'), 'Invalid lifecycle state')
        require(isinstance(p.get('allowed'), dict), 'Missing allowed grants')
        require(all(r in repos and role in ROLES for r,role in p['allowed'].items()), 'Invalid allowed grant')
        require(p['state'] != 'departed' or not p['allowed'], 'Departed identity cannot have approved access')
    for key in ('id','github','keycloak_id'):
        require(len({p[key].lower() if key=='github' else p[key] for p in people}) == len(people), 'Duplicate identity mapping')
    require(type(policy.get('max_age_hours',24)) is int and 0 < policy.get('max_age_hours',24) <= 168, 'Invalid freshness window')
    require(isinstance(policy.get('endpoint_id','lab-mac'),str) and bool(policy.get('endpoint_id','lab-mac')) and policy.get('endpoint_id','lab-mac') not in {p['id'] for p in people}, 'Invalid or colliding endpoint ID')
    return policy


ROLES = {'read':1,'triage':2,'write':3,'maintain':4,'admin':5}
CHECKS = {'gatekeeper':'Gatekeeper','sip':'System Integrity Protection','filevault':'FileVault','firewall':'Application firewall','patch':'Same-major patch level'}


def observation(data=None, error=None):
    return {'status':'ok' if error is None else 'unknown','collected_at':now(),'data':data if error is None else None,'reason':error}


def usable(obs, asof, age):
    if not isinstance(obs,dict) or obs.get('status') != 'ok':
        return None, (obs.get('reason') or 'Source unavailable') if isinstance(obs,dict) else 'Source unavailable or invalid observation'
    try:
        elapsed = (stamp(asof)-stamp(obs['collected_at'])).total_seconds()
        if elapsed < 0 or elapsed > age*3600:
            return None,'Observation outside freshness window'
        return obs['data'],None
    except (KeyError,ValueError,TypeError,AttributeError):
        return None,'Invalid observation timestamp or payload'


def evaluate(policy, snapshot):
    validate_policy(policy)
    require(snapshot.get('mode') in ('synthetic','live','runner'), 'Invalid provenance mode')
    asof=snapshot['evaluated_at']; stamp(asof)
    age=policy.get('max_age_hours',24)
    findings=[]
    def emit(control, subject, resource, status, reason, observed=None):
        findings.append(dict(control=control,subject=subject,resource=resource,status=status,reason=reason,observed=observed,category='endpoint' if control=='O1.3' else 'offboarding' if any(p['id']==subject and p['state']=='departed' for p in policy['people']) else 'identity'))
    for p in policy['people']:
        departed=p['state']=='departed'; pid=p['id']
        for repo in policy['repositories']:
            data,err=usable(snapshot.get('github',{}).get(repo),asof,age)
            control='O3.3' if departed else 'O3.4'
            if err or not isinstance(data,dict) or any(not isinstance(k,str) or not isinstance(v,str) or v not in ROLES or k!=k.lower() for k,v in data.items()):
                emit(control,pid,repo,'UNKNOWN',err or 'Invalid collaborator data'); continue
            actual=data.get(p['github'].lower()); allowed=p['allowed'].get(repo)
            # Treat roles as exact policy entitlements rather than a total order (triage/write are not interchangeable).
            mismatch=actual!=allowed
            emit(control,pid,repo,'FAIL' if mismatch else 'PASS', 'Observed grant differs from approved grant' if mismatch else 'Observed grant matches policy',actual or 'none')
        data,err=usable(snapshot.get('keycloak',{}).get(p['keycloak_id']),asof,age)
        if err or not isinstance(data,dict) or type(data.get('enabled')) is not bool or type(data.get('sessions')) is not int or data['sessions']<0:
            emit('O3.3',pid,'identity','UNKNOWN',err or 'Invalid account/session observation')
        else:
            bad=(data['enabled'] or data['sessions']>0) if departed else not data['enabled']
            emit('O3.3',pid,'identity','FAIL' if bad else 'PASS','Account or online session state conflicts with lifecycle' if bad else 'Account and observed online sessions match lifecycle',{'enabled':data['enabled'],'sessions':data['sessions']})
        if departed and not policy.get('identity_only', False):
            emit('O1.4',pid,'device-retirement','UNKNOWN','Device audit and remote wipe not verified by this tool')
    data,err=usable(snapshot.get('endpoint'),asof,age)
    endpoint_checks = {} if policy.get('identity_only', False) else CHECKS
    for check,label in endpoint_checks.items():
        value=data.get(check) if isinstance(data,dict) else None
        status=value.get('status') if isinstance(value,dict) else None
        if err or status not in ('PASS','FAIL','UNKNOWN'):
            emit('O1.3',policy.get('endpoint_id','lab-mac'),check,'UNKNOWN',err or 'No valid check result'); continue
        emit('O1.3',policy.get('endpoint_id','lab-mac'),check,status,value.get('reason',label),value.get('observed'))
    counts={s:sum(f['status']==s for f in findings) for s in ('PASS','FAIL','UNKNOWN')}
    return {'schema':1,'mode':snapshot['mode'],'evaluated_at':asof,'counts':counts,'findings':findings,'scope':{'people':len(policy['people']),'repositories':len(policy['repositories']),'endpoint_checks':len(endpoint_checks)},'coverage_note':'Selected checks only; no full STRIDE or compliance assertion.'}


def compare(before, after):
    require(before['mode']==after['mode'], 'Provenance modes differ')
    require(stamp(after['evaluated_at'])>stamp(before['evaluated_at']), 'After snapshot must be newer')
    key=lambda f:(f['control'],f['subject'],f['resource'])
    old={key(f):f for f in before['findings']}; new={key(f):f for f in after['findings']}
    require(old.keys()==new.keys(), 'Check scope differs')
    transitions=[]
    for k,f in old.items():
        if f['status']=='FAIL':
            status={'PASS':'resolved','FAIL':'still_open','UNKNOWN':'unverified'}[new[k]['status']]
            transitions.append(dict(control=k[0],subject=k[1],resource=k[2],status=status))
    return {'mode':before['mode'],'before':before['counts'],'after':after['counts'],'transitions':transitions}
