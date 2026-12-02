"""Private immutable-by-convention bundles and explicitly redacted public reports."""
import hashlib,json,re
from pathlib import Path
from .core import evaluate,require,stamp


def encode(value):
    return (json.dumps(value,indent=2,sort_keys=True,ensure_ascii=True,allow_nan=False)+'\n').encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def load(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def write(path,data):
    path=Path(path); path.parent.mkdir(parents=True,exist_ok=True); path.write_bytes(encode(data))


def bundle(path,policy,snapshot):
    path=Path(path); path.mkdir(parents=True,exist_ok=False)
    report=evaluate(policy,snapshot)
    files={'policy.json':policy,'snapshot.json':snapshot,'report.json':report}
    for name,value in files.items(): write(path/name,value)
    write(path/'manifest.json',{name:digest((path/name).read_bytes()) for name in files})
    return report


def verify(path):
    path=Path(path); manifest=load(path/'manifest.json')
    require(set(manifest)=={'policy.json','snapshot.json','report.json'},'Invalid manifest file set')
    for name,expected in manifest.items():
        require(digest((path/name).read_bytes())==expected,'Integrity mismatch: '+name)
    policy=load(path/'policy.json'); snapshot=load(path/'snapshot.json'); report=load(path/'report.json')
    require(evaluate(policy,snapshot)==report,'Report does not reproduce')
    return report,policy


def public_report(report):
    subjects={}; resources={}
    def alias(mapping,value,prefix):
        if value not in mapping: mapping[value]=f'{prefix}-{len(mapping)+1:02d}'
        return mapping[value]
    # Whitelist only fixed fields; no raw observations, source errors or arbitrary text.
    findings=[]
    for f in report['findings']:
        resource=f['resource']; fixed=resource in ('identity','device-retirement','gatekeeper','sip','filevault','firewall','patch')
        findings.append({'control':f['control'],'subject':alias(subjects,f['subject'],'subject'),'resource':resource if fixed else alias(resources,resource,'repository'),'status':f['status'],'category':f['category']})
    return {k:report[k] for k in ('schema','mode','evaluated_at','counts','scope','coverage_note')}|{'findings':findings,'redacted':True}


def runner_details(report, snapshot):
    """Export only fixed, non-identifying runner diagnostics from verified evidence."""
    if report['mode'] != 'runner':
        return {}
    details = {}
    for finding in report['findings']:
        name = finding['resource']
        if finding['category'] != 'endpoint' or finding['status'] == 'UNKNOWN':
            continue
        observed = finding.get('observed')
        if name in ('gatekeeper', 'sip', 'filevault', 'firewall'):
            if observed in ('enabled', 'disabled'):
                details[name] = observed
        elif name == 'patch' and isinstance(observed, dict):
            versions = {key: observed.get(key) for key in ('installed', 'latest')}
            if all(isinstance(v, str) and re.fullmatch(r'\d{1,3}(\.\d{1,3}){0,2}', v) for v in versions.values()):
                details['patch'] = versions
    source = snapshot.get('sofa', {})
    provenance = {'status': 'unavailable'}
    from .collectors import SOFA
    if source.get('status') == 'ok' and source.get('url') == SOFA:
        sha = source.get('canonical_sha256')
        try:
            canonical = json.dumps(source['data'], sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
            if isinstance(sha, str) and re.fullmatch(r'[0-9a-f]{64}', sha) and digest(canonical) == sha:
                provenance = {'status': 'retrieved', 'url': SOFA, 'retrieved_at': stamp(source['retrieved_at']).isoformat(), 'canonical_sha256': sha}
        except (KeyError, ValueError, TypeError, AttributeError):
            pass
    return {'runner_details': {'environment': 'ephemeral macOS CI runner', 'observed': details, 'sofa': provenance, 'limitations': 'Selected policy checks only; not a corporate endpoint, MDM, EDR or disk-encryption assessment.'}}
