"""Read-only collectors; credentials remain in process environment."""
import json, os, platform, re, subprocess
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.parse import quote, urlparse
from urllib.error import HTTPError, URLError
from .core import observation, ROLES, now
from .evidence import digest

SOFA='https://sofafeed.macadmins.io/v1/macos_data_feed.json'

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None


def get(url, token=None, github=False):
    headers={'Accept':'application/json','User-Agent':'stillgrant/0.1'}
    if token: headers['Authorization']='Bearer '+token
    if github: headers.update({'Accept':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'})
    with build_opener(NoRedirect()).open(Request(url,headers=headers),timeout=25) as response:
        raw=response.read(16*1024*1024+1)
        if len(raw)>16*1024*1024: raise ValueError('Response exceeds size limit')
        return json.loads(raw),response.headers


def safe_error(exc):
    return f'HTTP {exc.code}' if isinstance(exc,HTTPError) else 'Collection failed: '+type(exc).__name__


def github_repo(repo,token,fetch=get):
    if not token: return observation(error='GITHUB_TOKEN not configured')
    try:
        base='https://api.github.com/repos/'+ '/'.join(quote(x,safe='') for x in repo.split('/'))
        metadata,_=fetch(base,token,True)
        if metadata.get('private') is not True: return observation(error='Only private repositories are in scope')
        if metadata.get('permissions',{}).get('admin') is not True:
            return observation(error='Repository administrator visibility required')
        results={}
        for page in range(1,101):
            rows,headers=fetch(base+f'/collaborators?affiliation=all&per_page=100&page={page}',token,True)
            if not isinstance(rows,list) or len(rows)>100: raise ValueError('Invalid page')
            for row in rows:
                login=row['login'].lower(); role=row['role_name']
                if not login or role not in ROLES or login in results: raise ValueError('Unsupported role or duplicate collaborator')
                results[login]=role
            link=headers.get('Link','')
            if 'rel="next"' not in link:
                return observation(results)
            if not rows: raise ValueError('Empty intermediate page')
        return observation(error='Pagination safety limit reached')
    except (HTTPError,URLError,TimeoutError,OSError,ValueError,KeyError,TypeError,AttributeError) as exc:
        return observation(error=safe_error(exc))


def keycloak_user(base,realm,user,token,fetch=get):
    if not token: return observation(error='KEYCLOAK_TOKEN not configured')
    phase='configuration'
    try:
        u=urlparse(base)
        if u.username or u.password or u.query or u.fragment or not u.hostname or not (u.scheme=='https' or (u.scheme=='http' and u.hostname in ('localhost','127.0.0.1','::1'))):
            return observation(error='Keycloak requires HTTPS or explicit loopback HTTP')
        url=base.rstrip('/')+'/admin/realms/'+quote(realm,safe='')+'/users/'+quote(user,safe='')
        phase='account'
        account,_=fetch(url,token)
        if account.get('id')!=user or type(account.get('enabled')) is not bool: raise ValueError('Invalid identity response')
        phase='sessions'
        sessions,_=fetch(url+'/sessions',token)
        if not isinstance(sessions,list) or any(not isinstance(s,dict) or not isinstance(s.get('id'),str) for s in sessions): raise ValueError('Invalid session response')
        return observation({'enabled':account['enabled'],'sessions':len(sessions)})
    except (HTTPError,URLError,TimeoutError,OSError,ValueError,KeyError,TypeError,AttributeError) as exc:
        # 404 is deliberately unknown, not a proof of deletion or revoked tokens.
        return observation(error=f'Keycloak {phase}: {safe_error(exc)}')


def version(value):
    if not isinstance(value,str) or not re.fullmatch(r'\d{1,3}(\.\d{1,3}){0,2}',value): raise ValueError('Unsupported version')
    parts=tuple(map(int,value.split('.')))
    return parts+(0,)*(3-len(parts))


def check(status,reason,observed=None):
    return dict(status=status,reason=reason,observed=observed)


def patch_status(installed,feed):
    try:
        current=version(installed); matches=[]
        for branch in feed['OSVersions']:
            latest=branch['Latest']['ProductVersion']
            if version(latest)[0]==current[0]: matches.append(latest)
        if len(matches)!=1: return check('UNKNOWN','No unique same-major SOFA release',installed)
        latest=matches[0]; target=version(latest)
        return check('FAIL' if current<target else 'PASS' if current==target else 'UNKNOWN','Compared against same-major SOFA release; not hardware eligibility',{'installed':installed,'latest':latest})
    except (ValueError,KeyError,TypeError,AttributeError):
        return check('UNKNOWN','Unsupported SOFA feed schema or OS version')


def command(args):
    try:
        result=subprocess.run(args,capture_output=True,text=True,timeout=15,env={**os.environ,'LC_ALL':'C','LANG':'C'},check=False)
        return result.stdout.strip() if result.returncode==0 else None
    except (OSError,subprocess.TimeoutExpired): return None


def parse_setting(output,positive,negative):
    if output is None: return check('UNKNOWN','Command failed or unavailable')
    normalized=output.lower()
    pos=bool(re.search(positive,normalized)); neg=bool(re.search(negative,normalized))
    if pos==neg: return check('UNKNOWN','Unrecognized or ambiguous command output')
    return check('PASS' if pos else 'FAIL','Local configuration observed', 'enabled' if pos else 'disabled')


def macos(feed=None,run=command,system=None):
    if (system or platform.system())!='Darwin': return observation(error='macOS host required')
    result={}
    for name,args,yes,no in [
        ('gatekeeper',['/usr/sbin/spctl','--status'],r'^assessments enabled$',r'^assessments disabled$'),
        ('sip',['/usr/bin/csrutil','status'],r'^system integrity protection status: enabled\.$',r'^system integrity protection status: disabled\.$'),
        ('filevault',['/usr/bin/fdesetup','status'],r'^filevault is on\.$',r'^filevault is off\.$'),
        ('firewall',['/usr/libexec/ApplicationFirewall/socketfilterfw','--getglobalstate'],r'firewall is enabled\. \(state = [12]\)',r'firewall is disabled\. \(state = 0\)')]:
        result[name]=parse_setting(run(args),yes,no)
    installed=run(['/usr/bin/sw_vers','-productVersion'])
    result['patch']=patch_status(installed,feed) if feed is not None else check('UNKNOWN','SOFA feed unavailable',installed)
    return observation(result)


def sofa(fetch=get):
    try:
        data,_=fetch(SOFA)
        if not isinstance(data,dict) or not isinstance(data.get('OSVersions'),list) or not data['OSVersions']: raise ValueError('Invalid SOFA response')
        # Hash canonical parsed JSON, not raw HTTP bytes.
        return {'status':'ok','url':SOFA,'retrieved_at':now(),'canonical_sha256':digest(json.dumps(data,sort_keys=True,separators=(',',':'),allow_nan=False).encode()),'data':data}
    except (HTTPError,URLError,TimeoutError,OSError,ValueError,KeyError,TypeError,AttributeError) as exc:
        return {'status':'unknown','url':SOFA,'retrieved_at':now(),'reason':safe_error(exc),'data':None}


def collect(policy,runner=False):
    if policy.get('identity_only', False):
        if runner: raise ValueError('Identity-only policy cannot use --runner')
        feed = {'status': 'not_in_scope'}
        endpoint = None
    else:
        feed=sofa(); endpoint=macos(feed['data'])
    gh={}; kc={}
    if not runner:
        gh={r:github_repo(r,os.getenv('GITHUB_TOKEN')) for r in policy['repositories']}
        kc={p['keycloak_id']:keycloak_user(os.getenv('KEYCLOAK_URL',''),os.getenv('KEYCLOAK_REALM',''),p['keycloak_id'],os.getenv('KEYCLOAK_TOKEN')) for p in policy['people']}
    return {'mode':'runner' if runner else 'live','github':gh,'keycloak':kc,'endpoint':endpoint,'sofa':feed,'evaluated_at':now()}
